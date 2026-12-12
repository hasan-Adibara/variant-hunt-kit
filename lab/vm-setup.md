# Lab Setup -- KASAN VM for nfsd slot-table hunting

Everything here runs ONLY inside a VM you own. Never point the fuzzer at a
host you did not set up yourself.

## 1. Build a KASAN kernel (host = your lab VM host)

    git clone https://github.com/torvalds/linux.git --depth 50
    cd linux
    # confirm the two key commits exist:
    #   "nfsd: preflight SEQUENCE replies before accepting a slot"  (2026-08-18)
    #   "NFSD: Bound on-demand DRC slot growth by the thread ceiling" (2026-06-10)
    make defconfig
    ./scripts/config -e NFS_FS -e NFS_V4 -e NFS_V4_1 -e NFSD_V4 \
        -e KASAN -e KASAN_GENERIC -e KASAN_INLINE \
        -e DEBUG_INFO -e SLUB_DEBUG -e FAULT_INJECTION -e FAILSLAB \
        -e NFSD -e NFSD_V3 -e NFSD_V4_SECURITY_LABEL
    ./scripts/config -d KASAN_SW_TAGS
    make olddefconfig
    make -j$(nproc) bzImage modules

FAULT_INJECTION + FAILSLAB matter: candidate 1 needs allocation failures
inside the GFP_NOWAIT growth loop. Boot with:

    failslab.ignore_gfp_wait=0 fail_function=nfsd4_alloc_slot

or use /sys/kernel/debug/failslab (probability=5 interval=1) while fuzzing.

## 2. QEMU run

    qemu-system-x86_64 -m 4096 -smp 8 -kernel arch/x86/boot/bzImage \
      -append "console=ttyS0 root=/dev/sda nokaslr" \
      -drive file=rootfs.ext4,format=raw -netdev user,id=n0,hostfwd=tcp::20490-:2049 \
      -device virtio-net-pci,netdev=n0 -nographic

Note: 4 GB RAM and smp 8 -- the shrinker/growth race needs concurrency; a
single-CPU VM hides most window collisions.

## 3. nfsd on the VM

    mkdir -p /export
    echo "/export *(rw,insecure,no_root_squash,fsid=0)" > /etc/exports
    systemctl start nfs-server   # or rpc.nfsd -- no-haproxy 8
    # confirm v4.1:
    cat /proc/fs/nfsd/versions    # want: +4 +4.1 +4.2

## 4. Run the fuzzer (from another VM on the same private net)

    python3 nfs41-proto-fuzz.py <vm-ip> 2049 --minutes 60

The fuzzer implements EXCHANGE_ID -> CREATE_SESSION -> SEQUENCE state
machine in raw XDR, then:

- Phase A: hit the growth path (slotid = maxreqs-1, cachethis on) in a loop.
- Phase B: race reduce: grow + DESTROY_SESSION + recreate, multi-socket.
- Phase C: slab-failure pressure: run with FAILSLAB enabled (see above).

## 5. Triage

- Any KASAN report: save dmesg, note the allocation/free stacks, run
  triage-checklist.md Q1-Q7 before celebrating.
- Watch /sys/kernel/debug/nfsd for target_slots drift vs session count
  (candidate 3, accounting drift).
- Generation wrap: reduce_session_slots() wraps se_slot_gen at 2^32 --
  unreachable live, but the wrap handler (forces sl_generation=0) can be
  probed via debugfs if you add a test-only knob; otherwise reason it
  through statically and skip.

## 6. soft-RoCE + svcrdma concurrency runbook (campaign 3 / C3)

The server-side RDMA harness needs an rxe link, not TCP. Same VM, extra
modules and one config step:

    # inside the lab VM (kernel needs CONFIG_RDMA_RXE, CONFIG_INFINIBAND,
    # CONFIG_INFINIBAND_USER_MAD/ACCESS, CONFIG_SUNRPC_XPRT_RDMA both
    # client and server side):
    modprobe rdma_rxe
    modprobe ib_uverbs
    rdma link add rxe0 type rxe netdev eth0
    # confirm:
    rdma link show

    # server side: enable RDMA transport for nfsd
    rpc.nfsd --rdma 8    # or: echo rdma >/proc/fs/nfsd/portlist after setup
    ss -r | grep 20048   # expect the RDMA listener

    # client side (second VM or same VM loopback rxe):
    rdma link add rxe0 type rxe netdev eth0
    pip install pyverbs        # from rdma-core build, or distro python3-pyverbs

    # smoke test before the harness:
    rping -s -a 0.0.0.0 &      # server VM
    rping -c -a <server-ip>    # client VM -- expect 10 pings, clean exit

### Harness sequence

    python3 svcrdma-concurrency-harness.py --selftest     # always first
    python3 svcrdma-concurrency-harness.py --host <server-ip> \
        --workers 4 --per-worker 64
    python3 svcrdma-concurrency-harness.py --host <server-ip> \
        --workers 8 --per-worker 128 --teardown

While running, on the server VM:

    watch dmesg -w          # KASAN / WARN / refcount_t underflow lines
    cat /proc/fs/nfsd/clients  # watch for sessions refusing to die

What each scenario is for (maps to REPORT-campaign3-svcrdma-server.md):

- sequential_reads : rq_pages -> rc_pages transfer handoff, one ctxt at a
  time. A refcount bug that needs only one consumer shows here.
- parallel_reads   : multiple ctxts on sc_read_complete_q while recvfrom
  drains and the send-release list clears XPT_DATA. The C3 hunt.
- teardown_interleave : posted RDMA Reads racing transport close. If the
  page-transfer path has a double-put window, close+complete interleaving
  is where KASAN reports it.
- budget_edges (offline) : validates my understanding of the boundary
  arithmetic before any live run. If an "accepted edge" probe ever comes
  back rejected, my model of the budget is wrong -- fix the model, not
  the kernel.

Triage rule unchanged: KASAN output goes through triage-checklist.md
Q1-Q7 before anything is claimed.
