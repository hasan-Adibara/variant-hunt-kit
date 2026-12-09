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
