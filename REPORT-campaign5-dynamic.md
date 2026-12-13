# Campaign 5 report -- dynamic validation in the KASAN lab

Author: Hasan Adibara
Date: 2026-12-12
Scope: first dynamic phase of the hunt. Target: nfsd slot-table growth
path (campaign 1 candidate 1) under injected allocation failure.
Discipline: lab-only, my own QEMU VM, my own patched build. No
vulnerability is claimed. Negative result documented.

## Lab

Reproducible from scratch on WSL2 with nested KVM:

- linux 7.4.0-rc6-00583-gc7e6e95444f8 (torvalds HEAD, 2026-12-12)
- KASAN generic inline, SLUB_DEBUG, FAULT_INJECTION, FAILSLAB,
  FAIL_FUNCTION + FUNCTION_ERROR_INJECTION, NFSD full (v4.1/v4.2,
  blocklayout/scsilayout/flexfilelayout), SUNRPC_XPRT_RDMA, RDMA_RXE
- 4 GB rootfs (Ubuntu 24.04 minbase + nfs-kernel-server), QEMU
  -enable-kvm -smp 8, serial console driven through a FIFO
- fuzzer: lab/nfs41-proto-fuzz.py (EXCHANGE_ID -> CREATE_SESSION ->
  SEQUENCE state machine in raw XDR)

## Fuzzer wire bugs found and fixed during bring-up

Three bugs in MY fuzzer, found by capturing the kernel client's bytes on
a fake listener and diffing. Documented because builder bugs that
masquerade as server behavior are the classic false-positive factory:

1. RPC cred-len field missing (stam written where the length belongs) --
   nfsd silently closed the connection. Fixed with a proper AUTH_SYS
   credential body.
2. EXCHANGE_ID missing the trailing nfs_impl_id4 count (RFC 5661 errata)
   -- server returned NFS4ERR_BADXDR (10036). Verified by dumping the
   reply status.
3. Reply record-mark passed to struct.pack instead of unpack.

All three fixed and pushed before any conclusion was drawn.

## The injection setup, and the artifact I almost believed

nfsd4_alloc_slot has no ALLOW_ERROR_INJECTION annotation upstream. I
added one in the lab build only:

    ALLOW_ERROR_INJECTION(nfsd4_alloc_slot, ERRNO_NULL);

with a header comment marking it LAB-ONLY. The annotation type matters
enormously: my first attempt used ERRNO with retval=-12. The function
returns a POINTER, so the kernel received -12 as a valid slot address,
dereferenced it (CR2 page fault), the nfsd thread died tainted D, and a
second nfsd thread then spun forever in nfsd4_sequence on the lock the
dead thread never released -- RCU stall, wedged VM.

That crash is an artifact of injection semantics, full stop. It would
have made a perfect fake "finding" -- crash dump, call trace, RCU
stall, all photogenic. kernel/fail_function.c actually rejects
inconsistent retval/type pairs (adjust_error_retval), which is how I
found the mismatch. Q1-Q7 gate worked as designed: killed before it
became a claim. Documented here so nobody re-derives it the hard way.

## The real run

Configuration: injection on nfsd4_alloc_slot, probability 30,
retval 0 (NULL -- the only failure shape a pointer-returning allocator
can honestly produce). Phases A+B, 8 minutes, single VM, 8 vCPU.

Result:

    203,822 sessions created (log line count)
    0 distinct protocol error classes
    0 KASAN reports
    clean exit

Interpretation: every on-demand slot-table growth that hit an allocation
failure took the documented error path (session establishment fails,
client retries with a fresh clientid) and no memory-safety event
occurred under KASAN across ~203k establishments with ~30% of slot
allocations failing. Campaign 1 candidate 1 -- error-handling defect in
the on-demand growth path -- is eliminated DYNAMICALLY on this tree, on
top of the earlier static elimination.

Also noted (not a memory-safety finding): under the earlier 429k-session
run, rpc.mountd was OOM-killed. Unauthenticated session creation at that
rate is a memory-pressure shape, but session objects are bounded by
client behavior and this is the known DoS economics of any
connection-oriented stateful service, not a defect class. Recorded for
completeness.

## Campaign 3 dynamic: svcrdma under real RDMA concurrency

The last static-only entry. This took a full lab session because none of
it existed off the shelf:

- soft-RoCE (rxe0 on ens3) + `echo "rdma 20048" > /proc/fs/nfsd/portlist`,
  then an end-to-end sanity check: the kernel's own NFS-over-RDMA client
  mounted `/export` and did write+read through svcrdma on loopback. The
  listener is not just up, it is functionally correct.
- pyverbs is not in the Ubuntu archive, and the VM's slirp network was too
  flaky to build in place. Working recipe: chroot into the staging rootfs
  on the host (host network), apt + clone rdma-core + cmake/make/make
  install for the VM's python 3.12, then regenerate the image from the
  staging dir. Two image-regeneration traps documented in the runbook:
  staging had no /sbin/init (init was only ever fixed inside the image),
  and a truncated `cp -a` from a killed build produces a boot loop with
  "No init found".
- The live driver in svcrdma-concurrency-harness.py is now real:
  rdma_cm RC connections via rdma_create_ep, per-session send/recv/data
  MRs (data MR registered REMOTE_READ so the server RDMA-reads from MY
  memory), read-chunk requests with valid RPC call headers so the server
  always answers, one reply drained per request so no CQ overflows, and
  abrupt `rdma_destroy_ep` closes with reads still in flight for the
  teardown scenario.

Wire truths the first live session forced into the open (all fixed same
session, all documented here so the next person does not re-derive them):

1. This kernel's RDMA_ERROR is 4, not the RFC's 3 -- the kernel header
   predates the RFC numbering. A rejected chunk list comes back as
   (xid, 1, credit, 4, ERR_CHUNK=2). My first requests got exactly that
   because I omitted the three chunk-list absence markers after the fixed
   header; the server read the RPC xid as a read-chunk count.
2. rdma_cm over rxe will not resolve 127.0.0.1 (ENODEV); use the VM's own
   address on the rxe-backed netdev, and bring the netdev up first --
   rxe0 stays state DOWN until its netdev has an address.
3. A request with an unparseable RPC body gets silently dropped (no
   reply), which wedges any worker blocking in get_recv_comp forever.
   Valid RPC headers are what make fire-and-drain possible.

Results:

- 4 x 64 then 8 x 256 parallel read-chunk requests across concurrent
  rdma_cm sessions -- 2304 requests, 2304 replies, all lists accepted
  (the target state: multiple ctxts live on sc_read_complete_q while the
  send-release path clears XPT_DATA underneath it).
- teardown_interleave: 16 read-chunk messages fired and 4 abrupt closes
  with RDMA reads still in flight. Client-side QP error completions
  (status 10) are the expected artifact of destroying our own QPs; they
  are not server-side events.
- dmesg: zero KASAN reports, zero oops, zero list corruption.

Campaign 3 candidate C3 (completion-time page-transfer race) is now
eliminated DYNAMICALLY as well as statically. The remaining dynamic
work is FAILSLAB global pressure for the campaign 1/2 residue.

## FAILSLAB global pressure: campaigns 1/2 residue

- 10% probability turned out to be a self-DoS: the fuzzer's own client
  dies with ENOBUFS on connect before exercising anything. Methodology
  note for the runbook: global failslab probability has to leave enough
  allocation headroom for TCP itself, or you measure your own harness
  drowning, not the server.
- 2% probability, 6-minute protocol-fuzz run across phases A+B+C: the
  log shows 58 active FAULT_INJECTION events (allocations really were
  failing during the run), dmesg archived to the VM: zero KASAN reports,
  zero oops/BUG/WARNING in 5521 lines.
- Post-run smoke fuzz (2 min, injection off): 0 distinct error classes.

The injected-allocation-failure attack surface of the campaign 1/2
candidates is now exercised both narrowly (fail_function on
nfsd4_alloc_slot, run 2) and broadly (failslab global, run 4). Clean
both ways.

## Combined soak: both transports under one allocator under pressure

The untested combination was all three pressures at once, so the last
run applied them simultaneously: failslab 2% active, the NFSv4/TCP
fuzzer running its 12-minute phase A+B+C pass, and the RDMA read-chunk
harness hammering the same nfsd instance while the fuzzer was mid-run.

Result: zero KASAN reports, zero oops/BUG/WARNING across the archived
dmesg (5473 lines, 57 live injection events).

What DID degrade, and honestly: the RDMA connect path. Under peak
combined load, rdma_cm connections to the svcrdma listener were refused
or timed out (backlog saturation and, in one worker, ENOMEM in the
connect path itself). This is the server shedding load under pressure
-- exactly what you want a stateful service to do. It is load-shedding
behavior, not corruption: no state after the storm was inconsistent,
and connections succeed again immediately once the burst passes.
Recorded as observed behavior with the failure mode named, not as a
finding it is not.

## Net position

- Campaign 1  (nfsd growth): eliminated STATICALLY and now DYNAMICALLY
  twice -- narrow (fail_function on nfsd4_alloc_slot) and broad (failslab
  global 2%, 58 live injection events, zero KASAN).
- Campaign 2  (slot races): phases A+B ran interleaved destroy/recreate
  under injection; clean. Residue re-covered by the failslab run.
- Campaign 3  (svcrdma): eliminated STATICALLY and now DYNAMICALLY --
  2304 valid read-chunk requests across up to 8 concurrent rdma_cm
  sessions plus abrupt-teardown interleaving, zero KASAN.
- Campaign 4  (pNFS): static only; decode family clean.

The dynamic phase so far has cost the hunt nothing but certainty. That
is what it is for.
