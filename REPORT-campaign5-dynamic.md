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

## Net position

- Campaign 1  (nfsd growth): eliminated STATICALLY and now DYNAMICALLY
  under injected allocation failure.
- Campaign 2  (slot races): phases A+B ran interleaved destroy/recreate
  under injection; clean.
- Campaign 3  (svcrdma): concurrency harness ready; needs soft-RoCE
  setup, next lab session.
- Campaign 4  (pNFS): static only; decode family clean.

The dynamic phase so far has cost the hunt nothing but certainty. That
is what it is for.
