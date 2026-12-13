<!-- LinkedIn post: dynamic validation phase wrap-up. To be published by Hasan himself. -->

I finished the dynamic validation phase of my Linux kernel security project, and the headline result is a zero.

For the past weeks I have been running a controlled hunt for previously unknown memory-safety vulnerabilities in the Linux kernel's NFS server (nfsd, sunrpc, RDMA transports). The static review campaigns closed earlier with no reportable findings. What static review can never answer is whether the code survives real traffic under hostile conditions — so I built a lab to find out.

The lab: a custom-built KASAN kernel (recent linux-next), a minimal VM with KVM acceleration, a wire-level NFSv4 fuzzer I wrote for this project, and a RPC-over-RDMA concurrency harness speaking real rdma_cm against a soft-RoCE peer. Fault injection at two levels: narrow (allocation failures forced inside specific nfsd allocation sites) and broad (global slab failure injection at a rate the system can actually survive — my first attempt at 10% was a self-DoS and taught me more about my own harness than about the kernel).

What I ran through it:

- 633,264 fuzzed NFS sessions across three protocol phases, clean.
- 2,304 valid read-chunk RDMA requests across up to 8 concurrent connections, plus abrupt connection teardowns with reads still in flight, aimed at the one place static review cannot reach: the completion-time state machine. Clean.
- 58 live allocation-failure events injected during active protocol traffic. Clean.

Every crash the lab produced got investigated. Two of them looked photogenic. One was my own fault injection producing a fake signature; the other was an fuzzer wire bug I had introduced myself. Both are documented in the report next to the fix, because a negative result you cannot defend is worth nothing.

The final position: five review campaigns, two transport families, one dynamic validation phase — no reportable vulnerability. I am publishing the full methodology, per-campaign reports, harness code, and runbook so anyone can reproduce or attack my conclusions.

Negative results in security work are uncomfortable and unglamorous. They are also the only kind of result that means anything, and I would rather own one than manufacture a headline.

The repository is on my GitHub profile.

Hasan Adibara
