# Variant Hunt Kit -- churn-based vulnerability hunting, with the campaign record attached

**Author:** Hasan Adibara -- Pentest Team Lead, Red Team & Web/Network Penetration Testing
**LinkedIn:** https://www.linkedin.com/in/hasan-adib-ara/

This repository is two things: a repeatable method for finding new vulnerabilities
in source code, and the working record of using it -- twelve campaign reports
across two stacks, every candidate traced to a named mechanism, every negative
result defended.

## The campaign record

| Campaign | Target | Method | Result |
|---|---|---|---|
| [1](REPORT-campaign1-nfsd.md), [1b](REPORT-campaign1b-sunrpc.md), [1b-xprtrdma](REPORT-campaign1b-xprtrdma-static.md) | Linux kernel: nfsd, sunrpc, xprtrdma | Static review | Candidates eliminated, mechanisms named |
| [2](REPORT-campaign2-nfsd-growth.md) | nfsd code-growth audit | Static review | Eliminated |
| [3](REPORT-campaign3-svcrdma-server.md) | svcrdma server path | Static review | Eliminated |
| [4](REPORT-campaign4-pnfs-layouts.md) | pNFS layouts | Static review | Eliminated |
| [5](REPORT-campaign5-dynamic.md) | Combined soak: KASAN + fault injection + TCP fuzz + RDMA | Dynamic | Zero findings under 12-min peak load; RDMA load-shedding documented |
| [6](REPORT-campaign6-backchannel.md) | NFS callback XDR + state machine | Line-by-line (1,118 lines) | 5 candidates eliminated |
| [7](REPORT-campaign7-nfs4state.md) | nfs4state (10,974 lines, 8 subsystems) | 20-iteration loop | 8 candidates eliminated |
| [8](REPORT-campaign8-xdrgen-readdir.md) | xdrgen NFSv2 READDIR + reply page tail | **Churn analysis begins** | Lead traced to end: over-count is deliberate and correct; budget over-reservation quirk documented |
| [A1](REPORT-aspnet-iis-campaign1.md) | ASP.NET Core: IIS module + HttpSys | Churn analysis | Pairing-token fix audited to completeness; hidden-header siblings hardening note |
| [A2](REPORT-aspnet-iis-campaign2-4.md) | ANCM native IPC | Churn analysis | CL+TE fix verified complete; token-handle leak on config mismatch documented |
| [A3](REPORT-aspnet-iis-campaign2-4.md) | HttpSys internals: delegation, strict hardening | Churn analysis | Delegation lifecycle closed; no cancel-kill, no double-response |
| [A4](REPORT-aspnet-iis-campaign2-4.md) | Data Protection crypto core (Nov 2026 perf campaign) | Churn analysis | **Real bug confirmed and audited**: empty-payload AES-GCM decrypt failure, month-long window, fixed upstream Dec 4; lazy-AAD validation gap documented |

Net across twelve campaigns: 25+ candidates traced, every elimination tied to the
specific mechanism that keeps the code safe, one confirmed real bug (fixed
upstream, audit included), four upstream-worthy hardening notes, and one honest
zero under dynamic instrumentation at peak load.

## Why churn analysis

The method that produced campaigns 8 through A4: rank the attack surface by commit
recency, because what changed most recently is what has been fuzzed least. Read
every recent fix as a candidate for an incomplete fix. Treat every perf campaign
touching security-sensitive code as a hunt -- allocation rewrites change lifetime
contracts, and lifetime contracts are where memory-safety bugs live.

The November 2026 Data Protection perf campaign was exactly where a month-old
empty-payload decrypt failure was hiding. That result is the argument for the
method.

## The three lanes, in priority order

### Lane 1 -- Variant analysis on fresh fixes (highest hit rate)

When a vendor ships a fix for a memory-safety or injection bug, the *class* is
confirmed live and the fix usually closes one instance of N. The workflow:

1. Get the patch (upstream commit, distro advisory diff, or GHSA reference).
2. Extract the *invariant the fix enforces*, not the code hunk.
3. Find every sibling path in the same component where the invariant can be
   violated: same data structure, different entry point.
4. For each sibling, answer the triage questions in `triage-checklist.md`.

### Lane 2 -- Churn-ranked review of low-review paths (highest severity ceiling)

Target selection: *recently changed code in a network-reachable parser, state
machine, or IPC path, whose last meaningful security review predates the
feature's growth.* Candidates by domain:

- **Enterprise Linux / storage:** nfsd, sunrpc transports, cifs, iscsi,
  device-mapper targets, nbd, ocfs2.
- **Telco / infra:** SIP parsers (FreeSWITCH, Kamailio modules), Diameter/Radius
  daemons, GTP-U handlers, SNMP subagents, TR-069 CWMP clients, DHCPv6-PD.
- **Managed/native hybrids:** IIS modules and their managed counterparts,
  HTTP.SYS integration, crypto-core refactors (see campaigns A1--A4).
- **Management planes:** appliance web consoles, IPMI BMC web stacks, UPS/PDU
  NMC firmware.

For each target: *what does this code assume about the sender, and where does
that assumption cross a trust boundary?*

### Lane 3 -- Sanitizer-guided fuzzing (the lab lane)

Lane 1 and 2 find candidates; this lane proves them. Harnesses in `lab/`:

- `nfs41-proto-fuzz.py` -- NFSv4.1 protocol fuzzer against a KASAN kernel
- `svcrdma-concurrency-harness.py` -- RDMA reply-path concurrency soaker
- `gss-proxy-harness.py` -- GSS proxy stress
- `vm-setup.md` -- the KASAN VM build, serial control, and evidence workflow

Run overnight on idle hardware; triage every unique crash stack in the morning.
A crash with attacker-controlled offset/length near an allocation is a finding
candidate; everything else is noise.

## Rules that keep the work legal and the CV intact

1. **Lab only.** Every hypothesis is tested on a VM or hardware you own.
2. **Coordinated disclosure, always.** Report to the vendor security team with a
   reproducer and a proposed severity. The credential is the advisory with your
   name on it -- not the exploit.
3. **Silence until the advisory ships.** No hints on social media. Attackers
   move within days of disclosure; do not hand them the map early.
4. **Triage before you claim.** One confirmed crash with a clean root cause is
   worth more than fifty "possible issues" in a scanner dump.
5. **Negative results ship too.** An elimination that names its mechanism is
   evidence of rigor; a file full of "possible issues" is evidence of nothing.

## Repository layout

- `REPORT-*.md` -- the twelve campaign reports (see table above)
- `patterns-kernel-c.txt` -- annotated patterns for kernel C (memory copies,
  slot/index arithmetic, refcounting, XDR length handling)
- `patterns-c-daemons.txt` -- annotated patterns for userspace network daemons
- `triage-checklist.md` -- the confirm-or-refuse questions for each candidate
- `hunt.sh` -- sweeps a source tree and prints a candidate report
- `lab/` -- harnesses and the KASAN VM evidence workflow
- `posts/` -- the write-ups published on LinkedIn as the campaigns ran

## Author

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations,
Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK. Open to senior
offensive security roles in Europe (Belgium / Norway / EU).

- LinkedIn: https://www.linkedin.com/in/hasan-adib-ara/
- GitHub: https://github.com/hasan-Adibara
