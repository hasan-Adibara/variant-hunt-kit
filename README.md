# Variant Hunt Kit -- code-review methodology for finding new vulnerabilities

**Author:** Hasan Adibara -- Pentest Team Lead, Red Team & Web/Network Penetration Testing

This kit exists because of one observed pattern: significant CVEs keep landing in
code paths that are (a) old, (b) optimization or support features rather than the
main protocol, and (c) missing from every public threat model. The December 2026
kernel NFS bug (CVE-2026-99362, reply cache, shipped 2014) and the OWA mail-body
XSS chain (CVE-2026-145693 / CVE-2026-42897 lineage) are both exactly that shape.

The methodology below turns that observation into a repeatable workflow.

## The three lanes, in priority order

### Lane 1 -- Variant analysis on fresh fixes (highest hit rate)

When a vendor ships a fix for a memory-safety or injection bug, the *class* is
confirmed live and the fix usually closes one instance of N. The workflow:

1. Get the patch (upstream commit, distro advisory diff, or GHSA reference).
2. Extract the *invariant the fix enforces*, not the code hunk. Example: the
   NFS2ROOT fix enforces "preflight SEQUENCE replies before accepting a slot" --
   the invariant is "no slot is trusted before its reply is validated".
3. Find every sibling path in the same component where the invariant can be
   violated: same data structure, different entry point.
4. For each sibling, answer the triage question in `triage-checklist.md`.

This is how OWASSRF happened (ProxyShell fix bypassed through a sibling OWA
endpoint). Fresh fixes are a map to the bug class, drawn by the vendor.

### Lane 2 -- Old, low-review network paths (highest severity ceiling)

Target selection rule: *a network-reachable parser or cache in a daemon that
ships by default on an enterprise distro, whose last meaningful security review
predates the feature's growth*. Candidates by domain:

- **Enterprise Linux / storage:** nfsd (non-sequence paths), cifs, iscsi,
  device-mapper targets, nbd, ocfs2, rebalance paths of distributed FS.
- **Telco / infra (my home ground):** SIP parsers (FreeSWITCH, Kamailio modules),
  Diameter/Radius daemons, GTP-U handlers in OSS, SNMP subagents, TR-069 CWMP
  clients, DHCPv6-PD handlers.
- **Management planes:** vendor web consoles embedded in appliances, IPMI BMC
  web stacks, UPS/PDU NMC firmware, printer/scale/OT gateways.

For each target, the review question is always: *what does this code assume
about the sender, and where does that assumption cross a trust boundary?*

### Lane 3 -- Sanitizer-guided fuzzing (the lab lane)

Lane 1 and 2 find candidates; this lane proves them. Build a harness that feeds
attacker-shaped input to the parsing function under ASAN/UBSAN/KASAN:

- Kernel: syzkaller-style, or KUnit + KASAN on a VM snapshot.
- Userspace daemon: libFuzzer harness over the receive function, ASAN build,
  corpus seeded from protocol captures (Wireshark sample captures are free
  seeds).
- Run overnight on the idle laptop; triage every unique crash stack in the
  morning. A crash with attacker-controlled offset/length near an allocation
  is a finding candidate; everything else is noise.

`hunt.sh` in this repository automates Lane 1 and 2 pattern sweeps and prints
a candidate report. `patterns-*.txt` files are annotated ripgrep patterns.

## Rules that keep the work legal and the CV intact

1. **Lab only.** Every hypothesis is tested on a VM or hardware you own. Running
   a probe against any system you do not own is not research, it is an offense.
2. **Coordinated disclosure, always.** Report to the vendor / distro security
   team / kernel list with a reproducer and a proposed severity. The credential
   is the advisory with your name on it -- not the exploit.
3. **Silence until the advisory ships.** No hints on social media, no "I have
   something big" posts. The NFS2ROOT and OWA timelines both show attackers
   moving within days of disclosure; do not hand them the map early.
4. **Triage before you claim.** One confirmed crash with a clean root cause is
   worth more than fifty "possible issues" in a scanner dump.

## Repository layout

- `patterns-kernel-c.txt` -- annotated patterns for kernel C (memory copies,
  slot/index arithmetic, refcounting, XDR length handling)
- `patterns-c-daemons.txt` -- annotated patterns for userspace network daemons
  (parsers, allocs, format strings, temp file / path handling)
- `triage-checklist.md` -- the confirm-or-refuse questions for each candidate
- `hunt.sh` -- sweeps a source tree and prints a candidate report

## Author

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations,
Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

- LinkedIn: https://www.linkedin.com/in/hasan-adib-ara/
- GitHub: https://github.com/hasan-Adibara
