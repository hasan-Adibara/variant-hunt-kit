# Triage Checklist -- confirm or refuse, nothing in between

Run every pattern hit through all seven questions. Five "no" answers means
you close the tab and move on. The discipline is the edge.

## Q1. Where does the attacker control the value?

Name the exact byte offset / header field / TLV that sets the dangerous
input. If you cannot point at the wire bytes, you have a style issue, not
a vulnerability.

## Q2. Is there a check between the entry point and the sink?

Read the function and every caller. A check in one entry point means
nothing -- enumerate ALL entry points to the shared sink (that is how
OWASSRF bypassed the ProxyShell fix). If at least one path reaches the
sink unvalidated, keep going.

## Q3. What is the memory / privilege context of the sink?

- Kernel, pre-auth, network-reachable = critical ceiling.
- Kernel, post-auth = high if any unprivileged user can authenticate.
- Userspace daemon, pre-auth = high.
- Config-file controlled = only a finding if the file is world-writable
  or the value transits a protocol.

## Q4. Can you build the input by hand?

Construct a protocol-valid message that reaches the sink. Use Wireshark
sample captures as the base, modify the target field, replay in the lab.
If the input cannot be constructed without breaking checksums/lengths
that the code also validates, the path may be dead -- verify each guard.

## Q5. Does the lab show the corruption?

- Kernel: KASAN report at the sink, or a controlled panic whose stack
  names the function you predicted.
- Userspace: ASAN report (heap-buffer-overflow / UAF / stack overflow)
  with your input.
- Logic bug: a state change observable without a crash (unauthorized
  read, wrong slot returned, FD stolen).

No sanitizer report and no observable state change = refuse. Scanner
noise looks exactly like a bug at this stage.

## Q6. What is the minimal reproducer?

Reduce the input until the smallest protocol-valid packet/file still
triggers. The reproducer IS the report. If it needs five preconditions
and a full moon, either simplify it or re-score the finding honestly.

## Q7. Have you checked you are not the fourth finder?

Search: the project's git log for the touched lines, the mailing list,
GitHub issues, NVD/GHSA for the component, the distro changelogs.
Variant hunting works because you stand on a fresh fix -- but check the
fix commit's "similarly, ..." follow-ups first; maintainers often patch
the siblings in the same week. What is left after that is yours.

## Scoring honesty

Draft severity with the vendor's own scale before they answer. A local,
authenticated, needs-weird-config bug is not a 9.8. Accurate self-scoring
is what separates a researcher a vendor wants to work with from a noise
source they learn to ignore.
