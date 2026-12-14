I chased a lead this week that looked like a real kernel vulnerability, and I want to talk about what killing it actually took.

I switched my hunting method. Instead of reading the NFS server code cold, I pulled its git history and ranked it by churn: what changed most recently is what has been fuzzed least. That pointed at the brand-new streaming directory reader and the machine-generated NFSv2 READDIR encoder — a rewrite campaign of roughly twenty-five commits, months old, not years.

The lead: the new encoder hand-manages the reply's page tail. One increment looked like it could run one page ahead of reality on an exact page boundary — and the RDMA transport trusts that counter to decide which pages to pin and send. On paper: stale page pinned, freed under it, use-after-free in the Send path. The kind of thing that becomes a CVE.

So I traced it. Ordering of the generated code: entry loop, list terminator, the page-tail fixup, then the eof word. The suspicious increment pre-counts exactly the page the eof word will land on, because nothing else updates the counter. Then the first-entry cookie patch: the offset field is zeroed before use and the helper no-ops on zero — one memset away from an out-of-bounds write into a reused reply buffer. Then the failure path: the budget arithmetic over-reserves one word per entry, which guarantees the physical buffer always has room for the two words that follow the entries — the scenario that would have made the over-count reachable cannot happen.

Three candidates, three eliminations, each ending in a specific mechanism that keeps the code safe, written down next to the fix that isn't needed. One genuine finding survived: a one-word-per-entry budget over-reservation that makes v2 READDIR replies slightly smaller than they could be. Functional, not a vulnerability. Worth an upstream note, worth being honest about.

This is the fourth campaign where the headline result is a zero. The difference between a zero you manufactured and a zero you earned is that the second one comes with the trace attached. Mine does: eight campaign reports, per-candidate elimination reasoning, and the hunting method itself are in the repository on my GitHub profile — variant-hunt-kit.

If you are hiring for senior offensive security work in the EU, the skill you are actually buying is the discipline to follow a dangerous-looking lead all the way to its end without fooling yourself on the way.

Hasan Adibara
