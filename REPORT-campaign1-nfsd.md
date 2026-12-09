# Campaign 1 -- fs/nfsd variant sweep (post-NFS2ROOT)

**Author:** Hasan Adibara -- Pentest Team Lead, Red Team & Web/Network Penetration Testing
**Date:** December 2026
**Method:** Lane 1 + Lane 2 of the kit (variant analysis on the fresh NFS2ROOT fix,
static sweep of fs/nfsd with the annotated pattern set, then manual triage).
**Status:** CANDIDATE MAP ONLY. No finding is claimed. No probe left the lab
(nothing left my machine at all -- this phase is pure static analysis).
Every item below must pass the 7-question triage and a KASAN harness before
it earns the word "vulnerability".

## What the current tree shows

The upstream fix for CVE-2026-99362 ("preflight SEQUENCE replies before
accepting a slot") is present in torvalds/master, together with the new
reply-size preflight (nfsd4_max_reply + xdr_restrict_buflen in
nfsd4_sequence). Around that fix sits something more interesting for a
hunter: a recently added DYNAMIC SLOT GROWTH feature -- when a client touches
the highest slot, the server allocates up to 20% more slots on the fly,
bounded by the nfsd thread ceiling, with a matching reduce path driven by a
shrinker. New optimization code, inside the reply-cache neighborhood, in the
exact component that just produced a 9.8. That is where this campaign
concentrates.

## Candidate 1 -- the slot grow/reduce state machine (highest priority)

Files/lines: nfs4state.c -- nfsd4_sequence() growth loop (~5199-5234),
free_session_slots() (~2315), reduce_session_slots() (~2352),
nfsd4_slots_inuse() (~5043), alloc_session() (~2399).

The code maintains an invariant that is nowhere enforced by the type system:
xarray entries below se_fchannel.maxreqs are real slot pointers; entries at
or above it are xa_mk_value() sequence markers or NULL. Three functions
dereference loaded entries without checking xa_is_value() or NULL:

- nfsd4_slots_inuse(): slot->sl_flags on a bare xa_load()
- free_session_slots(): slot->sl_seqid on a bare xa_load()
- reduce_session_slots(): slot->sl_generation on a bare xa_load()

I could not construct a state in static reading where the invariant breaks
(alloc_session caps maxreqs at the actually-allocated count; frees convert
pointers to values in the same critical section that lowers maxreqs; all of
it runs under nn->client_lock). But the invariant is load-bearing in three
directions and the growth loop ADDS a new writer to it. Candidate failure
states worth harnessing:

1. grow-then-shrink interleaving under memory pressure (GFP_NOWAIT growth
   vs shrinker-driven reduce), checking the atomic accounting
   (nfsd_total_target_slots) cannot drift and no index can be both value
   and pointer.
2. DESTROY_SESSION / client expiry racing a COMPOUND that just grew slots.
3. se_slot_gen wrap (reduce_session_slots resets generation to 1 at wrap
   and forces sl_generation = 0 on live slots) combined with the new growth
   path, which stores freshly allocated slots WITHOUT setting
   sl_generation = se_slot_gen -- a generation mismatch that interacts with
   the reduce gate at the top of nfsd4_sequence().

Candidate class: UAF / type-confusion / state-machine desync. Ceiling if
real: pre-auth remote, same neighborhood as CVE-2026-99362.

## Candidate 2 -- backchannel CB_SEQUENCE decode (lower priority)

nfs4callback.c decode_cb_sequence4resok() compares client-supplied seqid
and slotid against server-held values before any use; single-slot
backchannel limits the blast radius. No flaw found in the current read, but
it is the sibling endpoint of the fixed path and should get the same
harness treatment when a multi-slot backchannel lands upstream.

## Candidate 3 -- accounting drift (informational)

The growth loop's atomic_add(s - target) idiom is correct per-iteration but
depends on target/maxreqs ordering assumptions (target >= maxreqs gate).
If any future patch weakens that gate, the global slot budget
(nfsd_total_target_slots, used by the shrinker) can drift -- a DoS-shaped
regression vector, worth re-checking whenever this area is touched.

## Next steps (lab plan, in order)

1. Q7 first: full git log on these regions + LKML search for the growth
   patch's review thread -- maintainers often carry known concerns in the
   thread that never made it into comments.
2. Build a syzkaller-style state fuzzer: CREATE_SESSION / SEQUENCE(slotid,
   seqid, maxslots, cachethis) / DESTROY_SESSION / BACKCHANNEL ops under
   KASAN on a VM, with slab poisoning tuned to the nfsd4_slot cache.
3. Drive the shrinker concurrently (memory pressure + the growth loop)
   -- the race window between GFP_NOWAIT allocation and shrinker reduce is
   the part static reading cannot clear.
4. Any KASAN report goes through triage-checklist.md Q1-Q7 before it is
   called anything.

## Honesty note

This file documents a working session, not a result. The value is the map
and the discipline: three dereference sites that depend on an unenforced
invariant adjacent to a 12-year-old pre-auth root is exactly where I want
to spend harness hours. If the invariant holds, we write that down too --
a negative result with the reasoning is still senior-level engineering.

-- Hasan Adibara
