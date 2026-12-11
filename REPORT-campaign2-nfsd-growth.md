# Campaign 2 report -- variant sweep of the NFS2ROOT class in the dynamic slot-table feature

Author: Hasan Adibara
Date: 2026-12-11
Scope: fs/nfsd nfs4state.c, dynamic slot growth/shrink (series merged 2026-06-10,
upstream torvalds/linux as of 2026-12).
Discipline: lab-only. No vulnerability is claimed. Every candidate is run through
the Q1-Q7 gate in triage-checklist.md; this report records the eliminations.

## Bug class under test

NFS2ROOT (CVE-2026-99362) was an unchecked dereference of an xarray entry in
the NFSv4.1 slot table. The generalized class: `xa_load()` returns either a
pointer, NULL, or an xa_is_value()-tagged scalar; any code path that derefs the
result without the two checks is a candidate. The dynamic slot feature added
three new sites where values and NULLs can legitimately live in se_slots, so
the class deserved a focused pass.

## The invariant that defends the tree

Every unchecked deref in nfs4state.c today is protected by one invariant:

    for all i < ses->se_fchannel.maxreqs, xa_load(&ses->se_slots, i)
    is a pointer to a live nfsd4_slot.

The invariant is maintained because every transition happens under
nn->client_lock and is paired:

- alloc_session(): on partial allocation failure it sets
  `fattrs->maxreqs = i` (the count actually stored) BEFORE the session is
  reachable. No NULLs below maxreqs. (nfs4state.c ~2426)
- free_session_slots(): stores xa_mk_value(slot->sl_seqid) at index i and only
  then reduces `se_fchannel.maxreqs = from`. Values are stored at indices that
  immediately stop being < maxreqs. (nfs4state.c ~2334)
- grow path in nfsd4_sequence(): bumps `se_fchannel.maxreqs = s` only AFTER a
  successful xa_store() of the new pointer; on GFP_NOWAIT or xa_store failure
  it kfrees and breaks. Values from a previous shrink at index s are consumed
  and converted back into slots with NFSD4_SLOT_REUSED. (nfs4state.c ~5199-5233)

## Candidates examined and eliminated

### C1. free_session_slots() deref (~2323)
`xa_mk_value(slot->sl_seqid)` derefs slot with no xa_is_value/NULL check.
Eliminated: reachable only with from < maxreqs under client_lock; every index
in [from, maxreqs) is a pointer by the invariant above. A second overlapping
free cannot happen because maxreqs is already reduced inside the same
critical section.

### C2. reduce_session_slots() generation-wrap loop (~2371)
On se_slot_gen wrap (2^32), loops all slots and writes slot->sl_generation
with no checks. Eliminated on arithmetic: each reduce_session_slots call
increments se_slot_gen once, and the shrinker path (spin_trylock, best-effort)
cannot plausibly drive 2^32 reductions within a session lifetime. Theoretical
only; noted in case the generation counter ever becomes attacker-influenced.

### C3. nfsd4_slots_inuse() deref (~5048)
`slot->sl_flags` with no checks. Eliminated: only called from the reduce-ack
branch of nfsd4_sequence with from = se_target_maxslots < maxreqs, under
client_lock, before free_session_slots converts anything to a value.

### C4. nfsd4_sequence() deref (~5103)
slot->sl_seqid read after only a `slotid >= maxreqs` bound check. Eliminated
by the same invariant. This is the site a future patch is most likely to
break: any refactor that stores a value below maxreqs or bumps maxreqs before
the store turns this into an NFS2ROOT-class crash.

## The one real observation (not a vulnerability)

Freshly grown slots reactivated from a shrink keep sl_generation = 0
(kzalloc'd) while se_slot_gen advances. The reduce-ack branch requires
`slot->sl_generation == session->se_slot_gen`, so a session that only ever
touches grown-reactivated slots and the new highest slot behaves correctly
(the ack is evaluated on the touched slot, which is old and generationed).
But the coupling is subtle: generation semantics now differ between
"allocated at CREATE_SESSION" (generation 0, gen advances to 1 on first use)
and "grown" (generation 0 while se_slot_gen >= 1). Any future feature that
reads sl_generation for aging or LRU decisions will inherit this ambiguity.
Flagged as a review-trap, per Q7.

## Verdict

No exploitable variant of the class in the current tree. Campaign closed with
three documented latent-fragility sites whose defense is a single paired-lock
invariant. The sweep pattern set (patterns-kernel.txt) now includes the
maxreqs-invariant probes so future series touching se_slots get swept
automatically.

## Next

Campaign 1b remainder: xprtrdma gss_read_proxy_verf phase-2 page-index bound
needs a soft-RoCE lab (see lab/vm-setup.md). nfs41-proto-fuzz.py and
gss-proxy-harness.py are ready for VM runs; KASAN output would be triaged
against this report.
