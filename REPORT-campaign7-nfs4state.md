# Campaign 7 — Deep manual review: nfsd state engine (`fs/nfsd/nfs4state.c`)

Author: Hasan Adibara
Target: `fs/nfsd/nfs4state.c` (10,974 lines) — the largest, most stateful file
in nfsd. Reviewed in a 20-iteration loop across eight subsystems, every
candidate traced to a conclusion. Result: no reportable memory-safety
vulnerability; one theoretical observation recorded; one lab-only patch
inventory noted.

## Subsystems covered

1. stid core: `find_stateid_locked` / `find_stateid_by_type` /
   `nfsd4_lookup_stateid` (typemask/statusmask gating, revoked handling,
   SC_TYPE_COPY hiding).
2. Copy-notify state lifecycle (cpntf): alloc/publish/refcount/revoke/unhash,
   `find_cpntf_state`, `revoke_cpntf_state_locked`, IDR so_id recycling gate.
3. Delegation hashing and `unhash_delegation_locked` ref discipline.
4. The `del_recall_lru` mixed-locking question (see C2).
5. Laundromat: client reaplist, delegation expiry loop, `nfs40_clean_admin_revoked`
   retry walk with lock handoff.
6. `nfsd4_drop_revoked_stid` per-type teardown paths + v4.0 drop-on-touch.
7. `dl_recall_grant` machinery (bespoke in this tree): grant recording,
   `nfsd4_recall_grant_slot_retired`, session/slot lifetime under client_lock,
   xa_mk_value vs. slot-pointer distinction.
8. DRC slot shrinker (bespoke): `reduce_session_slots`, generation wrap walk,
   session-list rotation, `free_session_slots` caller locking.

## Candidates and eliminations

**C1 — cpntf revoke/free race.** Hypothesis: concurrent OFFLOAD_CANCEL + READ
holder double-frees. Trace: cs_count starts at 2 (membership + caller); revoke
unlinks under s2s_cp_lock then drops membership ref; final kfree by the last
holder under the same lock; IDR unlink gated on list membership so a recycled
so_id can never be evicted. Clean.

**C2 — `dl_recall_lru` removed under cl_lock while laundromat iterates under
deleg_lock.** The strongest candidate of the campaign. Traced to the hash-ref
invariant: LRU membership owns no reference; a delegation can only reach
refcount 0 after `unhash_delegation_locked` removes it from the hash, and that
operation requires deleg_lock — which the laundromat holds for the entire
window between reading the pointer and taking its own reference. The cl_lock
removals (FREE_STATEID, drop-on-touch, recall-rejected) therefore can free
nothing the laundromat still holds. Residual: a torn-traversal window (two
unordered pointer stores inside list_del) can skip entries for one pass;
self-healing on the next lease cycle, no memory unsafety. Eliminated for
corruption; recorded as an observation.

**C3 — laundromat delegation loop vs. client expiry.** is_client_expired
checked under client_lock, rpc_users pin taken before deleg_lock is released;
`put_client_no_renew` pairs it. The "pin without reviving" asymmetry is
intentional (courtesy clients must not be flipped back to ACTIVE by reaping).
Clean.

**C4 — `nfs40_clean_admin_revoked` lock handoff.** Holds clp->cl_lock across
a client_lock release/reacquire, protected by cl_rpc_users++; retry restarts
the list walk from the head under a re-held client_lock; drop function
documented as releasing cl_lock. Traced each iteration; no unbalanced unlock
and no use of clp after the pin is dropped. Clean.

**C5 — `nfsd4_recall_grant_slot_retired` lifetime.** Session lookup and
xa_load both under client_lock; free_session_slots also runs only under
client_lock (nfsd4_sequence or session teardown), so the loaded slot pointer
cannot be freed mid-inspection. Freed slots are stored as xa_mk_value and the
`xa_is_value` branch correctly treats them as "retired". Clean.

**C6 — slot-shrinker traversal.** Sessions are added and removed from
`nfsd_session_list` under nfsd_session_list_lock, which the scan holds
throughout; the head-rotation idiom is applied correctly; client_lock is only
ever trylocked from reclaim context, so the reverse edge (client_lock →
session_list_lock in teardown) cannot deadlock. Clean.

**C7 — `reduce_session_slots` generation-wrap walk.** The wrap branch
dereferences `xa_load` results without an xa_is_value check, but the loop
bound is `se_fchannel.maxreqs`, below which every xarray entry is a live
slot pointer (freed indices live at >= maxreqs and hold xa_mk_value). The
dereference is safe today but fragile: it silently relies on the invariant
that no xa_mk_value entry ever exists below maxreqs. Recorded as an
observation, not a bug.

**C8 — courtesy-client counter accounting.** `nfsd4_dec_courtesy_client_count`
decrements on any transition out of a non-ACTIVE state while the increment
happens only on the ACTIVE→COURTESY edge; with NFSD4_EXPIRABLE never assigned
in this file the dec can outrun the inc. `atomic_add_unless(..., 0)` clamps at
zero, so the worst effect is a stale-high shrinker count — reclaim efficiency,
not memory safety. Eliminated.

## Lab-patch inventory noted during review

`nfsd4_alloc_slot` carries `ALLOW_ERROR_INJECTION(..., ERRNO_NULL)` marked
"LAB-ONLY (hasan-adibara)" — this is our own fault-injection hook from the
dynamic campaign, confirmed present and correctly annotated, not upstream
code.

## Net position

Seven campaigns. The state engine holds: the refcount and lock invariants are
internally consistent everywhere I could reach, and the two bespoke features
(DRC slot shrinker, recall-grant provenance) follow the file's discipline
correctly. Two robustness observations recorded (C2 residual, C7 fragility) —
both are hardening notes for upstream, not vulnerabilities.

Hasan Adibara
