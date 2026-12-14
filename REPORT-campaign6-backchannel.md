# Campaign 6 — Deep manual review: the NFSv4.1/4.2 callback (backchannel) client

Author: Hasan Adibara
Target: `fs/nfs/callback_xdr.c` (1118 lines, complete), `fs/nfs/callback_proc.c`
(state-machine critical paths), threat model: malicious or compromised NFS
server attacking its own client over the backchannel.
Result: no reportable memory-safety vulnerability. Negative result, documented
with the candidate list and why each candidate was eliminated.

## Why this surface

Campaigns 1-4 reviewed what nfsd decodes from clients. The mirror surface —
where the kernel NFS *client* decodes XDR from a server it may no longer
trust — had zero prior coverage in this project. In NFSv4.1+ the server initiates
callbacks (CB_SEQUENCE, CB_RECALL, CB_LAYOUTRECALL, CB_OFFLOAD, ...) and the
client kernel parses that stream. Every byte here comes from the peer.

## What was reviewed, line by line

- `nfs4_callback_compound` / `process_op` / preprocess dispatch (op indexing,
  `nops` loop, RESOURCE_HDR handling, `nops--` path).
- `decode_compound_hdr_arg`, `decode_cb_sequence_args`, `decode_rc_list`,
  `decode_devicenotify_args`, `decode_layoutrecall_args`, `decode_recall_args`,
  `decode_offload_args`, `decode_lockowner`.
- `validate_seqid`, `nfs4_callback_sequence` (slot lock/refcount/DRC-free
  replay handling), `referring_call_exists`, `nfs4_callback_offload`,
  `nfs4_callback_recall`, `nfs4_callback_getattr`, layout inode lookups
  (RCU + igrab + sb_active pairing).

## Candidates found, and triage (Q1-Q7)

**C1 — unbounded `referring_call_exists` stall.** Each referring-call triple
waits up to `HZ >> 1` on `nfs4_slot_wait_on_seqid` with the slot-table lock
dropped; triple count is bounded only by the compound stream size (~8 bytes per
triple → worst case on the order of an hour of bc-worker stall per crafted
CB_COMPOUND). A malicious server can do this at will — but the attacker is the
server, which can achieve the same by simply not answering callbacks. Inherent
to a DRC-free backchannel; not a privilege/corruption bug. Eliminated (Q5: no
security-boundary crossing).

**C2 — lock-drop race in `referring_call_exists` vs. session drain.** After
re-acquiring `slot_tbl_lock`, no re-check of `NFS4_SLOT_TBL_DRAINING` before
`slot->seq_nr` is updated. Traced: the bc slot is held locked
(`nfs4_try_to_lock_slot`) across the window, and the drain path waits for
locked slots, so no freed-slot UAF. Eliminated (Q2/Q4 fail under tracing).

**C3 — `clp->pending_cb_stateids` unbounded growth.** `nfs4_callback_offload`
appends a `kzalloc_obj` entry per CB_OFFLOAD whose stateid matches nothing.
Attacker (= server) controls list length. Kernel memory growth by a trusted-ish
peer; same class as the server simply opening many copies. Eliminated (Q5).

**C4 — decode partial-failure residue.** `decode_cb_sequence_args` error path
frees `csa_rclists` without NULLing it; traced every consumer — the arg buffer
is never re-read after a failed decode in the same compound, and the success
path's consumer (`nfs4_callback_sequence` `out:` label) frees exactly what was
allocated exactly once. Eliminated (Q4).

**C5 — `hdr_arg.nops` unbounded loop.** Bounded implicitly: every iteration
consumes >= 4 bytes via `decode_op_hdr`, and stream exhaustion returns
RESOURCE_HDR. Eliminated.

## What held up

- Every wire-sourced length/count passes through `xdr_inline_decode` or an
  explicit remaining-stream check before use.
- All `kmalloc` sizes are bounded by stream length (per-object multiplication
  checked — `kmalloc_objs` in this tree carries the overflow contract).
- Refcount pairing (igrab/sb_active/iput/delegation refs, cps.clp put in
  compound epilogue, slot lock/free including the RETRY_UNCACHED_REP path)
  traced without finding an imbalance.
- `callback_ops[op_nr]` indexing happens only after the preprocess switch
  validated op_nr against known values.

## Net position

Six campaigns, five dynamic runs, two transport families, and now the
backchannel: no reportable vulnerability. The backchannel code is the most
battered XDR surface in the client (long CVE history) and it shows — the
hardening is thorough. The honest deliverable of this campaign is the
elimination list above: each item is a specific hypothesis, the trace that
killed it, and the gate question it failed. That is what a negative result
looks like when it is actually worth something.

Hasan Adibara
