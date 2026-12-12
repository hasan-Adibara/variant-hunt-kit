# Campaign 4 report -- static sweep of the pNFS layout XDR surface (nfsd)

Author: Hasan Adibara
Date: 2026-12-12
Scope: fs/nfsd blocklayoutxdr.c, flexfilelayoutxdr.c, blocklayout.c
(layoutcommit consumer), nfs4xdr.c layout decoders, current tree.
Discipline: lab-only. No vulnerability is claimed.

## Why this target

Layout operations are the last nfsd request family where the server decodes
an attacker-shaped array of structs whose element count comes straight off
the wire (nr_iomaps, segcount, body_len). This is the same shape that
produced the NFS2ROOT class. The reachability bar is higher than the
pre-auth paths I swept in campaigns 1-3 -- LAYOUTCOMMIT requires a valid
layout stateid, which requires the server to have granted a layout first --
but the decode arithmetic itself deserves the same treatment.

## The decode contract, stated precisely

nfsd4_block_decode_layoutupdate (and the scsi twin) enforce an exact-size
couple before anything is trusted:

    len      = 4 + xdr_stream_remaining(xdr)      -- what the wire carries
    expected = 4 + nr_iomaps * PNFS_BLOCK_EXTENT_SIZE
    reject unless len == expected

Every per-extent field is then decoded with the xdr_stream_decode_*
family, which fails safe on stream exhaustion, and every offset/length is
mask-checked against the filesystem block size. The es field must be
exactly PNFS_BLOCK_READWRITE_DATA -- no unknown extent states accepted.

## Candidates examined and eliminated

### C1. u32 overflow in `expected` (blocklayoutxdr.c)

`nr_iomaps * PNFS_BLOCK_EXTENT_SIZE` is u32 arithmetic and CAN wrap: with
nr_iomaps ~ 2^32/44 (~97.8M), `expected` wraps back into the range a
1 MB inline request can satisfy, so the exact-length check alone does not
reject the input.

Eliminated at the next step, not at this one: the allocation is
`kzalloc_objs(*iomaps, nr_iomaps)`, which expands through
`__alloc_objs -> size_mul(sizeof(TYPE), COUNT)`. size_mul is the
overflow-checked saturating helper; a wrapped count either fails
size_mul outright or produces a ~6.2 GB kmalloc request that kmalloc
rejects immediately (no slab cache anywhere near that size; this is
kzalloc, not kvmalloc, so there is no vmalloc fallback to pressure).
The failure path is nfserr_delay with the partial iomaps freed. Net
effect: a wrapped expected costs the attacker nothing but a fast NULL.

Defense-in-depth note (not a bug): computing `expected` with
check_mul_overflow would remove the wrap entirely and make the invariant
local to the check instead of split between the check and the allocator.

### C2. `int nr_iomaps` truncation into the consumer

nfsd4_block_proc_layoutcommit receives `int nr_iomaps` from a u32.
A count > INT_MAX would arrive negative and could invert loop bounds in
nfsd4_block_commit_blocks. Unreachable: reaching INT_MAX extents requires
an allocation the allocator already refuses (C1), and the wire-side
exact-length check caps nr_iomaps at roughly 24k for a 1 MB payload
anyway. Eliminated as unreachable end-to-end.

### C3. scsi variant (nfsd4_scsi_decode_layoutupdate)

Same exact-length couple with PNFS_SCSI_RANGE_SIZE (16 bytes), same
kzalloc_objs allocation, decode via xdr_stream_decode_u64 with block-size
masks. Same analysis as C1/C2 applies with a larger wrap threshold
(2^32/16 ~ 268M elements). Eliminated.

### C4. flexfiles server XDR (flexfilelayoutxdr.c)

Server-side ff XDR is encode-only (layoutget/getdeviceinfo responses built
from server-internal state: one mirror, one DS, stringified uid/gid).
All space reservation goes through xdr_reserve_space, which fails safe on
nfserr_toosmall/resource. There is no attacker-controlled count on the
server-side ff decode path at all -- the decode side of flexfiles lives in
the client (fs/nfs/flexfilelayout), a different trust direction I do not
need for this campaign. Eliminated as a non-surface.

### C5. layoutreturn4 lrf_body_len and layoutupdate4 subsegment

Both bodies are extracted with xdr_stream_subsegment against the actual
remaining stream -- an over-long declared length fails the subsegment, an
under-long one leaves the stream bounded by the original compound. The
bodies are then handed to the per-layout decoders above. No independent
allocation is sized from the declared length. Eliminated.

## Verdict

The pNFS layout decode surface is statically clean against the NFS2ROOT
class. The exact-length couple plus the overflow-checked object allocator
close the classic count/size divergence, and the only u32 wrap in the
family (C1) is absorbed by the allocator with a clean error path. The
practical reachability of this whole surface is further limited by the
layout-stateid prerequisite.

## Net position across all campaigns

- Campaign 1  (nfsd core): sweep done; slot-table invariant documented.
- Campaign 2  (nfsd dynamic slots): 4 candidates eliminated; generation
  review-trap flagged.
- Campaign 1b (sunrpc client): gss_read_proxy_verf confirmed fixed; client
  RDMA decoder eliminated statically.
- Campaign 3  (svcrdma server): parse path eliminated statically;
  completion-time concurrency (page transfer state machine) is the
  remaining dynamic target -- concurrency harness shipped in lab/.
- Campaign 4  (pNFS layouts): decode family eliminated statically; C1
  documented as a defense-in-depth note, not a claim.

The static phase of this hunt is now complete across every nfsd/sunrpc
request family reachable in my tree. Everything further requires the KASAN
VM: nfs41-proto-fuzz.py, gss-proxy-harness.py, and the new
svcrdma-concurrency-harness.py, triaged through Q1-Q7.
