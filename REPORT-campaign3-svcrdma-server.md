# Campaign 3 report -- static sweep of the server-side svc_rdma parse path

Author: Hasan Adibara
Date: 2026-12-12
Scope: net/sunrpc/xprtrdma server side -- svc_rdma_recvfrom.c,
svc_rdma_pcl.c, svc_rdma_rw.c, current tree.
Discipline: lab-only. No vulnerability is claimed.

## Why this target

Campaign 1b covered the client-side RDMA reply decoder, where the attacker
is a malicious server. The server side inverts the trust relationship: any
client that can reach port 20048 sends RDMA_MSG transport headers whose
chunk lists are parsed pre-authentication. If the NFS2ROOT class (unchecked
consumption of attacker-shaped wire values) survives anywhere in the sunrpc
stack, this is where it would live.

## The defense, stated precisely

The tree reviewed is the post-5.15 "pcl" (page-cache list) rewrite. Its
budget model is complete and layered:

1. Per-segment: `length > maxlen` rejected, where maxlen is
   rc_maxpages << PAGE_SHIFT (xdr_count_read_segments).
2. Per-list: `PAGE_ALIGN(total_len) > maxlen` rejected -- segments cannot
   sum past the page budget by accumulation.
3. Write chunks: segcount range-checked (`segcount == 0 ||
   segcount > rc_maxpages` rejected) BEFORE the size is used in an
   xdr_inline_decode allocation of the inline extent.
4. Positions: pcl_check_read_chunk_positions validates every read chunk's
   position against the actual remaining inline length and the call-chunk
   bound, with underflow-safe ordering (`chunk->ch_position - total_read >
   bound` on unsigned arithmetic).
5. DMA stage: svc_rdma_build_read_segment re-checks with
   check_add_overflow and an explicit page-overrun guard against
   rq_maxpages before each WR is posted.

## Candidates examined and eliminated

### C1. rdma_read budget bypass via position-0 (call) chunks
Position-0 segments bypass the inline stream and become the call payload.
Eliminated: they are counted into rc_call_pcl, their total is covered by
the same maxlen budget, and pcl_check_read_chunk_positions sets bound =
chunk->ch_length for the call chunk before validating read positions
against it.

### C2. rc_readbytes accumulation (svc_rdma_build_read_chunk)
`head->rc_readbytes += segment->rs_length` per segment; a failed segment
breaks before accumulation. Bounded by the validated list budget. No
unchecked consumer found downstream: svc_rdma_read_complete_one/multiple/
pzrc construct rq_arg from rc_saved_arg plus page data already gated by
the same budget.

### C3. Page transfer in svc_rdma_read_complete
`release_pages(rqstp->rq_pages, ...)` then wholesale replacement by
rc_pages with `rc_page_count = 0` to prevent double-put. Reviewed for a
refcount trap (double-release on error paths between posting RDMA reads
and completion). The completion handler queues to sc_read_complete_q under
sc_rq_dto_lock, and recvfrom consumes under the same lock; the page-put
release happens once per consumed ctxt. Static review found no double-put
window, but note this as the one place where dynamic concurrency testing
adds real value -- the lock ordering between XPT_DATA clearing,
sc_send_release_list and read-complete consumption is the most intricate
state machine in this file.

### C4. svc_rdma_get_inv_rkey segment iteration
Pure read-only iteration over validated pcl lists; inv_rkey selection is
first-distinct-or-zero. No memory-safety exposure.

## Verdict

The server-side RDMA parse path is statically clean against the NFS2ROOT
class. The budget model is complete in the sense that matters for this
class: every attacker-supplied count is bounded before first use, every
accumulation is budget-checked, and the unsigned comparisons are ordered
underflow-safely. Where the class could still hide is not in parsing but
in completion-time concurrency (C3) and RDMA memory-region semantics --
both reachable only through the dynamic lab.

## Net position across all campaigns

- Campaign 1 (nfsd): sweep done; slot-table invariant documented.
- Campaign 2 (nfsd dynamic slots): 4 candidates eliminated; generation
  review-trap flagged.
- Campaign 1b (sunrpc client): gss_read_proxy_verf confirmed fixed;
  client RDMA decoder eliminated statically.
- Campaign 3 (svcrdma server): parse path eliminated statically; the
  remaining surface is completion-time concurrency, which requires the
  soft-RoCE lab and a two-thread harness (concurrent RPCs with read
  chunks, plus teardown interleaving). That harness design is the next
  deliverable.
