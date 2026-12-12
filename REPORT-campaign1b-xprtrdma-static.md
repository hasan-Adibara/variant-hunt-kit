# Campaign 1b addendum -- static sweep of the xprtrdma reply decode path

Author: Hasan Adibara
Date: 2026-12-12
Scope: net/sunrpc/xprtrdma (client-side reply decoding, rpc_rdma.c), current tree.
Discipline: lab-only. No vulnerability is claimed.

## Why this path

The NFS2ROOT class is unchecked consumption of attacker-shaped wire values in
state machines. The RPC-over-RDMA reply decoder is exactly that shape: a
remote peer sends chunk lists (read/write/reply) and inline payload, and the
client reconstructs its receive buffer from those numbers. A malicious or
compromised server is the attacker here -- client-side, so severity is
bounded by the trust model, but the code shape deserves a pass.

## Decode path reviewed

rpcrdma_decode_msg / _nomsg / _error -> decode_read_list (stub),
decode_write_list, decode_write_chunk, decode_rdma_segment,
decode_reply_chunk -> rpcrdma_inline_fixup.

## Candidates and eliminations

### C1. rpclen underflow (rpc_rdma.c ~1265)
`rpclen = rep->rr_hdrbuf.len - xdr_stream_pos(xdr)` then `rpclen &= ~3`.
If hdrbuf.len < stream position this underflows into a huge copy length and
rpcrdma_inline_fixup would read OOB from the receive buffer into rq_rcv_buf
pages (info leak into user-visible RPC data). ELIMINATED statically: the xdr
stream is initialized over rr_hdrbuf itself (rpc_rdma.c 1492), and every
chunk-list decoder advances only through xdr_inline_decode(), which returns
NULL at the buffer end. So xdr_stream_pos <= hdrbuf.len on any path that
reaches the subtraction, and the !rpclen check catches the zero case.

### C2. writelist sum overflow (decode_write_list ~1203)
`*length += chunklen` with attacker-set segment lengths. ELIMINATED: the
`first` flag rejects any second Write chunk, and a single chunk's segments
are each bounded by xdr_inline_decode() succeeding -- the loop cannot consume
more words than the buffer holds, so the sum is bounded by the receive
buffer size.

### C3. inline_fixup page copy (~1020-1050)
memcpy into kmap'd pages with npages derived from page_len bounded by
copy_len; copy_len bounded per C1. ELIMINATED.

## What this changes

Campaign 1b's top candidate remains gss_read_proxy_verf phase-2 page-index
handling (fixed upstream 2026-09-10). The xprtrdma client decoder is
statically clean against the class. Dynamic validation of the RDMA chunk
parsers (malicious server sending crafted chunk lists) still requires the
soft-RoCE lab -- that remains the queued next step and is the only way to
test what static review cannot see: RDMA placement semantics, MR lifecycle
and the frwr_ops paths.

## Net position across campaigns

- Campaign 1 (nfsd): variant sweep done; slot-table invariant documented;
  generation review-trap flagged.
- Campaign 2 (nfsd dynamic slots): 4 candidates, all eliminated; invariant
  documented for future sweeps.
- Campaign 1b (sunrpc): gss_read_proxy_verf confirmed fixed; xprtrdma client
  decode path eliminated statically; dynamic RDMA lab queued.
