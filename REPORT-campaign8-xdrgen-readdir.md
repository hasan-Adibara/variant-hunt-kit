# Campaign 8 — Full trace: v2 READDIR streaming encoder and the `rq_next_page` boundary

Author: Hasan Adibara
Method: churn analysis over the repository history (git log on `fs/nfsd/`),
then a line-by-line trace of the newest stateful code the history exposed:
the streaming directory reader (September 2026) and the xdrgen-generated
NFSv2 READDIR encoder (2026 campaign, ~25 commits).
Result: primary lead eliminated after a complete trace; one benign
accounting quirk documented. Negative result, defended.

## The lead

`nfs2_readdirok_encode_end()` (fs/nfsd/nfsxdr.c) hand-manages the reply
page tail:

	rqstp->rq_next_page = xdr->page_ptr + 1;
	if (xdr->p == xdr->end)
		rqstp->rq_next_page++;

The `+1` is novel: the equivalent nfs4 and nfs3 paths use only
`page_ptr + 1` (nfs4xdr.c:6807, nfs3proc.c:709/751). Hypothesis: on the
exact page boundary the counter runs one page ahead of reality, and
`svc_rdma_save_io_pages()` (`pages = rq_next_page - rq_respages`) then
pins a page slot that is NULL or stale — a NULL deref or stale-page UAF
in the RDMA Send path.

## The trace, step by step

1. **Ordering.** The generated encoder (nfs2xdr_gen.c:889-917) runs:
   entry loop → terminator (`xdrgen_encode_entry(xdr, NULL)`) →
   `encode_end` → eof bool. So at `encode_end` time exactly one word
   (eof) is pending. If `p == end`, eof will move `page_ptr` forward by
   one, and since the xdr primitives never touch `rq_next_page`, the
   manual `+1` pre-counts precisely that page. Correct, not accidental.

2. **First-entry cookie patch.** `nfssvc_encode_nfscookie` is called at
   index 0 with an unset `cookie_offset`. Traced: `encode_begin` zeroes
   it and the helper no-ops on `pos == 0`. Designed no-op, not a stale
   write into the reply buffer (rqst resp structs are per-thread and
   reused, so an unzeroed field would have been an attacker-reachable
   OOB write — it is zeroed).

3. **The failure path.** If the eof reservation fails, `encode_end` has
   already over-counted by one and `release_pages()` in the svcrdma
   ctxt path is not NULL-tolerant. But the budget math makes this
   unreachable: `encode_begin` sets
   `space_left = buflen - len - 8`, and each entry consumes
   `need = 4 + XDR_QUADLEN(namlen)` words from the budget while the
   physical encoder reserves only `3 + XDR_QUADLEN(namlen)` words. The
   budget over-reserves one word per entry, so the physical buffer
   always has headroom for the terminator and eof words when the budget
   runs out.

4. **Consumers.** `svc_rqst_replace_page` bounds-checks against
   `rq_page_end`; `svc_rqst_release_pages` NULLs every slot it releases,
   so a leftover stale pointer cannot survive to the next request on the
   thread.

## The quirk (documented, not a vulnerability)

The `need = 4 + XDR_QUADLEN(namlen)` budget decrement is one word larger
than the physical reservation per entry. Effect: v2 READDIR replies pack
one word fewer per entry than the buffer allows — a conservative
off-by-one that wastes bandwidth and slightly reduces entries per reply.
Functional inefficiency, no memory unsafety, no security impact.
Worth an upstream note alongside the xdrgen campaign, nothing more.

## Net position

Eight campaigns. The churn-based method (newest code first, diff between
commits, trace every contract across module boundaries) closed three
candidates in this campaign alone, one of which looked genuinely
dangerous until the budget arithmetic was pinned down. The negative
result stands because every elimination above names the exact mechanism
that keeps the code safe — the same standard the previous campaigns set.

Hasan Adibara
