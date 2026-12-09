# Campaign 1b -- net/sunrpc sweep + Q7 deep-dive

**Author:** Hasan Adibara -- Pentest Team Lead, Red Team & Web/Network Penetration Testing
**Date:** December 2026
**Companion:** REPORT-campaign1-nfsd.md (the fs/nfsd candidate map)
**Status:** CANDIDATE MAP ONLY, static analysis, nothing left the machine.

## The headline: the NFS2ROOT finder is still in this neighborhood

Q7 for net/sunrpc turned up a fact that reframes the whole campaign. The
September 2026 commit "SUNRPC: fix oversized GSS proxy token copy" --
a heap overflow in gss_read_proxy_verf() where a UDP datagram's oversized
linear head overran the token page array -- was authored by Jeremy Jean of
ANSSI. The same researcher who found CVE-2026-99362.

Read that as a signal: a top researcher, backed by a national CERT, is
sweeping sunrpc/nfsd and finding fresh bugs in 2026, twelve years apart, in
the same subsystem. The neighborhood is hot. For a variant hunter this is
not discouragement, it is a map with a compass: the class is
"copy loops whose length derives from the wire and whose page indexing
derives from buffer layout". Where that class lives, he has been; where it
lives in a corner he has not touched yet, that is the work.

## Target 1 -- gss_read_proxy_verf() phase 2 (highest priority)

The September fix rewrote the phase-1 copy (linear head -> token pages) to
page-sized chunks. The phase-2 loop -- request page array -> token pages --
was left structurally as it has been since 2019, and this one function has
now needed NINE separate fixes (2019, 2020, 2022, 2024 x2, 2025 x2,
2026 x2). Its remaining unexamined edges, for the lab:

1. pgfrom (source page index) is derived from rq_arg.page_base plus bytes
   copied so far, with no explicit bound against the rq_arg.pages array
   size. The only thing holding it in bounds is the earlier
   `inlen > xdr_stream_remaining(xdr)` check. If any request layout lets
   xdr_stream_remaining() span bytes that live in the TAIL kvec rather
   than the page array (receive-side tail is usually zero, but is it
   always? UDP fast path? GSS wrap?), the source index runs off the array.
2. The fix's own edge: a request where the linear head is exactly
   N * PAGE_SIZE -- to_offs lands exactly on the boundary; the loop bound
   handles it, but the interaction with page_base in phase 2 deserves a
   targeted repro, not a reading.
3. inlen == 0 was NULL-deref until Nov 2025. Zero-length and
   length == remaining boundary cases stay on the test list forever for
   this function.

Harness angle: rpc.gssd proxy INIT path over UDP with large tokens,
FAILSLAB enabled, on the KASAN VM from lab/vm-setup.md. The fuzzer's
EXCHANGE_ID phase exercises a sibling path; a gss proxy harness is a
small extension (rpcsec_gss flavor on the CREATE_SESSION sec_parms).

## Target 2 -- xdr_restrict_buflen() (cleared, documented)

The NFS2ROOT preflight fix leans on this function to cap the reply buffer.
Read line by line: the `newbuflen < buf->len` guard keeps xdr->end from
moving below xdr->p, and the > buflen no-op is monotone. Clean. Negative
results get written down too; this one matters because the newest fix in
nfsd trusts it.

## Target 3 -- xprtrdma receive chunk parsing (queued)

6,300 pattern hits across net/sunrpc put xprtrdma/svc_rdma_recvfrom in
the top tier: pre-auth, chunk-list parsing, a transport that ships
enabled in enterprise kernels but rarely carries production NFS traffic
-- exactly the Lane-2 profile (old, network-reachable, low review
pressure). Historical CVE density there is high. This is the next sweep
after the gss harness exists; it needs an RDMA-capable lab (qemu + a
soft-RoCE pair), which is a weekend of setup.

## Honesty note

Two of three targets here are still just well-reasoned suspicions. The
one concrete new artifact of this phase is the Q7 discovery about who is
hunting where -- which converts the campaign from "audit a subsystem" to
"audit the corners a strong researcher has plausibly not reached: the
page-array bound in a nine-times-broken function, and a transport
nobody runs".

-- Hasan Adibara
