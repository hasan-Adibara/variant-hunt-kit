# ASP.NET/IIS Campaigns 2–4 — ANCM native IPC, HttpSys internals, Data Protection crypto core

Author: Hasan Adibara
Method: churn analysis + line-by-line trace, same as campaigns 1–8.
Base: a97abb2b23 (dotnet/aspnetcore, 2026-12-13).
Result: 10 candidates traced, one real (already-fixed) availability bug audited to
completion, three hardening/behavioral observations documented. Negative result,
defended.

## Campaign 2 — ANCM native / out-of-process IPC

### C1 — CL+TE connection-close fix (aab7c9491e, 2026-05-14, HttpSys)

RFC 9112 upgrade: on Content-Length + Transfer-Encoding together, remove
Content-Length (kept as X-Content-Length) and force connection close. Completeness
audit: `IsChunked` requires chunked as the FINAL coding (LastIndexOf(',') handles
no-comma via -1 → whole span; trailing OWS/commas trimmed per RFC 9110 list
semantics). Non-final-chunked TE falls through to http.sys, which rejects unknown
codings at the parser level. KeepAlive=false propagates to both the managed
keep-alive decision and HTTP_SEND_RESPONSE_FLAG_DISCONNECT. An explicit
AllowKeepAliveAfterCLTE AppContext switch remains as a documented opt-out. Complete.

### C2 — ANCM response chunked hardening (73d6c2aff7, 2026-07-07)

`isChunkedTransferEncoding` (C++) mirrors the managed final-coding logic; the
forwarding handler now drops the response Transfer-Encoding header whenever the
final coding is chunked, since WinHTTP already de-chunked the body. Residual
observation: a non-final-chunked value ("chunked, gzip") still passes through
unchanged while the body may be de-chunked — but this is unreachable: Kestrel
forbids applications from setting response Transfer-Encoding, and WinHTTP does not
de-chunk when the final coding is not chunked. Documented, not exploitable.

### C3 — SetWindowsAuthToken IPC (serverprocess.cpp)

`DuplicateHandle(DUPLICATE_SAME_ACCESS)` into the backend process, handle value
passed via the (client-stripped) MS-ASPNETCORE-WINAUTHTOKEN header, closed by the
managed `GetUser` after duplication. **Hardening observation:** if IIS config
`forwardWindowsAuthToken=true` but the application disables
`ForwardWindowsAuthentication`, the per-request duplicated token handle in the
backend is never closed — a slow kernel token-object leak, config-mismatch
dependent. Worth a config-validation warning upstream.

## Campaign 3 — HttpSys internals

### C4 — Strict hardening startup failure (19a12658ec, 2026-07-13)

Channel-bind property now sets throwOnError only for HttpAuthenticationHardeningLevel.Strict.
Silent degradation of an explicit security guarantee was the bug; the fix is
minimal and correct.

### C5 — Request delegation lifecycle

`RequestContext.Delegate` guards against body-started and response-started states,
then `HttpDelegateRequestEx`. After success: `MarkDelegated` sets `_skipWrites` and
the abort flag, so the source cannot emit a competing response; the later
`ForceCancelRequest` targets a request id that http.sys invalidates at delegation
time, so it is a no-op — the delegated request cannot be killed by source cleanup.
No double-response window found.

### C6 — TLS channel binding token feature (1ae00e66ad)

Additive API; CBT delivery is gated by the hardening-level flags set on the URL
group (Legacy does not load the CBT). Consistent. Closed.

## Campaign 4 — Data Protection crypto core under the November 2026 perf campaign

The allocation-reduction series (70146/70187/70191/70192/70193) touched the
authenticated encryptors, the AAD template, and the time-limited protector — the
most security-sensitive 400 lines in the repo. This is where the campaign's one
confirmed finding lived.

### C7 — Empty-payload CNG GCM decrypt (df1348ba38, 2026-12-04) — REAL BUG, FIXED

The perf refactor introduced `outputSize <= 0` as the payload-length check, which
made every decryption of an empty payload throw CryptographicException —
Protect(empty) succeeded, Unprotect of the result failed, for roughly a month on
the CNG GCM path. Fixed Dec 4 (`< 0` plus a minimum-capacity pooled writer).
Completeness audit: `outputSize <= 0` remains in ManagedAuthenticatedEncryptor and
CbcAuthenticatedEncryptor, but CBC ciphertext is at least one block for any input
(PKCS#7), so zero-length output is unreachable for valid payloads — the stronger
check is correct there, not an oversight. Consistent.

### C8 — Nonce/key-modifier written into the output buffer (c342e77482)

Random generation now targets bounded spans of the output buffer instead of temp
arrays. Bounded slices cannot overflow; known-answer tests pin the output
byte-for-byte against the pre-refactor implementation. Safe.

### C9 — Lazy AAD template (c6f4231e58)

Thread-safety verified: null-template initialization is CAS-guarded, concurrent
builders converge on byte-identical templates, and the cached template is only
replaced (never mutated) on key change — unprotect callers keep private clones.
**Behavioral observation:** the constructor validates only the LAST purpose
eagerly. For chains built via CreateProtector(prev).CreateProtector(next) the
induction holds (each purpose was the newest purpose once), but
`CreateProtector(string[])` with a full array defers invalid-UTF8 detection for
non-final purposes from creation time to first Protect/Unprotect. An API-contract
change, not a security issue; worth an upstream note.

### C10 — TimeLimitedDataProtector span paths (396bd81b5d)

Stack buffers cleared in finally, pooled buffers cleared on return, the escaping
payload is a copy, expiration logic identical to the byte path. Nothing pooled
escapes. Safe.

## Net position

Four campaigns on a managed/native hybrid stack after eight kernel campaigns:
twelve candidates, every elimination tied to a specific mechanism, one confirmed
availability bug (already fixed upstream — audited to completeness), and three
hardening notes with concrete upstream value. The churn method keeps transferring:
the November perf campaign touching the crypto core was exactly where a month-old
empty-payload decrypt failure was hiding.

Hasan Adibara
