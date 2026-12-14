# ASP.NET/IIS Campaign 1 — Churn analysis over dotnet/aspnetcore Servers/IIS + HttpSys

Author: Hasan Adibara
Method: same churn-based approach used for the kernel campaigns — clone with full
history, rank the last 90–120 days of commits on the attack surface
(`src/Servers/IIS`: ANCM native C++ + managed IIS integration; `src/Servers/HttpSys`),
treat every recent change and every fix as a candidate for an incomplete fix.
Base: a97abb2b23 (2026-12-13). Result: 5 candidates traced, 5 closed, 1 hardening
finding documented. Negative result, defended.

## Candidates

### C1 — Pairing-token exposure fix (b6b5b43928, 2026-09-23): is the fix complete?

The fix removes `MS-ASPNETCORE-TOKEN` from the request headers after validation and
stops logging its value. Completeness audit:

- Native side (OutOfProcessRequestHandler/forwardinghandler.cpp): ANCM strips every
  client-supplied header matching the `MS-ASPNETCORE` prefix (13-char case-insensitive
  match over unknown headers) BEFORE setting its own `MS-ASPNETCORE-TOKEN`
  (fReplace=TRUE). Strip-then-set ordering confirmed in GetHeaders(). Complete.
- Managed side: `Remove(MSAspNetCoreToken)` runs on the success path; the mismatch
  path rejects with 400 before the header can reach the pipeline. Complete.
- Other secret headers: `MS-ASPNETCORE-WINAUTHTOKEN` is set by ANCM only after
  `SetWindowsAuthToken` duplicates the token handle into the backend process; the
  managed `GetUser` duplicates it into a `WindowsIdentity` and closes the original.
  The header value is a handle valid only inside the backend process, and reaching
  `GetUser` requires the pairing token. Closed.

**Hardening finding (documented, not a vulnerability):** the new policy removes the
pairing token from app-visible headers, but `MS-ASPNETCORE-WINAUTHTOKEN`,
`MS-ASPNETCORE-EVENT`, and `MS-ASPNETCORE-CLIENTCERT` are never removed after
consumption. The team clearly cares about this class of exposure (this exact commit
proves it); the inconsistency is worth an upstream issue. Impact bound: exploiting a
leaked handle value already requires code execution inside the backend process.
Q-gate verdict: not a vulnerability.

### C2 — GC.KeepAlive for the request queue handle (c92c8d557e, 2026-11-11)

The commit adds `GC.KeepAlive(queueHandle)` — in FunctionalTests only. Test-lifetime
fix, no shipping code touched. Closed.

### C3 — SetDataChunkWithPinnedData refactor (ceb0eec49d, 2026-10-23)

Refactor moved the chunk terminator and CRLF from stack spans to two statically
pinned arrays on the Pinned Object Heap, handed to HTTP.SYS as long-lived
`HTTP_DATA_CHUNK`s. Verified: POH pinning makes the addresses stable for the process
lifetime; the GCHandle path for real data still pins until FreeDataBuffers releases
it (comment documents the contract). The one latent nit — `_ui64toa_s` into a 16-byte
buffer for a 16-hex-digit handle + NUL — fails safe (ERANGE → error path) and is
unreachable with real kernel handle values. Closed.

### C4 — Empty PathBase on first in-process request (4f8bb2b672, 2026-10-07)

Race between `HttpGetApplicationProperties()` at server start and configuration
capture; fix moves VirtualPath to options set at hosting-startup time. Functional
correctness only, no memory-safety or auth implication. Closed.

### C5 — In-proc handler never strips MS-ASPNETCORE-* headers

Verified: InProcessRequestHandler has no header-strip logic. Chased the
consequence: the `IISMiddleware` (which reads those headers) is registered only by
`UseIISIntegration`/`IISHostingStartup`, which run only for out-of-proc hosting
(ASPNETCORE_PORT environment). In-proc uses `UseIIS`/IISHttpServer, where Windows
auth flows through native IIS features, not through the request header. The missing
strip has no reachable consumer. Closed.

## Net position

First campaign on a managed/native hybrid surface after eight kernel campaigns. The
method transfers directly: the churn list surfaced a three-week-old security fix
whose completeness had to be earned by reading the native strip loop, the managed
removal call, and both hosting models' auth paths — not by trusting the commit
message. One upstream-worthy hardening note came out; nothing exploitable did.

Hasan Adibara
