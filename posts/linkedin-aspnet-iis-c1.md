I just ran my kernel-hunting method against a completely different codebase: the IIS integration of ASP.NET Core — a C++ module and a managed middleware talking to each other over hidden request headers.

The method is churn analysis. Clone with full history, rank the last ninety days of commits on the attack surface, and treat every recent fix as a candidate for an incomplete fix. What changed most recently is what has been fuzzed least. This time the list was short and sharp: a pairing-token exposure fix from September, a GC.KeepAlive added for a native handle, a pinned-buffer refactor in the HTTP.SYS response path, a first-request PathBase race, and one thing nobody had touched.

The pairing-token fix was the interesting one. It stops the module's shared secret from reaching application code — but only for one header, and only on the managed side. So I read the native strip loop: before the IIS module adds its own MS-ASPNETCORE-TOKEN to a forwarded request, it deletes every client-supplied header matching that prefix, case-insensitively, before setting its own. Then the managed removal call. Then the other secret headers: the Windows auth token header turns out to carry only a handle value valid inside the backend process, and reaching the code that parses it requires the pairing token in the first place. The fix holds, but proving that took the native code, the managed code, and both hosting models.

That read also surfaced the real finding of the week: the fix removes the pairing token from app-visible headers, but three sibling headers — the Windows auth token, the event marker, the client certificate — are never removed after consumption. The same commit that proves the maintainers care about this exposure class leaves its siblings behind. Exploiting a leaked handle value already requires code execution in the process, so it is a hardening note, not a vulnerability. I wrote it down that way.

The GC.KeepAlive was test code only. The pinned-buffer refactor is safe — statically pinned arrays on the Pinned Object Heap, with the lifetime contract documented in a comment. The in-process server never strips the MS-ASPNETCORE headers at all, and that turns out to be fine because the middleware that reads them is registered only for out-of-process hosting.

Five candidates, five closings, each ending in a specific mechanism, and one honest hardening note. The value of the method is that it transfers: nine campaigns in, the discipline of tracing a fix to its end — native and managed both — is the deliverable. All reports, per-candidate elimination reasoning, and the method itself are in the repository on my GitHub profile — variant-hunt-kit.

If you are hiring for senior offensive security work in the EU, this is what the work looks like on an unfamiliar stack: no noise, no manufactured severity, the trace attached.

Hasan Adibara
