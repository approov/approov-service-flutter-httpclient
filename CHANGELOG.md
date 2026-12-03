## [3.7.0] - 2026-11-29

Entries marked **Breaking** need a source change. See [Upgrading from 3.5.x](README.md#upgrading-from-35x).

### Changed
- The package uses Approov SDK 3.7.0 on Android and iOS, where 3.5.8 used 3.5.3. A CocoaPods app adds the SDK pod from GitHub to its `Podfile`. See the [README](README.md#ios).
- The minimum versions are Android API level 23 and iOS 12.0.
- **Breaking:** `ApproovLogLevel` has the new values `INFO` and `DEBUG`. A `switch` over all values must handle them.
- The default logging level is now `INFO` (was `WARNING`).
- **Breaking:** An `ApproovException` that your own mutator hook throws while the package processes a request reaches your app as an `ApproovException` that names the hook. Your exception is in its `error`. The exceptions of the standard decisions keep their types.
- An error from the Approov SDK or a mutator hook while the package processes a request fails the request with an `ApproovException`. The original error is in its `error`.
- `NO_APPROOV_SERVICE` sends the token header with an empty token after any prefix, and the trace header when the SDK gives a trace ID.
- `setUseApproovStatusIfNoToken(true)` puts the status name in the token header. Under `CLOSE_FAILURE` it also lets `NO_NETWORK`, `POOR_NETWORK` and `MITM_DETECTED` go ahead.
- A failed token fetch only affects requests to your Approov API domains. Requests to other hosts are sent unchanged.
- The package sends a request that goes ahead after a `BAD_URL` token fetch, such as a request that is not `https`, as your app wrote it. It adds no token header, trace header, secure strings or signature.
- The package logs a secure string key left in a `BAD_URL` request as a warning. The debug line for a `BAD_URL` request shows the ARC and the rejection reasons that the SDK gives.
- A failed secure string fetch no longer fails the request. The status name replaces the key, such as `X-Api-Key: REJECTED`. `UNKNOWN_KEY` and an empty secure string leave the value as your app wrote it. See [secure strings](ADVANCED.md#secure-strings).
- Secure strings are substituted only over `https`. Each occurrence of a query parameter is substituted, and the rest of the query keeps its encoding. `substituteQueryParam` uses the same rules, without the `https` check.
- A request sent before `initialize` goes out without Approov protection, and the package logs a warning once. 3.5.8 threw an exception. A request sent while `initialize` runs waits for it, also when `initialize` leaves bypass mode.
- `getLastARC()` makes no token fetch. It returns the ARC of the last fetch, or `""`.
- The package protects a WebSocket upgrade request as it protects all other requests, with pins, the token and trace headers, secure strings and the signature. It does not change the WebSocket messages. See [limits](ADVANCED.md#limits).
- The package follows redirects itself. It protects each redirect for its own target with a new token, pin check, secure strings and signature. The headers that the package added are not sent to the target. `response.redirects` lists the redirects. See [redirects](ADVANCED.md#redirects).
- Logged URLs and exception messages leave out the user info, query and fragment.
- Message signatures take `created` and `expires` from `getServerAdjustedCurrentTimeMS()`.
- A request can carry the install and the account signature, as the members `install` and `account` of the `Signature` and `Signature-Input` headers. A signature that cannot be produced is left out.
- A missing install or account signature is logged as a warning once per isolate, and a request sent unsigned as an error once per isolate. Later ones are logged at debug level.
- An install signature that is not canonical DER is left out of the request.
- Message signing runs after `handleInterceptorProcessedRequest`, so the signatures cover its changes.
- `@target-uri` has no fragment, `@authority` puts an IPv6 host in brackets, and `@query` starts with `?`.
- Host factory keys match without regard to case.
- The `Signature-Base-Digest` debug header is a dictionary with a member for each signature.

### Added
- `ApproovServiceMutator.CLOSE_FAILURE`, the default, and `ApproovServiceMutator.ALWAYS_PROCEED`, which never fails a request because of its token fetch. See [what happens by default](ADVANCED.md#what-happens-by-default).
- `ApproovDefaultMessageSigning`, a service mutator that signs requests, with `combined([decisions])`, `setDefaultFactory` and `putHostFactory`. See [message signing](ADVANCED.md#message-signing).
- `SignatureParametersFactory.setUseInstallAndAccountMessageSigning()`, `setAddApproovTraceIDHeader(bool)` and `getAlgs()`.
- `ApproovService.getServerAdjustedCurrentTimeMS()`, the current time adjusted to the clock of the Approov servers. It throws `ApproovException` before `initialize` and in bypass mode, as `fetchToken` does.
- `ApproovService.setInstallAttributes(String)`.
- The names that all Approov packages use: `setTokenHeader`, `getTokenHeader`, `getTokenPrefix`, `setTraceIDHeader`, `getTraceIDHeader`, `isApproovServiceEnabled` and `isApproovProtectionEnabled`.
- `ApproovLogLevel.INFO` and `ApproovLogLevel.DEBUG`. The loggable token is logged at `DEBUG` only.
- `ApproovException.error`, the error that caused the exception.

### Deprecated
- `setApproovHeader`, `setApproovTraceIDHeader` and `getApproovTraceIDHeader`. Use `setTokenHeader`, `setTraceIDHeader` and `getTraceIDHeader`.
- `getMessageSignature`. Use `getAccountMessageSignature`.
- `ApproovLogLevel.TRACE`. Use `DEBUG`, which does the same.

### Removed
- **Breaking:** `setProceedOnNetworkFail` and `ApproovTokenFetchResult.proceedOnNetworkFail`. Use `ApproovServiceMutator.ALWAYS_PROCEED` or `setUseApproovStatusIfNoToken(true)`.
- **Breaking:** `prefetch()`. The SDK does the prefetch itself.
- **Breaking:** `setApproovInterceptorExtensions` and `getApproovInterceptorExtensions`. Use `setServiceMutator` and `getServiceMutator`.

### Fixed
- A request on a connection that the client made before its host had pins has nothing that the package adds. Under `CLOSE_FAILURE` it fails with `ApproovNetworkException`, and a retry uses a pinned connection. Under `ALWAYS_PROCEED` the package sends it as your app wrote it.
- The package substitutes secure strings for APIs added with `approov api -add <domain> -noApproovToken`.
- Within one isolate, each request's token is bound to the binding header value of that request. The last value of the header is used.
- Pins match a host without regard to case and a trailing dot.
- `http://` requests, and requests to hosts that you did not add to Approov, are no longer probed or blocked by pinning. This is also true when the SDK forces the pins.
- A factory whose parameters set no algorithm signs with the algorithms of the factory. An algorithm set in the base parameters is kept.
- On iOS, an SDK exception when `initialize` reports the package version is logged and does not stop the app.

## [3.5.8] - (21-August-2026)

> **Upgrade notes:**
> - `await ApproovService.initialize(config)` now completes only after the native initialization attempt finishes, and **throws `ApproovException` on failure** — previously it returned immediately and swallowed native failures. Wrap it in try/catch if you want to fall back to bypass mode (see README).
> - Every successful `initialize()`/re-initialize now **resets the runtime configuration** (custom mutator, header overrides, token binding, substitutions, exclusions, message signing, cached pinning certificates). Apply configuration **after** `await initialize(...)` returns; configuration applied before it is discarded.
> - **Mixed-quickstart apps:** the service layer no longer tolerates the native SDK reporting that it was already initialized with a *different* configuration. Previously that outcome was caught and ignored, so an app in which another Approov quickstart had already initialized the SDK with different parameters kept working; it now surfaces as an `ApproovException` from `initialize()`. Align the configuration strings.
> - **`setUseApproovStatusIfNoToken(true)` no longer allows a request to proceed.** It is now purely a backend-visibility control over the token header value. If you relied on it to keep requests flowing on `NO_NETWORK` / `POOR_NETWORK`, install a custom `ApproovServiceMutator` that overrides `handleInterceptorFetchTokenResult` for the statuses you actually want to allow — `MITM_DETECTED` should not be one of them.
> - **`NO_APPROOV_SERVICE` no longer sends an empty or prefix-only token header.** Backends that treated the mere presence of `Approov-Token` as evidence the layer ran must now either enable `setUseApproovStatusIfNoToken(true)` (which sends `NO_APPROOV_SERVICE` as the value) or stop relying on the empty header.
> - Message signing failures now **proceed unsigned** instead of aborting the request, except for a required body digest that cannot be generated and an unsupported/missing signing algorithm, which still abort; matches `approov-service-okhttp`. Backends enforcing signatures remain the enforcement point.

- **Log every substitution that leaves the placeholder in the request.** A skipped substitution sends the placeholder where a credential belongs and raises no exception, so the log is the only evidence the decision was taken, and previously there was none: a custom mutator declining was silent, and the empty-secure-string case logged at debug, which is below the `WARNING` default and therefore invisible in the field. `UNKNOWN_KEY` and an empty secure string now log at warning; any other status can only be skipped because a custom mutator overrode a policy that would otherwise have failed the request, so it logs at error naming the status.
- **Secure-string substitution now fails closed on `NO_APPROOV_SERVICE`.** Both the header and query paths previously skipped the substitution and forwarded the request with the placeholder still in the header, reporting no error, so the backend received the placeholder as the credential and the app never learned anything had gone wrong. The `NO_APPROOV_SERVICE` carve-out applies to the Approov **token** fetch, where proceeding without a token is a coherent degraded state that the backend can act on; there is no equivalent for a secret, because the only alternative to failing is sending a *wrong* secret rather than an absent one. Both paths now throw `ApproovException`, matching `approov-service-okhttp`, `approov-service-urlsession` and `approov-service-nsurlsession`. Apps that would rather proceed can override the substitution handlers on a custom mutator. Note the consequence: during an Approov outage, requests carrying a configured substitution header now fail instead of going out with the placeholder.
- **Fix mixed-case staged signing headers leaking a superseded value onto the wire.** `ApproovSigningContext` lowercases its header keys, but the client staged them case-sensitively, so a custom factory that touched the same header under two spellings (`addHeader('X-Foo', …)` then `setHeader('x-foo', …)`, in either order) staged two entries whose replay no longer reproduced the single entry the signature covered: the request went out with both the current and the superseded value while the signature covered only the current one, and the backend could never verify it. Staging is now keyed by the lowercased name, preserving the first casing seen for the wire header. Reachable only from a custom `SignatureParametersFactory`; no effect on the default factory. Covered by a wire-level test rather than a signing-context assertion, since the context was never the broken half.
- **`setProceedOnNetworkFail()` is now an obsolete no-op** (matching `approov-service-okhttp`). The argument is ignored and no default handler reads it, so `NO_NETWORK` / `POOR_NETWORK` / `MITM_DETECTED` now fail closed on every path: the token fetch and header/query substitution all throw `ApproovNetworkException`. The flag was a single global switch across every network-related status, so it could not proceed on "no network" without also proceeding on `MITM_DETECTED` — continuing after the SDK detected interception, potentially before dynamic pins had been received. Express the policy per status instead by overriding `ApproovServiceMutator.handleInterceptorFetchTokenResult` (or the substitution handlers) and installing it with `setServiceMutator`. `ApproovTokenFetchResult.proceedOnNetworkFail` is deprecated and always false.
- **Fix `setUseApproovStatusIfNoToken(true)` acting as a fail-open escape hatch on network and MITM statuses.** The default mutator returned `true` for `NO_NETWORK` / `POOR_NETWORK` / `MITM_DETECTED` whenever the flag was set, so enabling a backend-visibility feature silently allowed requests to continue after the SDK had reported detected interception. The default mutator now throws `ApproovNetworkException` for those three statuses unconditionally: the default mutator is fail-closed for every status except `SUCCESS` and `NO_APPROOV_SERVICE`. The flag now only controls what is put in the token header, never whether a request proceeds. The status-fallback injection path is unchanged and remains reachable for a custom mutator that deliberately overrides `handleInterceptorFetchTokenResult` and returns `true`.
- **Fix an empty or prefix-only `Approov-Token` header being sent on `NO_APPROOV_SERVICE`.** With the status fallback disabled the layer emitted `Approov-Token:` (or `Approov-Token: Bearer ` with a prefix configured). Empty token and trace values must be omitted rather than sent as empty-valued or prefix-only headers, with status evidence provided by `setUseApproovStatusIfNoToken(true)` instead. The header is now omitted entirely when no token is available, and `NO_APPROOV_SERVICE` joins the status-fallback allowlist so the status name is injected only when that flag is on. The trace-ID header already omitted itself when empty and is unchanged.
- **Fix `NO_APPROOV_SERVICE` turning an Approov outage into a hard request failure for apps using secure-string substitution.** The default mutator continues on this status, so `_updateRequest` proceeded into the substitution loop, where `NO_APPROOV_SERVICE` fell through to the `default:` case and threw `ApproovException`, so every request carrying a configured `addSubstitutionHeader` / `addSubstitutionQueryParam` placeholder failed whenever the Approov service was unavailable, where the previous release forwarded the request unmodified. Both substitution handlers now return `false` for this status, skipping the substitution and leaving the original placeholder in place, so the request is forwarded with only the available artifacts.
- **Fix in-flight requests being failed by a rejected re-initialization.** `initialize()` published the in-flight attempt as the future every `_requireInitialized()` caller awaits before that attempt had been resolved, so an app protecting traffic with config A that called `initialize(configB)` (a config-refresh path, for example) failed every concurrent request with the native rejection of config B, even though the layer remained fully functional under config A. The attempt is now published only when Approov protection is not already active; while it is, `_requireInitialized()` keeps resolving against the still-valid initialization for the whole duration of the attempt. Two cases are deliberately unchanged and still gate traffic on the attempt: a first initialization, so a failed attempt stays observable and `_requireInitialized()` rethrows the original root-cause error rather than the generic "has not been initialized" message; and the "empty config → valid config" upgrade out of bypass mode, so requests issued during `await initialize(realConfig)` wait for it rather than going out unprotected. Bypass mode reports itself as initialized, so the distinction is protection being active, not the initialized flag.
- Move the post-initialization state reset so it sits immediately before the state commit, with nothing that can throw in between. Previously the reset ran, then the platform method-call handler was installed, then `_isInitialized` / `_initialConfig` were committed, all inside a `try` that rethrows as `ApproovException`, so a failure in that window wiped the runtime configuration while `_initialConfig` still named the previous config.
- Fix a misleading log line that reported "fallback token header injected" — printing `null` as the value — on any non-`SUCCESS` status that set a token header key. It now fires only when a fallback value was genuinely injected, and names the header it was written to.
- Expose **`getInstallMessageSignature(message)`** publicly, completing the common service-layer interface. The plumbing already existed privately and in both native plugins; only the public entry point was missing, so callers could not sign with the install key outside the automatic interceptor path. Returns base64 of the raw 64-byte ECDSA r||s form, converted from the platform SDK's DER output, which is what an RFC 9421 `ecdsa-p256-sha256` verifier expects. Guarded like its siblings: `ApproovException` in bypass mode, or when the platform cannot produce a signature. Verified on device on Android and iOS: 64 bytes decoded, and distinct messages produce distinct signatures.
- Report the service-layer **version** in the SDK user property. Initialization previously sent the bare `approov-service-flutter-httpclient`, so attestation records could not distinguish one release from another; it now sends `approov-service-flutter-httpclient/<version>`, matching how `approov-service-okhttp` reports. `ApproovService.serviceLayerVersion` exposes the value, and a unit test fails if it drifts from `pubspec.yaml`.
- Fix message signing running after a token fetch that returned `SUCCESS` with **no token**. Both signing artifacts come from the token itself: install signing is verified against the public key it carries, and account signing uses its `mskid` claim. Signing headers produced without them cannot be verified by any backend, so the request now proceeds unsigned and logs why. The token header already required a non-empty token; the signing gate did not.
- Fix the iOS certificate-collection session leaving non-server-trust authentication challenges uncompleted. The delegate returned without calling the completion handler, so `URLSession` waited for a disposition and the certificate fetch stalled until it timed out. Unhandled challenges now use `NSURLSessionAuthChallengePerformDefaultHandling`, the valid fallback. Pre-existing, unrelated to the SwiftPM work.
- Fix an **empty** secure string overwriting the placeholder it was meant to replace. Both substitution paths only checked for `null`, so a defined-then-deleted secure string produced an empty or prefix-only header (`Bearer ` on the wire) and rewrote a query parameter to `key=`, destroying the placeholder the backend needs to see. Both now require a non-empty value and leave the original in place otherwise, logging that the substitution was skipped, matching `approov-service-retrofit`. Applies to the automatic paths and to `substituteQueryParam()`.
- Fix secure-string substitution reaching URLs the SDK does not protect. Two paths were affected: the default mutator returned `true` for `UNPROTECTED_URL`, which let **header** substitution run after the token fetch, and automatic **query** substitution ran before any token fetch could classify the URL, because `dart:io` fixes a request's URI at `openUrl()` time. Either could resolve a secure string into a request bound for a host Approov neither tokenizes nor pins. The default mutator now returns `false` for `UNPROTECTED_URL` (joining `UNKNOWN_URL`, and matching `approov-service-okhttp`), and query substitution now runs only when a pre-open classification positively confirms the URL is protected: any other outcome, including a network failure or an internal error, suppresses it. A custom mutator overriding `handleInterceptorFetchTokenResult` can opt **header** substitution back in, but **not** automatic query substitution: that is gated by the pre-open URL classification, which runs before any mutator is consulted and requires a confirmed `SUCCESS`. Apps that need a query parameter substituted regardless can call `substituteQueryParam()` explicitly.
- Document that the config-taking constructors `ApproovHttpClient([config])` and `ApproovClient([config])` cannot report an initialization failure to the caller: a constructor cannot await, so `initialize()`'s new asynchronous throw is not catchable around construction. The failure is retained and rethrown from the first request through the client, and the pending error no longer surfaces as an unhandled asynchronous error. Prefer `await ApproovService.initialize(config)` before constructing the client, which is the pattern the README documents.
- Add `isInitialized()` and `isApproovEnabled()` public API methods (Dart, Android, iOS).
- Fix native initialization state being tracked **per `FlutterEngine`** rather than per process. The plugin instance is created once per engine, so an app with a second engine (background fetch, alarm or geolocation plugins) saw "not initialized" there while the process-wide Approov SDK was initialized and protecting traffic — and the Dart layer read that as "native unprotected" and committed real bypass mode, silently dropping token injection and pinning for every request from that engine. The state is now held in a process-wide static on both platforms (matching `approov-service-okhttp`), and `isInitialized()`/`isApproovEnabled()` are answered from it.
- Query the native state over the background method channel when the foreground channel cannot answer, so `isInitialized()`/`isApproovEnabled()` and the empty-config protection probe fall back to a second route rather than treating one failed probe as an established state. This is defence in depth, not a fix for an observed defect: every other native call in the package uses the foreground channel unconditionally and works from background isolates. When neither channel answers, bypass is assumed and now logged at error level rather than passed over silently.
- Document the bypass-mode contract in `REFERENCE.md`: the guarded methods do not behave uniformly (throw / empty map / empty string / no-op / pass-through), and that difference is now stated per method.
- Document that the `comment` argument is forwarded unchanged to the native SDK.
- Guard the iOS `initialConfig` argument against `NSNull`, as the `comment` and `updateConfig` arguments already are: `-[NSNull length]` is an unrecognised selector and would crash rather than read as empty.
- Fix `initialize('')` (empty configuration string) to actually enter bypass mode — initializes the service layer without calling the native Approov SDK, instead of throwing. Previously this would fail with a native exception surfaced as a Dart `PlatformException`, contradicting documentation that claimed bypass-mode support.
- Fix `initialize()` re-initialization guard to allow the "empty config → valid config" upgrade transition and to silently ignore a "valid config → empty config" downgrade attempt, instead of throwing in both directions.
- Fix initialization to await the current native initialization attempt, preserve `null` comments when forwarding to native, forward every non-empty config to the native SDK, and preserve existing service-layer state when native initialization fails.
- Reset runtime service-layer configuration after every successful initialization/re-initialization, including custom mutators, header overrides, token binding, substitutions, exclusions, message signing, and cached pinning certificates.
- Fix bypass mode (empty configuration string) to genuinely behave as a plain, unprotected network client end-to-end, matching `approov-service-react-native`'s pattern: the core request pipeline now skips token injection, pinning, and secure string substitution entirely for every request, and every other public method that talks to the native SDK directly (`precheck`, `getDeviceID`, `fetchToken`, `getMessageSignature`, `getAccountMessageSignature`, `fetchSecureString`, `fetchCustomJWT`, `setDevKey`, `getPins`, `setDataHashInToken`, `substituteQueryParam`) now fails cleanly with `ApproovException("Approov is not enabled")` (or a safe no-op/empty default, where that is the correct behavior) instead of crashing with a native exception. Previously only `initialize('')` itself worked; every other entry point still reached the uninitialized native SDK.
- Fix a cross-thread race on iOS between the background-channel `initialize` write and the foreground-channel `isInitialized`/`isApproovEnabled` reads of the same state, matching the equivalent Android fix (`volatile` fields).
- Fix automatic token binding to await `setDataHashInToken(...)` before fetching the bound Approov token.
- Fix message signing fallback behavior so signing and serialization failures fail open, while required body-digest failures and unsupported algorithms still fail closed.
- Fix Structured Fields date serialization conformance for syntactic min/max date values.
- Fix a race where overlapping failed re-initialization attempts could leave a healthy, successfully initialized service throwing a stale initialization error from every API call: a failed attempt now restores a freshly resolved initialization future (never a captured earlier one) whenever a successful initialization is in effect.
- Fix a state desynchronization window where a failure in the post-initialization telemetry call (`setUserProperty`) failed the whole `initialize()` after the native SDK had already committed — leaving Dart in bypass while native was protected. The Dart state now commits immediately after native success and the telemetry call is best-effort (matches `approov-service-okhttp` ordering).
- Fix a cross-isolate divergence where a fresh isolate (or hot restart) calling `initialize('')` while the process-wide native layer was already protected would commit bypass mode locally — silently skipping pinning and token injection for that isolate's requests while `isApproovEnabled()` reported `true`. The Dart layer now queries native and adopts protected mode.
- Fail-closed message signing classification now uses typed exceptions (`RequiredBodyDigestException`, `UnsupportedSignatureAlgorithmException`, both exported) instead of error-message string matching; a params object with a *missing* algorithm identifier now also fails closed, matching `approov-service-okhttp`. Custom `SignatureParametersFactory` implementations can throw `RequiredBodyDigestException` to force an abort.
- Fix staged message signing header application to preserve multi-value header adds from custom factories (previously collapsed to the last value, producing signatures the server could never verify). Note: as in `approov-service-okhttp`, when signing fails open the request goes out without `Content-Digest` (signing-related headers are staged and only applied on success).
- Log (rather than silently discard) the native SDK's already-initialized result on a same-config re-initialization, on both platforms.
- Raise the `logger` dependency lower bound to `^2.1.0` (`DateTimeFormat` is used and was added in 2.1.0).
- Deprecate `prefetch()` — it is now a no-op, matching the rest of the Approov service layer family (`approov-service-retrofit`, `approov-service-urlsession`, and others). The Approov SDK manages prefetching automatically; the explicit prefetch call is redundant.

## [3.5.7] - (27-July-2026)
- Add Swift Package Manager (SPM) support for iOS, alongside continued CocoaPods support.
- Move iOS native sources from `ios/Classes` to `ios/approov_service_flutter_httpclient/Sources/approov_service_flutter_httpclient` per Flutter's plugin SPM layout.
- Fix the podspec version, which had drifted to `3.5.5` while the package released 3.5.6, so a CocoaPods consumer resolved a pod version behind the pub.dev release. `s.version` is now stamped to match the package version.
- Restructure the documentation into `README.md`, `USAGE.md` and `REFERENCE.md`, matching the layout used by `approov-service-okhttp`.

## [3.5.6] - (05-March-2026)
- Add `ApproovServiceMutator` support across fetch APIs, request mutation flow, and pinning gate callbacks.
- Add request mutation models: `ApproovRequestMutations`, `ApproovRequestSnapshot`, `ApproovTokenFetchResult`, and `ApproovTokenFetchStatus`.
- Add `setServiceMutator()` / `getServiceMutator()` plus deprecated alias methods for naming parity.
- Add service-layer logging controls: `ApproovLogLevel` with `OFF`, `ERROR`, `WARNING`, `TRACE` and `setLoggingLevel()` / `getLoggingLevel()`.
- Add detailed TRACE diagnostics for platform-channel method calls, timing, and failures (with sensitive-value redaction).
- Add automatic query substitution APIs: `addSubstitutionQueryParam()` and `removeSubstitutionQueryParam()`.
- Add `setUseApproovStatusIfNoToken(bool)` and `getUseApproovStatusIfNoToken()` to control token-header status fallback behavior.
- Add interceptor token-header fallback injection for allowlisted statuses when no token is available: `NO_NETWORK`, `POOR_NETWORK`, `MITM_DETECTED`.
- Preserve mutator-first decision ordering: fallback injection only occurs when `handleInterceptorFetchTokenResult(...)` allows continuation.
- Ensure configured token header name and prefix from `setApproovHeader(...)` apply equally to JWT and status fallback values.
- Propagate Approov trace IDs to request headers.
- Update `USAGE.md` and `REFERENCE.md` with status-fallback behavior, defaults, allowlist, and mutator interaction.
- Restructure docs to OkHttp-style layout with `README.md`, `USAGE.md`, and `REFERENCE.md`.
- (fix) Don't throw exception on missing public key
## [3.5.5] - (17-December-2025)
- Updates Approov IOS SDK to 3.5.3
- Add a capability to retrieve an ARC(Attestation Response Code) via getLastARC()
- Add a capability to retrieve pins from the Approov SDK via getPins().

## [3.5.4] - (05-December-2025)
- Ensure compatibility with Flutter 3.29+ threading model changes.

## [3.5.3] - (25-November-2025)
- Update Android SDK to version 3.5.3

## [3.5.2] - (12-November-2025)
- Update platform SDK to version 3.5.2
- HTTP Message Signing Support

## [3.5.1] - (31-July-2025)
- Update platform SDK to version 3.5.1

## [3.5.0] - (31-July-2025)
- Update platform SDK to version 3.5.0

## [3.4.2] - (2025-May-20)
- Async service initialize function now returns a future to enable awaits
- Fix pub.dev listing to link to the correct github repo

## [3.4.1] - (2025-May-09)
- Support calling Approov from main isolate and any background isolate
- Performance improvements
- Allow reinitialization with the same configuration
- Edge case bug fixes
- Align major and minor version with native SDK

## [0.0.5] - (2025-Feb-26)
- Updated readme. 
- First published to pub.dev
- Update iOS native pod package to 3.3.1
