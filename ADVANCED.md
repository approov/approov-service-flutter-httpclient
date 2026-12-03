# Advanced Options

The `approov_service_flutter_httpclient` package works through an `ApproovHttpClient`, which replaces the `dart:io` `HttpClient`, or an `ApproovClient`, which replaces a `package:http` `Client`. After you call `ApproovService.initialize` with your account ID, the client adds an Approov token to each request to your API domains. The token is a signed JWT that provides proof of attestation, which your backend can check.

A standard integration needs nothing from this document. You add the dependency, initialize, and use the client, as the [README](README.md) shows. The options below change the defaults. You can find every method used in this document in [REFERENCE.md](REFERENCE.md).

## What each request carries

What the package adds to a request depends on the kind of host and on the result of the token fetch for the request:

| Request goes to | Token fetch status | What the package adds |
| :--- | :--- | :--- |
| an API domain you added to Approov | `SUCCESS` | the token header, and the trace header when the SDK gives a trace ID. Your secure strings, or the status of each one that could not be fetched. The signatures, if you install [message signing](#message-signing). A pinned connection. |
| a secrets-only API domain, added with `approov api -add <domain> -noApproovToken` | `UNPROTECTED_URL` | your secure strings, or the status of each one that could not be fetched. A pinned connection. No token or trace header, and no signatures. |
| a host that you did not add to Approov | `UNKNOWN_URL` | nothing. The connection uses the device trust store only. |
| an API domain you added to Approov | a failure status | depends on the [service mutator](#what-happens-by-default) |
| a host that you did not add to Approov | a failure status | nothing. The request is sent unchanged. |

Your API domains are the hosts in the pin set of your Approov configuration. The package compares hosts without regard to case and to a trailing dot.

The headers your backend can receive:

* `Approov-Token` carries the Approov token. After a failed token fetch that the mutator lets go ahead, it holds an empty token after any prefix. With `setUseApproovStatusIfNoToken(true)` it holds the status name. HTTP removes trailing spaces from a header value, so a prefix such as `Bearer ` arrives as `Bearer` when the token is empty.
* `Approov-TraceID` carries the trace ID when the SDK gives one. It is an optional debug header.
* `Signature` and `Signature-Input` carry the signatures, if you install [message signing](#message-signing).

## What happens by default

For each request that it processes, the package fetches an Approov token for the request URL. Then it applies the decisions of the installed service mutator. The package does not process a request before `initialize`, in [bypass mode](#bypass-initialization), or to an [excluded URL](#excluding-urls).

The package gives you these standard mutators:

* `ApproovServiceMutator.CLOSE_FAILURE` is the default. A failed token fetch to one of your API domains fails the request in the app, with the same exception types as 3.5.x.
* `ApproovServiceMutator.ALWAYS_PROCEED` never fails a request because of its token fetch. The request is sent and your backend decides.
* `ApproovServiceMutator.DEFAULT` is the same object as `CLOSE_FAILURE`. `setServiceMutator(null)` puts it back, and so does each `initialize` that succeeds.

To always proceed:

```dart
ApproovService.setServiceMutator(ApproovServiceMutator.ALWAYS_PROCEED);
```

| Token fetch status | `CLOSE_FAILURE` (default) | `ALWAYS_PROCEED` |
| :--- | :--- | :--- |
| `SUCCESS` | proceeds with the token, any trace header, the secure strings and any signatures | same |
| `UNPROTECTED_URL` | proceeds with the secure strings only, no token or trace header | same |
| `UNKNOWN_URL` | proceeds unchanged | same |
| `NO_APPROOV_SERVICE` | proceeds with an empty token header (or the status), any trace header and no secure strings | same |
| `NO_NETWORK`, `POOR_NETWORK`, `MITM_DETECTED` | fails with `ApproovNetworkException`, which your app can retry. With `setUseApproovStatusIfNoToken(true)` it proceeds with the status in the token header | proceeds with an empty token header (or the status), any trace header and no secure strings |
| `BAD_URL`, such as for a URL that is not `https` | fails with `ApproovException` | proceeds unchanged |
| any other status, such as `INTERNAL_ERROR` | fails with `ApproovException` | proceeds with an empty token header (or the status), any trace header and no secure strings |

This table applies to your API domains only. A failed token fetch for any other host sends the request unchanged under both standard mutators. A request that goes ahead after a failed token fetch is not signed.

A request on a connection made before its host had pins has the same decision as `BAD_URL`, and your own mutator sees `BAD_URL` for that `https` URL. Under `CLOSE_FAILURE` the request fails with `ApproovNetworkException`, so your app can retry it on a pinned connection.

Under both mutators, these still fail the request:

* a connection that fails the [pinning check](#connection-validation)
* an abort that your own mutator asks for
* a [message signing configuration error](#signing-failures)
* an error from the Approov SDK, or from a mutator hook, while the package processes the request. The request fails with an `ApproovException`.

## Message signing

Message signing adds HTTP message signatures (RFC 9421) to a request. It is **off unless you install it**.

### Install the signer

`ApproovDefaultMessageSigning.combined()` gives a signer that adds two signatures to each request that carries a valid Approov token:

* `install`, an `ecdsa-p256-sha256` signature with a key unique to the app installation
* `account`, an `hmac-sha256` signature with the account key that the SDK receives when the app passes attestation

```dart
await ApproovService.initialize("<your-approov-account-id>");
ApproovService.setServiceMutator(ApproovDefaultMessageSigning.combined());
```

The signer is a service mutator. It makes the decisions of the mutator that you give to `combined`, or `CLOSE_FAILURE` if you give none. To sign and always proceed:

```dart
ApproovService.setServiceMutator(
    ApproovDefaultMessageSigning.combined(ApproovServiceMutator.ALWAYS_PROCEED));
```

Installing another mutator, `setServiceMutator(null)` or a successful `initialize` removes the signer. So install it after each `initialize`.

The package signs a request only when its token fetch status is `SUCCESS` and the token is not empty. A request can go ahead after a failed token fetch, with an empty token or the status in the token header. The package does not sign it. A backend cannot check a signature without a valid token. A request with no token header, such as an `UNPROTECTED_URL` request, is not signed.

The package signs after the `handleInterceptorProcessedRequest` hook, so the signatures cover the changes that the hook makes. To combine the signer with decisions of your own, make your changes in your own `handleInterceptorProcessedRequest` first, and then call the signer's `handleInterceptorProcessedRequest`.

Your backend can check the install signature only if the Approov token carries the install public key. Turn that on for your account with `approov policy -setInstallPubKey on`. See [installation message signing](https://docs.approov.io/operations/message-signing/installation/) and [account message signing](https://docs.approov.io/operations/message-signing/account/).

### Factories

A `SignatureParametersFactory` sets what each signature covers. `combined()` uses `SignatureParametersFactory.generateDefaultFactory().setUseInstallAndAccountMessageSigning()`. The default factory covers:

* `@method` and `@target-uri`
* the token header
* `authorization`, `content-length` and `content-type` when the request has them
* a SHA-256 `content-digest` of the body when the package can calculate it
* `created`, and `expires` 15 seconds later

To use another factory, set it on the signer. You can also set a factory for one host:

```dart
final signer = ApproovDefaultMessageSigning.combined()
  ..setDefaultFactory(SignatureParametersFactory.generateDefaultFactory()
      .setUseInstallAndAccountMessageSigning()
      .addOptionalHeaders(["x-request-id"]))
  ..putHostFactory("api.example.com",
      SignatureParametersFactory.generateDefaultFactory().setUseAccountMessageSigning());
ApproovService.setServiceMutator(signer);
```

A factory produces one of these:

* `setUseInstallMessageSigning()`: the install signature only. `generateDefaultFactory()` starts in this state.
* `setUseAccountMessageSigning()`: the account signature only. A new `SignatureParametersFactory()` starts in this state.
* `setUseInstallAndAccountMessageSigning()`: both, as members of the same `Signature` and `Signature-Input` headers, over the same covered components.

The default factory does not cover the trace ID header. To cover it, call `setAddApproovTraceIDHeader(true)` on the factory.

If the base parameters of a factory set an algorithm, the package signs with that algorithm only.

### enableMessageSigning

`ApproovService.enableMessageSigning(defaultFactory: ..., hostFactories: ...)` works as in 3.5.x. Without a `defaultFactory` it uses `generateDefaultFactory()`, which gives the install signature only. `disableMessageSigning()` turns it off. Use `enableMessageSigning` or the signer, not both. If you configure both, the signer signs and the package logs a warning once.

### Body digest

The package calculates `content-digest` from a body that your app writes with `write`, `add` or `writeAll` before `close`. A body that your app sends with `addStream` has no digest. `ApproovClient` always sends the body as a stream, so its requests have no digest.

To make the digest required, call `setBodyDigestConfig("sha-256", required: true)` on the factory. A request whose digest the package cannot calculate then fails (see [Signing failures](#signing-failures)).

### Signing failures

Only two signing failures fail a request:

* `RequiredBodyDigestException`: a required body digest cannot be calculated.
* `UnsupportedSignatureAlgorithmException`: a factory sets an algorithm that the package does not support.

Your app receives an `ApproovException` whose `error` is the `RequiredBodyDigestException` or `UnsupportedSignatureAlgorithmException`.

For each other failure, the package leaves out the signature that it cannot produce. The request goes ahead with the other signature, or unsigned. The package logs a missing install or account signature as a warning, and a request sent unsigned as an error. It logs each of these once per isolate, and later ones at debug level.

### Time

The `created` and `expires` parameters come from `ApproovService.getServerAdjustedCurrentTimeMS()`. This is the device time corrected to the clock of the Approov servers. If the SDK does not give the time, the package uses the device time and logs a warning once.

### What is signed

The package signs the request as it is sent. `@target-uri` has no fragment and no explicit default port (`:443` for `https`, `:80` for `http`). `@authority` puts an IPv6 host in brackets. The `@query` component starts with `?`.

The package accepts only a canonical DER install signature from the SDK. It leaves out an install signature that is not canonical DER.

With `setDebugMode(true)` on the factory, the request also carries a `Signature-Base-Digest` header. It holds a member for each signature, to help you debug a verifier.

### Differences from the OkHttp package

* Only a request with a valid token is signed. The OkHttp package also signs a request whose token header is empty or holds the status.
* The default factory does not cover the trace ID header. The OkHttp default factory covers it.
* A new `SignatureParametersFactory()` produces the account signature only.
* The missing signature logs are once per isolate, not once per process.
* `getInstallMessageSignature` returns the raw 64-byte `r||s` signature in base64. The OkHttp package returns DER.
* An empty secure string does not replace the key. The key stays in the request.

## Header names

By default, the token goes in `Approov-Token` with no prefix, and the trace ID goes in `Approov-TraceID`:

```dart
ApproovService.setTokenHeader("Authorization", "Bearer ");
ApproovService.setTraceIDHeader(null); // null turns the trace header off
```

Each `initialize` that succeeds puts these back to their defaults, so set them after it.

## Bypass initialization

Initialize with an empty string to start the package in bypass mode:

```dart
await ApproovService.initialize("");
```

In bypass mode `isApproovServiceEnabled()` gives `true` and `isApproovProtectionEnabled()` gives `false`. Requests go out without Approov processing and without Approov pinning. Ordinary TLS certificate checks still apply. The methods that call the SDK throw `ApproovException`. [REFERENCE.md](REFERENCE.md#bypass-mode) lists each method.

A later `initialize` with your account ID turns on protection. After protection is on, the package ignores an `initialize` with an empty string.

Before any `initialize`, requests go out without Approov protection. If `initialize` is in progress, requests wait for it to complete. If the first `initialize` fails, requests fail with its error until an `initialize` succeeds.

Bypass mode can keep your app working when `initialize` fails, as the README example shows. Your backend is then the only enforcement point. If you do not want that, do not catch the exception.

## Initialize, then configure

Call `initialize` once, when your app starts. Then make your configuration calls. A setting applies to requests sent after you make it.

Each `initialize` that succeeds resets these settings to their defaults:

* the token, trace and binding headers
* `setUseApproovStatusIfNoToken`
* the substitutions and the exclusions
* the service mutator, and so the signer
* `enableMessageSigning`
* the cached host certificates, and the value of `getLastARC()`

It keeps the logging level.

`ApproovHttpClient(config)` and `ApproovClient(config)` call `initialize` for you. A constructor cannot wait for it, so your app cannot catch its error there. The first request through the client throws the error instead. Prefer `await ApproovService.initialize(config)` before you make the client.

## Token binding

[Token binding](https://docs.approov.io/backend-integration/token-binding/) ties the token to the value of a request header, such as an OAuth `Authorization` header:

```dart
ApproovService.setBindingHeader("Authorization");
```

The package binds each request's token to the value of that header on the request. This is also true when your app sends requests with different values at the same time.

To bind to a value that is not in a header, call `setDataHashInToken(data)`. Do not use the two methods together.

## Secure strings

[Secure strings](https://docs.approov.io/backend-integration/secure-strings/) remove API keys and other secrets from your app. You put a key in a request header or query parameter. The package replaces it with the secure string before the request is sent:

```dart
ApproovService.addSubstitutionHeader("X-Api-Key", null);        // the whole value is the key
ApproovService.addSubstitutionHeader("Authorization", "Bearer "); // the value after the prefix is the key
ApproovService.addSubstitutionQueryParam("api_key");
```

The rules:

* The package substitutes only over `https`, and only when the token fetch status is `SUCCESS` or `UNPROTECTED_URL`.
* If the secure string fetch fails, the status name replaces the key, after any prefix, for example `X-Api-Key: REJECTED`. The request goes ahead.
* `UNKNOWN_KEY` means that no secure string has that key. The package then leaves the value as your app wrote it.
* An empty secure string does not replace the key. The package logs a warning.
* The package substitutes each occurrence of a query parameter. It changes only the value of the parameter. The rest of the query keeps its encoding.
* Header names match without regard to case.

`substituteQueryParam(uri, key)` applies the same rules to a URL that your app gives, without the `https` check.

You can also fetch a secure string, or a custom JWT, directly:

```dart
final String? value = await ApproovService.fetchSecureString("api-key-name", null);
final String jwt = await ApproovService.fetchCustomJWT('{"sub":"user-123"}');
```

Do not cache the values that these methods return.

## Excluding URLs

A request whose URL matches an exclusion regular expression has no token, secure strings or signature added. The package compares the expression with the full URL:

```dart
ApproovService.addExclusionURLRegex(r"^https://api\.example\.com/health.*");
```

Pinning still applies to an excluded request to one of your API domains. The package uses the pins it has, and does no token fetch to update them.

## Connection validation

The client pins each `https` connection to your API domains, with the pins from your Approov configuration. For a domain with no pins of its own, it uses the [Managed Trust Roots](https://docs.approov.io/security-configuration/dynamic-pinning/#managed-trust-roots).

* The client keeps a separate `dart:io` `HttpClient` for each host, scheme, port and pinning mode. The pinned one trusts only the certificates of the host whose public key matches a pin.
* The client reads the certificates of the host from a separate native connection to the host.
* A pin mismatch fails the request with a `HandshakeException`. The client then fetches the certificates of that host again for the next request.
* If the client cannot fetch the certificates of a host, the request fails. The next request tries again.
* After a pin update, the client uses the new pins for new requests.
* The client does not probe or pin `http://` requests, or hosts that you did not add to Approov.
* The client calls your `badCertificateCallback` when a certificate fails a check, but its result has no effect. The connection fails.

## Redirects

The package follows redirects itself and protects each one for its target. Headers it added are not sent to the target, and `Authorization` and cookies are dropped across hosts as dart:io does.

`followRedirects` and `maxRedirects` on the request work as in `dart:io`.

The package follows a redirect only where dart:io does. It follows `GET` and `HEAD` on 301, 302, 303, 307 and 308. It follows a `POST` only on 303, as a `GET` with no body. A request body is never sent again.

When `followRedirects` is `false`, a call to `response.redirect()` also goes through the package, so that the new request is protected for its target.

The package does not substitute secure strings in the query of a redirect target, as the server supplied that URL.

The header names on a redirect keep the case that your app used.

## Service mutators

A service mutator, an `ApproovServiceMutator`, holds the decisions of the package. To change a decision, extend `ApproovServiceMutator` and override only the hooks that you need:

```dart
import 'dart:async';

class MyMutator extends ApproovServiceMutator {
  @override
  FutureOr<bool> handleInterceptorFetchTokenResult(ApproovTokenFetchResult approovResults, String url) {
    return ApproovServiceMutator.ALWAYS_PROCEED.handleInterceptorFetchTokenResult(approovResults, url);
  }
}

ApproovService.setServiceMutator(MyMutator());
```

| Hook | Decides |
| :--- | :--- |
| `handleInterceptorShouldProcessRequest` | if the package processes a request (by default, each request that is not excluded) |
| `handleInterceptorFetchTokenResult` | after the token fetch, if the request goes ahead with the token header, goes ahead without it, or fails |
| `handleInterceptorHeaderSubstitutionResult`, `handleInterceptorQueryParamSubstitutionResult` | if a secure string is substituted |
| `handleInterceptorProcessedRequest` | last changes to the request. The package does not call it for a request that it sends untouched |
| `handlePinningShouldProcessRequest` | if pinning applies to the connection |
| `handlePrecheckResult`, `handleFetchTokenResult`, `handleFetchSecureStringResult`, `handleFetchCustomJWTResult` | how the direct methods change a result into an exception |

To fail a request, a hook throws an exception. Your app receives an `ApproovException` whose message names the hook, and whose `error` is your exception. An exception from a standard decision, such as the `ApproovNetworkException` of `CLOSE_FAILURE`, reaches your app unchanged.

Keep the hooks short, because they run on the path of each request.

## Diagnostics

The package logs at `INFO` and above by default. To see the result of each token fetch, set the level to `DEBUG` in a debug build:

```dart
ApproovService.setLoggingLevel(ApproovLogLevel.DEBUG);
```

The levels are `OFF`, `ERROR`, `WARNING`, `INFO` and `DEBUG`. `TRACE` is deprecated and is the same as `DEBUG`. At `DEBUG` the package logs the [loggable token](https://docs.approov.io/core-concepts/approov-tokens/architecture-and-security/#loggable-tokens) of each request. Its `arc` claim tells why attestation gave that result. Logged URLs and exception messages do not include the user info, query or fragment.

The package logs a `Secure string not substituted` line for each key that it does not replace. Most of these lines are at `DEBUG`. The package logs a key left in a request that is not `https`, or that has the token fetch status `BAD_URL`, as a warning.

To correlate a rejected request with your backend, read the device ID and the last Attestation Response Code:

```dart
try {
  final request = await client.getUrl(Uri.parse("https://api.example.com/v1/items"));
  await request.close();
} on ApproovException catch (e) {
  final deviceID = await ApproovService.getDeviceID();
  final arc = await ApproovService.getLastARC();
  print("request failed: ${e.cause}, device $deviceID, ARC $arc");
}
```

`getLastARC()` returns the ARC of the last fetch. It does no fetch of its own, and it returns `""` after a failed fetch.

During development, `ApproovService.precheck()` tells you if the app passes attestation. Do not call it each time a production app starts.

## Limits

`dart:io` does not let the package do all that the OkHttp package does:

* `dart:io` sets the URL of a request when your app opens the request. So the package substitutes query parameters when your app opens the request, before the token fetch for the request. The token fetch for the request can then give a status other than `SUCCESS` or `UNPROTECTED_URL`. If the request goes ahead with that status, the URL still holds the secure string. This occurs only if the status changes between two fetches a short time apart. To stop such a request, install a service mutator whose `handleInterceptorFetchTokenResult` throws for these statuses when the URL holds a substitution query parameter.
* The pin check reads the certificates from a separate native connection, not from the connection of the request.
* When `dart:io` sends a request again for HTTP authentication (the `authenticate` callback), the request carries the same token and signature.
* The token binding lock works within one isolate. Requests from different isolates that carry different binding values can receive a token bound to the wrong value.
* The package does not refresh the token or signature of a request that your app holds for a long time before it sends it.
* `ApproovClient` requests have no `content-digest` (see [Body digest](#body-digest)).

The package protects a WebSocket upgrade request through `ApproovHttpClient` as it protects all other requests: pins, the token and trace headers, secure strings and the signature. The package does not change the WebSocket messages after the upgrade.

## Testing

Message signing uses Structured Fields. The conformance tests use the fixtures of [httpwg/structured-field-tests](https://github.com/httpwg/structured-field-tests) at revision `4a4782f`. The fixtures are not in this repository. If they are missing, `flutter test` skips the conformance tests. To run them, do these steps in the root of this repository:

```bash
git clone https://github.com/httpwg/structured-field-tests.git /tmp/structured-field-tests
git -C /tmp/structured-field-tests checkout 4a4782f
mkdir -p test/third_party/structured_field_tests
cp /tmp/structured-field-tests/*.json /tmp/structured-field-tests/README.md /tmp/structured-field-tests/LICENSE.md test/third_party/structured_field_tests/
cp -R /tmp/structured-field-tests/serialisation-tests test/third_party/structured_field_tests/
flutter test test/structured_fields_conformance_test.dart
```
