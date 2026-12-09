# Reference

This page lists the public API of the package. To use it, import:

```dart
import 'package:approov_service_flutter_httpclient/approov_service_flutter_httpclient.dart';
```

All methods of `ApproovService` are static. [ADVANCED.md](ADVANCED.md) tells what the package does with a request.

The exceptions:

* `ApproovException` has a description in `cause`, and in `error` the error that caused it, if there is one.
* `ApproovNetworkException`, a subclass, means a network problem (`NO_NETWORK`, `POOR_NETWORK` or `MITM_DETECTED`). Your app can let the user try again.
* `ApproovRejectionException`, a subclass, means the app failed attestation. `arc` holds the [Attestation Response Code](https://docs.approov.io/app-integration/frontend/attestation/#attestation-response-code) and `rejectionReasons` the rejection reasons, if your account turns them on.

When the package fails a request, `close()` of the `HttpClientRequest` throws the exception. With `ApproovClient`, the request method, such as `get`, throws it.

## Bypass mode

Each method that calls the Approov SDK waits for any `initialize` in progress. Before any `initialize`, it throws `ApproovException("ApproovService has not been initialized")`. In [bypass mode](ADVANCED.md#bypass-initialization) the methods do not call the SDK:

| In bypass mode | Methods |
| :--- | :--- |
| throws `ApproovException` with `Approov is not enabled` in its message | `precheck`, `getDeviceID`, `fetchToken`, `getMessageSignature`, `getAccountMessageSignature`, `getInstallMessageSignature`, `fetchSecureString`, `fetchCustomJWT`, `setDevKey`, `setInstallAttributes`, `getServerAdjustedCurrentTimeMS` |
| returns an empty map | `getPins` |
| does nothing | `setDataHashInToken` |
| returns the URI unchanged | `substituteQueryParam` |
| returns `""`, also before `initialize` | `getLastARC` |

## ApproovService

### Initialization

#### initialize

```dart
static Future<void> initialize(String config, [String? comment])
```

Initializes the Approov SDK with your account ID (`config`). The optional `comment` goes to the SDK unchanged. Pass `""` as `config` for bypass mode. After protection is on, the package ignores an empty `config`. A `config` that the SDK does not accept throws `ApproovException`, and the package state does not change. Each `initialize` that succeeds resets the configuration. See [initialize, then configure](ADVANCED.md#initialize-then-configure).

#### isApproovServiceEnabled, isApproovProtectionEnabled

```dart
static Future<bool> isApproovServiceEnabled()
static Future<bool> isApproovProtectionEnabled()
```

`isApproovServiceEnabled` gives `true` after any `initialize` that succeeded, bypass mode included. `isApproovProtectionEnabled` gives `true` after an `initialize` with an account ID that succeeded. It gives `false` before `initialize` and in bypass mode. Neither throws.

#### isInitialized, isApproovEnabled

```dart
static Future<bool> isInitialized()
static Future<bool> isApproovEnabled()
```

The same as `isApproovServiceEnabled` and `isApproovProtectionEnabled`.

#### serviceLayerVersion

```dart
static const String serviceLayerVersion
```

The version of this package. The package sends `approov-service-flutter-httpclient/<version>` to the SDK as a user property.

### Service mutator

#### setServiceMutator, getServiceMutator

```dart
static void setServiceMutator(ApproovServiceMutator? mutator)
static ApproovServiceMutator getServiceMutator()
```

Installs or returns the service mutator. `null` puts back `ApproovServiceMutator.DEFAULT`. To install message signing, pass an [ApproovDefaultMessageSigning](#approovdefaultmessagesigning). See [service mutators](ADVANCED.md#service-mutators).

### Headers

#### setTokenHeader, getTokenHeader, getTokenPrefix

```dart
static void setTokenHeader(String header, String? prefix)
static String getTokenHeader()
static String getTokenPrefix()
```

Sets or returns the header that carries the token, and the prefix before the token, such as `"Bearer "`. The default is `Approov-Token` with no prefix. A `null` prefix means no prefix.

#### setTraceIDHeader, getTraceIDHeader

```dart
static void setTraceIDHeader(String? header)
static String? getTraceIDHeader()
```

Sets or returns the header that carries the trace ID. The default is `Approov-TraceID`. `null` turns the header off.

#### setUseApproovStatusIfNoToken, getUseApproovStatusIfNoToken

```dart
static void setUseApproovStatusIfNoToken(bool shouldUse)
static bool getUseApproovStatusIfNoToken()
```

When `true`, the token header holds the status name, such as `NO_NETWORK`, in place of an empty token. This applies to a request that goes ahead after a failed token fetch. Under `CLOSE_FAILURE` it also lets `NO_NETWORK`, `POOR_NETWORK` and `MITM_DETECTED` go ahead. The default is `false`.

#### setBindingHeader

```dart
static void setBindingHeader(String header)
```

Sets the header whose value the package binds to the token. See [token binding](ADVANCED.md#token-binding).

#### Deprecated header methods

These still work. Each one calls the new method:

* `setApproovHeader(String header, String? prefix)` calls `setTokenHeader`
* `setApproovTraceIDHeader(String? header)` calls `setTraceIDHeader`
* `getApproovTraceIDHeader()` calls `getTraceIDHeader`

### Secure strings and exclusions

#### addSubstitutionHeader, removeSubstitutionHeader

```dart
static void addSubstitutionHeader(String header, String? requiredPrefix)
static void removeSubstitutionHeader(String header)
```

Adds or removes a header whose value, after `requiredPrefix`, is a secure string key. See [secure strings](ADVANCED.md#secure-strings).

#### addSubstitutionQueryParam, removeSubstitutionQueryParam

```dart
static void addSubstitutionQueryParam(String key)
static void removeSubstitutionQueryParam(String key)
```

Adds or removes a query parameter whose value is a secure string key.

#### substituteQueryParam

```dart
static Future<Uri> substituteQueryParam(Uri uri, String queryParameter)
```

Returns `uri` with each value of `queryParameter` replaced by its secure string. The rules of [secure strings](ADVANCED.md#secure-strings) apply, without the `https` check. It returns `uri` unchanged if the parameter is not present or if the URL is excluded. Throws `ApproovException` if the SDK call fails.

#### addExclusionURLRegex, removeExclusionURLRegex

```dart
static void addExclusionURLRegex(String urlRegex)
static void removeExclusionURLRegex(String urlRegex)
```

Adds or removes a regular expression. The package does not process a request whose URL matches it. Pinning still applies. See [excluding URLs](ADVANCED.md#excluding-urls).

### Message signing

#### enableMessageSigning, disableMessageSigning

```dart
static void enableMessageSigning({
  SignatureParametersFactory? defaultFactory,
  Map<String, SignatureParametersFactory>? hostFactories,
})
static void disableMessageSigning()
```

Turns message signing on or off, as in 3.5.x. Without `defaultFactory` it uses `SignatureParametersFactory.generateDefaultFactory()`. A host key in `hostFactories` must not be empty, or the call throws `ArgumentError`. [ApproovDefaultMessageSigning](#approovdefaultmessagesigning) is the other way to sign. Use one of them, not both.

#### getAccountMessageSignature

```dart
static Future<String> getAccountMessageSignature(String message)
```

Returns the base64 HMAC-SHA256 signature of `message` with the account key. The SDK receives the account key with a token fetch.

#### getInstallMessageSignature

```dart
static Future<String> getInstallMessageSignature(String message)
```

Returns the base64 ECDSA P-256 signature of `message` with the installation key, as the raw 64-byte `r||s` form. Throws `ApproovException` if the platform cannot give the signature.

#### getMessageSignature (deprecated)

```dart
static Future<String> getMessageSignature(String message)
```

Use `getAccountMessageSignature`.

#### getServerAdjustedCurrentTimeMS

```dart
static Future<int> getServerAdjustedCurrentTimeMS()
```

Returns the current time in milliseconds since the epoch, corrected to the clock of the Approov servers. If the SDK does not give the time, it returns the device time. It throws `ApproovException` before `initialize` and in bypass mode, as `fetchToken` does.

### Attestation

#### precheck

```dart
static Future<void> precheck()
```

Checks if the app passes attestation. Throws `ApproovRejectionException` if it does not, and `ApproovNetworkException` on a network problem. Use it during development only.

#### fetchToken

```dart
static Future<String> fetchToken(String url)
```

Returns an Approov token for `url`. On `NO_APPROOV_SERVICE` it returns the token that the SDK gives, which can be empty. Throws `ApproovNetworkException` on a network problem, and `ApproovException` for each other status except `SUCCESS`. Do not cache the token.

#### fetchSecureString

```dart
static Future<String?> fetchSecureString(String key, String? newDef)
```

Returns the secure string for `key`, or `null` if there is none. A `newDef` that is not `null` sets a value for this installation, and `""` removes it. Throws `ApproovRejectionException` if the app fails attestation. Do not cache the value.

#### fetchCustomJWT

```dart
static Future<String> fetchCustomJWT(String payload)
```

Returns a JWT that carries the claims of the JSON `payload`. Throws `ApproovRejectionException` if the app fails attestation.

#### setDataHashInToken

```dart
static Future<void> setDataHashInToken(String data)
```

Puts the SHA-256 hash of `data` in the `pay` claim of later tokens. Do not use it together with `setBindingHeader`.

#### setInstallAttributes

```dart
static Future<void> setInstallAttributes(String attrs)
```

Sends a signed install attributes JWT with the next token fetch. Throws `ApproovException` if the SDK does not accept it.

#### setDevKey

```dart
static Future<void> setDevKey(String devKey)
```

Sets a [development key](https://approov.io/docs/latest/approov-usage-documentation/#using-a-development-key), so that a re-signed test build passes attestation.

#### getDeviceID

```dart
static Future<String> getDeviceID()
```

Returns the Approov device ID of this app installation.

#### getLastARC

```dart
static Future<String> getLastARC()
```

Returns the Attestation Response Code of the last token, secure string or custom JWT fetch. It makes no fetch of its own. It returns `""` if there was no fetch since the last `initialize`, if the last fetch failed, or if your account does not give an ARC.

#### getPins

```dart
static Future<Map> getPins(String pinType)
```

Returns the pins of the current configuration, from host name to a list of pins of type `pinType`, such as `"public-key-sha256"`.

### Logging

#### setLoggingLevel, getLoggingLevel

```dart
static void setLoggingLevel(ApproovLogLevel level)
static ApproovLogLevel getLoggingLevel()
```

Sets or returns the level of the package logging. The levels are `OFF`, `ERROR`, `WARNING`, `INFO` (the default) and `DEBUG`. `TRACE` is deprecated and is the same as `DEBUG`. At `DEBUG` the package logs the loggable token of each request. The SDK logging does not change. `initialize` does not reset the level.

### Other members

`TAG`, `APPROOV_HEADER`, `APPROOV_TRACE_ID_HEADER`, `APPROOV_TOKEN_PREFIX` and `transactionID` are for the package itself. The methods whose names end in `ForTesting` are for the package tests only.

## Clients

### ApproovHttpClient

```dart
ApproovHttpClient([String? initialConfig, String? initialComment])
```

A `dart:io` `HttpClient` that adds Approov protection and pins connections. With `initialConfig`, the constructor calls `initialize`. The constructor cannot report an error from it. The first request through the client throws the error instead. Prefer `await ApproovService.initialize(...)` before you make the client.

### ApproovClient

```dart
ApproovClient([String? initialConfig, String? initialComment])
```

A `package:http` `BaseClient` that sends its requests through an `ApproovHttpClient`. The constructor arguments work as for `ApproovHttpClient`.

## Mutator classes

### ApproovServiceMutator

Extend it and override only the hooks you need. See [service mutators](ADVANCED.md#service-mutators).

| Member | Default |
| :--- | :--- |
| `FutureOr<bool> handleInterceptorShouldProcessRequest(ApproovRequestSnapshot request)` | `false` for an excluded URL, else `true` |
| `FutureOr<bool> handleInterceptorFetchTokenResult(ApproovTokenFetchResult approovResults, String url)` | `true` for `SUCCESS` and `NO_APPROOV_SERVICE`. `false` for `UNKNOWN_URL` and `UNPROTECTED_URL`. Throws `ApproovNetworkException` for a network failure, or returns `true` with `setUseApproovStatusIfNoToken(true)`. Throws `ApproovException` for each other status |
| `FutureOr<bool> handleInterceptorHeaderSubstitutionResult(ApproovTokenFetchResult approovResults, String header)` | `true` for `SUCCESS` |
| `FutureOr<bool> handleInterceptorQueryParamSubstitutionResult(ApproovTokenFetchResult approovResults, String queryKey)` | `true` for `SUCCESS` |
| `FutureOr<void> handleInterceptorProcessedRequest(dynamic request, ApproovRequestMutations changes)` | does nothing. `request` is the `HttpClientRequest` |
| `FutureOr<bool> handlePinningShouldProcessRequest(ApproovRequestSnapshot request)` | `true` |
| `FutureOr<void> handlePrecheckResult(ApproovTokenFetchResult approovResults)` | throws for each status except `SUCCESS` and `UNKNOWN_KEY` |
| `FutureOr<void> handleFetchTokenResult(ApproovTokenFetchResult approovResults)` | throws for each status except `SUCCESS` and `NO_APPROOV_SERVICE` |
| `FutureOr<void> handleFetchSecureStringResult(ApproovTokenFetchResult approovResults, String operation, String key)` | throws for each status except `SUCCESS` and `UNKNOWN_KEY` |
| `FutureOr<void> handleFetchCustomJWTResult(ApproovTokenFetchResult approovResults)` | throws for each status except `SUCCESS` |
| `static bool isNetworkFailure(ApproovTokenFetchStatus status)` | `true` for `NO_NETWORK`, `POOR_NETWORK` and `MITM_DETECTED` |

| Constant | Meaning |
| :--- | :--- |
| `CLOSE_FAILURE` | the defaults above |
| `ALWAYS_PROCEED` | `handleInterceptorFetchTokenResult` returns `false` for `UNKNOWN_URL` and `UNPROTECTED_URL`, and `true` for each other status. It never throws |
| `DEFAULT` | the same object as `CLOSE_FAILURE` |

### ApproovRequestSnapshot

The request given to `handleInterceptorShouldProcessRequest` and `handlePinningShouldProcessRequest`: `requestMethod`, `uri`, `headers` (lowercase names), `isURLExcluded`, `hasHeader(name)` and `headerValue(name)`.

### ApproovRequestMutations

Given to `handleInterceptorProcessedRequest`. It tells what the package changed: `tokenHeaderKey`, `traceIDHeaderKey`, `substitutionHeaderKeys`, `originalURL` and `substitutionQueryParamKeys`.

### ApproovTokenFetchResult

The result of a fetch: `tokenFetchStatus`, `token`, `secureString`, `arc`, `rejectionReasons`, `isConfigChanged`, `isForceApplyPins`, `measurementConfig`, `loggableToken`, `traceID`, `requestURL` and `useApproovStatusIfNoToken`.

### ApproovTokenFetchStatus

`SUCCESS`, `NO_NETWORK`, `MITM_DETECTED`, `POOR_NETWORK`, `NO_APPROOV_SERVICE`, `BAD_URL`, `UNKNOWN_URL`, `UNPROTECTED_URL`, `NO_NETWORK_PERMISSION`, `MISSING_LIB_DEPENDENCY`, `INTERNAL_ERROR`, `REJECTED`, `DISABLED`, `UNKNOWN_KEY`, `BAD_KEY` and `BAD_PAYLOAD`.

## Signing classes

### ApproovDefaultMessageSigning

The message signing service mutator. See [message signing](ADVANCED.md#message-signing).

| Member | Meaning |
| :--- | :--- |
| `ApproovDefaultMessageSigning([ApproovServiceMutator? decisions])` | a new signer with no factory, so it signs nothing until you set one. It makes the decisions of `decisions`, or of `DEFAULT` if you give none |
| `static ApproovDefaultMessageSigning combined([ApproovServiceMutator? decisions])` | a new signer that adds the install and the account signature, with the factory `generateDefaultFactory().setUseInstallAndAccountMessageSigning()` |
| `ApproovDefaultMessageSigning setDefaultFactory(SignatureParametersFactory? factory)` | the factory for each host that has no factory of its own. `null` signs nothing for such hosts |
| `ApproovDefaultMessageSigning putHostFactory(String host, SignatureParametersFactory? factory)` | the factory for one host, matched without regard to case. `null` removes it |
| `Future<void> handleInterceptorProcessedRequest(dynamic request, ApproovRequestMutations changes)` | calls the hook of `decisions`, then signs the request |

### SignatureParametersFactory

Builds the signature parameters for each request. Each setter returns the factory.

| Member | Meaning |
| :--- | :--- |
| `SignatureParametersFactory()` | a factory that produces the account signature only |
| `static generateDefaultFactory({SignatureParameters? overrideBase})` | the default factory: the install signature only, over the components listed in [factories](ADVANCED.md#factories) |
| `setUseInstallMessageSigning()` | the install signature only |
| `setUseAccountMessageSigning()` | the account signature only |
| `setUseInstallAndAccountMessageSigning()` | both signatures |
| `List<String> getAlgs()` | the algorithms, in the order of the signatures |
| `setBaseParameters(SignatureParameters base)` | the components that are always covered |
| `setBodyDigestConfig(String? algorithm, {required bool required})` | `"sha-256"`, `"sha-512"` or `null` for no digest. With `required: true`, a digest that cannot be calculated fails the request |
| `setAddCreated(bool addCreated)` | add `created` |
| `setExpiresLifetime(int seconds)` | add `expires` this many seconds after `created`. `0` leaves it out |
| `setAddApproovTokenHeader(bool add)` | cover the token header |
| `setAddApproovTraceIDHeader(bool add)` | cover the trace ID header when the request has it. Off by default |
| `addOptionalHeaders(List<String> headers)` | cover these headers when the request has them |
| `setDebugMode(bool debugMode)` | add a `Signature-Base-Digest` header, to help you debug a verifier |
| `SignatureParameters build(ApproovSigningContext context)` | builds the parameters for one request |

### RequiredBodyDigestException, UnsupportedSignatureAlgorithmException

`StateError` subclasses. They are the only signing failures that fail a request. The request fails with an `ApproovException` whose `error` is one of them. The first is for a required body digest that cannot be calculated. The second is for a signature algorithm that the package does not support.

### Other signing classes

`SignatureParameters`, `SignatureBaseBuilder`, `SignatureDigest`, `ApproovSigningContext` and `ApproovMessageSigning` are public because a custom factory can use them. A standard integration does not need them.

## ApproovLogLevel

`OFF`, `ERROR`, `WARNING`, `INFO`, `DEBUG` and the deprecated `TRACE`, which is the same as `DEBUG`.
