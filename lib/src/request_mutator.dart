import 'dart:async';
import 'dart:collection';
import 'dart:typed_data';

import 'package:enum_to_string/enum_to_string.dart';

/// Potential status values returned by an Approov fetch operation.
///
/// These values are shared across token fetch, secure string fetch and custom
/// JWT operations.
enum ApproovTokenFetchStatus {
  SUCCESS,
  NO_NETWORK,
  MITM_DETECTED,
  POOR_NETWORK,
  NO_APPROOV_SERVICE,
  BAD_URL,
  UNKNOWN_URL,
  UNPROTECTED_URL,
  NO_NETWORK_PERMISSION,
  MISSING_LIB_DEPENDENCY,
  INTERNAL_ERROR,
  REJECTED,
  DISABLED,
  UNKNOWN_KEY,
  BAD_KEY,
  BAD_PAYLOAD
}

/// Result payload returned from an Approov fetch operation.
///
/// This object carries both platform-provided result data and request-scoped
/// callback context (for example the request URL).
class ApproovTokenFetchResult {
  /// Creates a token fetch result value.
  ///
  /// @param tokenFetchStatus is the normalized status of the fetch operation
  /// @param token is the token/JWT value returned by the SDK when available
  /// @param secureString is the secure string value for secure string lookups
  /// @param arc is the attestation response code from the SDK
  /// @param rejectionReasons is the textual rejection reason details
  /// @param isConfigChanged is true if SDK config changed during fetch
  /// @param isForceApplyPins is true if pins must be refreshed before traffic
  /// @param measurementConfig is measurement configuration bytes from SDK
  /// @param loggableToken is a token-safe logging value
  /// @param traceID is the trace identifier associated with the fetch
  /// @param requestURL is the request URL associated with the fetch, if known
  /// @param useApproovStatusIfNoToken indicates status fallback token semantics
  ApproovTokenFetchResult({
    required this.tokenFetchStatus,
    required this.token,
    required this.secureString,
    required this.arc,
    required this.rejectionReasons,
    required this.isConfigChanged,
    required this.isForceApplyPins,
    required this.measurementConfig,
    required this.loggableToken,
    required this.traceID,
    required this.requestURL,
    required this.useApproovStatusIfNoToken,
  });

  /// Convenience constructor that parses a platform channel result map.
  ///
  /// @param tokenFetchResultMap is the raw map returned by the platform plugin
  /// @param requestURL is an optional request URL associated with the fetch
  /// @param useApproovStatusIfNoToken indicates status fallback token semantics
  /// @return a normalized [ApproovTokenFetchResult] instance
  factory ApproovTokenFetchResult.fromTokenFetchResultMap(
    Map tokenFetchResultMap, {
    String? requestURL,
    bool useApproovStatusIfNoToken = false,
  }) {
    final parsedStatus = EnumToString.fromString(
      ApproovTokenFetchStatus.values,
      tokenFetchResultMap["TokenFetchStatus"],
    );
    return ApproovTokenFetchResult(
      tokenFetchStatus: parsedStatus ?? ApproovTokenFetchStatus.INTERNAL_ERROR,
      token: tokenFetchResultMap["Token"] ?? "",
      secureString: tokenFetchResultMap["SecureString"],
      arc: tokenFetchResultMap["ARC"] ?? "",
      rejectionReasons: tokenFetchResultMap["RejectionReasons"] ?? "",
      isConfigChanged: tokenFetchResultMap["IsConfigChanged"] ?? false,
      isForceApplyPins: tokenFetchResultMap["IsForceApplyPins"] ?? false,
      measurementConfig:
          tokenFetchResultMap["MeasurementConfig"] ?? Uint8List(0),
      loggableToken: tokenFetchResultMap["LoggableToken"] ?? "",
      traceID: tokenFetchResultMap["TraceID"] ?? "",
      requestURL: requestURL,
      useApproovStatusIfNoToken: useApproovStatusIfNoToken,
    );
  }

  /// Normalized fetch status.
  final ApproovTokenFetchStatus tokenFetchStatus;

  /// Returned token value (or custom JWT value for custom JWT operations).
  final String token;

  /// Returned secure string value for secure string fetch operations.
  final String? secureString;

  /// Attestation response code returned by the SDK.
  final String arc;

  /// Additional rejection details returned by the SDK.
  final String rejectionReasons;

  /// True if SDK configuration changed during the operation.
  final bool isConfigChanged;

  /// True if pins must be force-applied before continuing traffic.
  final bool isForceApplyPins;

  /// Measurement configuration bytes returned by the SDK.
  final Uint8List measurementConfig;

  /// Logging-safe representation of the token fetch output.
  final String loggableToken;

  /// Trace identifier for the fetch operation.
  final String traceID;

  /// Optional URL associated with the fetch operation.
  final String? requestURL;

  /// Snapshot of whether the status should be used as token value when empty.
  final bool useApproovStatusIfNoToken;

  /// Returns a copy of this result with optional callback-context overrides.
  ///
  /// @param requestURL overrides the request URL for callback consumers
  /// @param useApproovStatusIfNoToken overrides status fallback token behavior
  /// @return a copied [ApproovTokenFetchResult] with requested overrides
  ApproovTokenFetchResult copyWith({
    String? requestURL,
    bool? useApproovStatusIfNoToken,
  }) {
    return ApproovTokenFetchResult(
      tokenFetchStatus: tokenFetchStatus,
      token: token,
      secureString: secureString,
      arc: arc,
      rejectionReasons: rejectionReasons,
      isConfigChanged: isConfigChanged,
      isForceApplyPins: isForceApplyPins,
      measurementConfig: measurementConfig,
      loggableToken: loggableToken,
      traceID: traceID,
      requestURL: requestURL ?? this.requestURL,
      useApproovStatusIfNoToken:
          useApproovStatusIfNoToken ?? this.useApproovStatusIfNoToken,
    );
  }
}

/// Immutable snapshot of request metadata provided to mutator callbacks.
///
/// Header names are normalized to lowercase for case-insensitive lookup.
class ApproovRequestSnapshot {
  /// Creates a request snapshot.
  ///
  /// @param requestMethod is the HTTP method associated with the callback
  /// @param uri is the request URI at the callback point
  /// @param headers are the current request headers
  /// @param isURLExcluded is true when URL exclusion rules matched this request
  ApproovRequestSnapshot({
    required this.requestMethod,
    required this.uri,
    required Map<String, List<String>> headers,
    required this.isURLExcluded,
  }) : headers = LinkedHashMap<String, List<String>>.fromEntries(
          headers.entries.map((entry) => MapEntry(
              entry.key.toLowerCase(), List<String>.from(entry.value))),
        );

  /// HTTP method for the request.
  final String requestMethod;

  /// Request URI as seen at this callback point.
  final Uri uri;

  /// Snapshot of headers, keyed by lowercase header name.
  final LinkedHashMap<String, List<String>> headers;

  /// True when URL exclusion regex rules matched this request.
  final bool isURLExcluded;

  /// Checks if a header exists in this snapshot.
  ///
  /// @param headerName is the case-insensitive header name to test
  /// @return true if the header exists, otherwise false
  bool hasHeader(String headerName) =>
      headers.containsKey(headerName.toLowerCase());

  /// Returns the combined header value for a given header name.
  ///
  /// If a header has multiple values they are joined with `", "`.
  ///
  /// @param headerName is the case-insensitive header name to retrieve
  /// @return the combined header value, or null if header is absent
  String? headerValue(String headerName) {
    final values = headers[headerName.toLowerCase()];
    if (values == null || values.isEmpty) return null;
    return values.join(', ');
  }
}

/// Tracks request mutations applied during Approov request processing.
///
/// This payload is provided to `handleInterceptorProcessedRequest` so custom
/// mutators can inspect what was changed.
class ApproovRequestMutations {
  String? _tokenHeaderKey;
  String? _traceIDHeaderKey;
  final LinkedHashSet<String> _substitutionHeaderKeys = LinkedHashSet<String>();
  String? _originalURL;
  final LinkedHashSet<String> _substitutionQueryParamKeys =
      LinkedHashSet<String>();

  /// Gets the header name where an Approov token was written, if any.
  String? get tokenHeaderKey => _tokenHeaderKey;

  /// Records the header name where an Approov token was written.
  ///
  /// @param tokenHeaderKey is the token header name that was set
  void setTokenHeaderKey(String tokenHeaderKey) {
    _tokenHeaderKey = tokenHeaderKey;
  }

  /// Gets the header name where an Approov trace ID was written, if any.
  String? get traceIDHeaderKey => _traceIDHeaderKey;

  /// Records the header name where an Approov trace ID was written.
  ///
  /// @param traceIDHeaderKey is the trace ID header name that was set
  void setTraceIDHeaderKey(String traceIDHeaderKey) {
    _traceIDHeaderKey = traceIDHeaderKey;
  }

  /// Gets header names that were substituted using secure strings.
  List<String> get substitutionHeaderKeys =>
      List<String>.unmodifiable(_substitutionHeaderKeys);

  /// Replaces the tracked substituted header key set.
  ///
  /// @param substitutionHeaderKeys is the complete substituted header key list
  void setSubstitutionHeaderKeys(List<String> substitutionHeaderKeys) {
    _substitutionHeaderKeys
      ..clear()
      ..addAll(substitutionHeaderKeys);
  }

  /// Adds one substituted header key to the tracked mutation set.
  ///
  /// @param headerName is the substituted header name
  void addSubstitutionHeaderKey(String headerName) {
    _substitutionHeaderKeys.add(headerName);
  }

  /// Gets the original URL before any automatic query substitutions.
  String? get originalURL => _originalURL;

  /// Gets query parameter keys that were substituted using secure strings.
  List<String> get substitutionQueryParamKeys =>
      List<String>.unmodifiable(_substitutionQueryParamKeys);

  /// Replaces tracked query substitution results.
  ///
  /// @param originalURL is the URL before query substitutions were applied
  /// @param substitutionQueryParamKeys are substituted query parameter keys
  void setSubstitutionQueryParamResults(
      String originalURL, List<String> substitutionQueryParamKeys) {
    _originalURL = originalURL;
    _substitutionQueryParamKeys
      ..clear()
      ..addAll(substitutionQueryParamKeys);
  }

  /// Adds one substituted query parameter key.
  ///
  /// The first provided [originalURL] is retained for callback inspection.
  ///
  /// @param queryKey is the substituted query parameter key
  /// @param originalURL is the pre-substitution URL
  void addSubstitutionQueryParamKey(String queryKey, String originalURL) {
    _originalURL ??= originalURL;
    _substitutionQueryParamKeys.add(queryKey);
  }
}

/// Allows customization of Approov lifecycle and request processing behavior.
///
/// Opportunities to modify behavior are offered at key points in the service and attestation flows.
/// Every method has a default implementation, so a subclass need only override the methods it is
/// interested in.
///
/// Two standard mutators are provided. [CLOSE_FAILURE], whose decisions are also the defaults of this
/// class, aborts a request on a token fetch failure other than `NO_APPROOV_SERVICE`. [ALWAYS_PROCEED]
/// never aborts a request: it sends it with an empty token header (or the token fetch status, see
/// `ApproovService.setUseApproovStatusIfNoToken`) and leaves the backend to decide. [DEFAULT] is
/// [CLOSE_FAILURE]. Under both standard mutators a secure string that cannot be obtained never aborts a
/// request, and the fetch status is written in place of the placeholder.
///
/// An app that wants a request aborted for some further outcome overrides the relevant interceptor hook
/// and throws an [ApproovException]. An error that an interceptor hook of your own mutator throws reaches
/// your app as a plain [ApproovException] naming the hook, with the original as its `error`. The direct
/// methods (`precheck`, `fetchToken`, `fetchSecureString` and `fetchCustomJWT`) report their failures
/// with an [ApproovException] subclass.
class ApproovServiceMutator {
  /// Decisions that abort a request on a token fetch failure, which are also the defaults of this class.
  /// A request proceeds on `SUCCESS` and `NO_APPROOV_SERVICE`, `UNKNOWN_URL` and `UNPROTECTED_URL` get no
  /// Approov header, and every other token fetch status throws an [ApproovException] subclass. A secure
  /// string is substituted on `SUCCESS`, while any other secure string status is written in place of the
  /// placeholder and the request proceeds.
  static final ApproovServiceMutator CLOSE_FAILURE = _CloseFailureMutator();

  /// Decisions that never abort a request. Every token fetch status except `UNKNOWN_URL` and
  /// `UNPROTECTED_URL` proceeds with the token header (holding the token on `SUCCESS`, otherwise an empty
  /// token or the status) and any trace header. A secure string is only substituted on `SUCCESS`, any
  /// other status being written in place of the placeholder.
  static final ApproovServiceMutator ALWAYS_PROCEED = _AlwaysProceedMutator();

  /// The decisions in force until the app installs its own mutator, which are reinstated by
  /// `ApproovService.setServiceMutator(null)`. This is the same object as [CLOSE_FAILURE].
  static final ApproovServiceMutator DEFAULT = CLOSE_FAILURE;

  /// Determines if a token fetch status is a network failure, meaning that the attestation could not be
  /// performed because of the network rather than because of the app or device. These are `NO_NETWORK`,
  /// `POOR_NETWORK` and `MITM_DETECTED`, which reports a TLS trust failure to the Approov cloud or a
  /// captive portal.
  ///
  /// @param status is the token fetch status to classify
  /// @return true if the status is a network failure, false otherwise
  static bool isNetworkFailure(ApproovTokenFetchStatus status) {
    switch (status) {
      case ApproovTokenFetchStatus.NO_NETWORK:
      case ApproovTokenFetchStatus.POOR_NETWORK:
      case ApproovTokenFetchStatus.MITM_DETECTED:
        return true;
      default:
        return false;
    }
  }

  /// Handles precheck results.
  ///
  /// Default behavior:
  /// - accepts `SUCCESS` and `UNKNOWN_KEY`
  /// - throws [ApproovRejectionException] for `REJECTED`
  /// - throws [ApproovNetworkException] for network-related failures
  /// - throws [ApproovException] for all other statuses
  ///
  /// @param approovResults is the precheck fetch result
  /// @throws ApproovException for any disallowed status
  FutureOr<void> handlePrecheckResult(ApproovTokenFetchResult approovResults) {
    final status = approovResults.tokenFetchStatus;
    switch (status) {
      case ApproovTokenFetchStatus.REJECTED:
        throw ApproovRejectionException(
            "precheck: ${status.name}: ${approovResults.arc} ${approovResults.rejectionReasons}",
            approovResults.arc,
            approovResults.rejectionReasons);
      case ApproovTokenFetchStatus.NO_NETWORK:
      case ApproovTokenFetchStatus.POOR_NETWORK:
      case ApproovTokenFetchStatus.MITM_DETECTED:
        throw ApproovNetworkException("precheck: ${status.name}");
      case ApproovTokenFetchStatus.SUCCESS:
      case ApproovTokenFetchStatus.UNKNOWN_KEY:
        break;
      default:
        throw ApproovException("precheck: ${status.name}");
    }
  }

  /// Handles direct `fetchToken` API results.
  ///
  /// Default behavior:
  /// - accepts `SUCCESS` and `NO_APPROOV_SERVICE`
  /// - throws [ApproovNetworkException] for network-related failures
  /// - throws [ApproovException] for all other statuses
  ///
  /// @param approovResults is the fetch result
  /// @throws ApproovException for any disallowed status
  FutureOr<void> handleFetchTokenResult(
      ApproovTokenFetchResult approovResults) {
    final status = approovResults.tokenFetchStatus;
    final url = approovLoggableURL(approovResults.requestURL);
    if ((status == ApproovTokenFetchStatus.SUCCESS) ||
        (status == ApproovTokenFetchStatus.NO_APPROOV_SERVICE)) {
      return null;
    }
    if ((status == ApproovTokenFetchStatus.NO_NETWORK) ||
        (status == ApproovTokenFetchStatus.POOR_NETWORK) ||
        (status == ApproovTokenFetchStatus.MITM_DETECTED)) {
      throw ApproovNetworkException("fetchToken for $url: ${status.name}");
    }
    throw ApproovException("fetchToken for $url: ${status.name}");
  }

  /// Handles direct `fetchSecureString` API results.
  ///
  /// Default behavior:
  /// - accepts `SUCCESS` and `UNKNOWN_KEY`
  /// - throws [ApproovRejectionException] for `REJECTED`
  /// - throws [ApproovNetworkException] for network-related failures
  /// - throws [ApproovException] for all other statuses
  ///
  /// @param approovResults is the secure string fetch result
  /// @param operation is a human-readable operation label (`lookup/definition`)
  /// @param key is the secure string key associated with the request
  /// @throws ApproovException for any disallowed status
  FutureOr<void> handleFetchSecureStringResult(
    ApproovTokenFetchResult approovResults,
    String operation,
    String key,
  ) {
    final status = approovResults.tokenFetchStatus;
    switch (status) {
      case ApproovTokenFetchStatus.REJECTED:
        throw ApproovRejectionException(
            "fetchSecureString $operation for $key: ${status.name}: ${approovResults.arc} ${approovResults.rejectionReasons}",
            approovResults.arc,
            approovResults.rejectionReasons);
      case ApproovTokenFetchStatus.NO_NETWORK:
      case ApproovTokenFetchStatus.POOR_NETWORK:
      case ApproovTokenFetchStatus.MITM_DETECTED:
        throw ApproovNetworkException(
            "fetchSecureString $operation for $key: ${status.name}");
      case ApproovTokenFetchStatus.SUCCESS:
      case ApproovTokenFetchStatus.UNKNOWN_KEY:
        break;
      default:
        throw ApproovException(
            "fetchSecureString $operation for $key: ${status.name}");
    }
  }

  /// Handles direct `fetchCustomJWT` API results.
  ///
  /// Default behavior:
  /// - accepts `SUCCESS`
  /// - throws [ApproovRejectionException] for `REJECTED`
  /// - throws [ApproovNetworkException] for network-related failures
  /// - throws [ApproovException] for all other statuses
  ///
  /// @param approovResults is the custom JWT fetch result
  /// @throws ApproovException for any disallowed status
  FutureOr<void> handleFetchCustomJWTResult(
      ApproovTokenFetchResult approovResults) {
    final status = approovResults.tokenFetchStatus;
    switch (status) {
      case ApproovTokenFetchStatus.REJECTED:
        throw ApproovRejectionException(
            "fetchCustomJWT: ${status.name}: ${approovResults.arc} ${approovResults.rejectionReasons}",
            approovResults.arc,
            approovResults.rejectionReasons);
      case ApproovTokenFetchStatus.NO_NETWORK:
      case ApproovTokenFetchStatus.POOR_NETWORK:
      case ApproovTokenFetchStatus.MITM_DETECTED:
        throw ApproovNetworkException("fetchCustomJWT: ${status.name}");
      case ApproovTokenFetchStatus.SUCCESS:
        break;
      default:
        throw ApproovException("fetchCustomJWT: ${status.name}");
    }
  }

  /// Decides whether interceptor processing should run for a request.
  ///
  /// Default behavior skips processing for URLs matched by exclusion rules.
  ///
  /// @param request is the request snapshot at interceptor entry
  /// @return true to continue interceptor processing, otherwise false
  FutureOr<bool> handleInterceptorShouldProcessRequest(
      ApproovRequestSnapshot request) {
    return !request.isURLExcluded;
  }

  /// Handles the token fetch result during interceptor request processing.
  ///
  /// The default proceeds on `SUCCESS`, adding the token header, and on `NO_APPROOV_SERVICE`, with an
  /// empty token header (or the status, see `ApproovService.setUseApproovStatusIfNoToken`).
  /// `UNKNOWN_URL` and `UNPROTECTED_URL` proceed with no Approov headers. The network failures (see
  /// [isNetworkFailure]) throw [ApproovNetworkException], unless the status is used in the token header,
  /// in which case they proceed with it, and every other status throws [ApproovException].
  ///
  /// The result decides the Approov headers and the message signing, never the secure strings, which are
  /// only substituted for `SUCCESS` and `UNPROTECTED_URL`. Note that for a failure on a host that is not
  /// an Approov API domain, or for `BAD_URL`, the request is sent untouched whatever this returns, unless
  /// the implementation throws its own exception.
  /// A request on a connection made before its host had pins is also decided as `BAD_URL`: this is
  /// called again with a copy of the result that has the status `BAD_URL` and no token.
  ///
  /// @param approovResults is the interceptor token fetch result
  /// @param url is the request URL being processed
  /// @return true to proceed with the Approov headers the status allows, false to proceed without any
  /// @throws ApproovException if the request is to be aborted
  FutureOr<bool> handleInterceptorFetchTokenResult(
      ApproovTokenFetchResult approovResults, String url) {
    final status = approovResults.tokenFetchStatus;
    switch (status) {
      case ApproovTokenFetchStatus.SUCCESS:
      case ApproovTokenFetchStatus.NO_APPROOV_SERVICE:
        // NO_APPROOV_SERVICE proceeds with an empty token header (or the status) and any trace ID, as
        // evidence that Approov processing occurred
        return true;
      case ApproovTokenFetchStatus.UNKNOWN_URL:
      case ApproovTokenFetchStatus.UNPROTECTED_URL:
        // no Approov headers, as an UNKNOWN_URL host is not added to Approov and an UNPROTECTED_URL host
        // is a secrets-only API that needs no token
        return false;
      default:
        final message =
            "Approov token fetch for ${approovLoggableURL(url)}: ${status.name}";
        if (isNetworkFailure(status)) {
          // a network failure proceeds if the status is to be sent in the token header instead
          if (approovResults.useApproovStatusIfNoToken) return true;
          throw approovStandardDecision(ApproovNetworkException(message));
        }
        throw approovStandardDecision(ApproovException(message));
    }
  }

  /// Handles the secure string fetch result for a header being substituted.
  ///
  /// This is called once per header being processed for substitution, and only for a request to a
  /// token-protected or secrets-only API over https. The default substitutes the header on `SUCCESS`
  /// and skips it on any other status, with the request proceeding. When the request proceeds without a
  /// secure string, the fetch status name replaces the placeholder after any required prefix, such as
  /// `X-Api-Key: REJECTED`. `UNKNOWN_KEY` leaves the value as your app wrote it.
  ///
  /// @param approovResults is the secure string fetch result
  /// @param header is the header name being substituted
  /// @return true to apply substitution, false to skip it
  /// @throws ApproovException if an overriding implementation aborts the request, which the default never
  /// does
  FutureOr<bool> handleInterceptorHeaderSubstitutionResult(
      ApproovTokenFetchResult approovResults, String header) {
    return approovResults.tokenFetchStatus == ApproovTokenFetchStatus.SUCCESS;
  }

  /// Handles the secure string fetch result for a query parameter being substituted.
  ///
  /// This is called once for each matched query parameter being processed for substitution, and only
  /// for a request to a token-protected or secrets-only API over https. The default substitutes the
  /// query parameter on `SUCCESS` and skips it on any other status, with the request proceeding. When
  /// the request proceeds without a secure string, the fetch status name replaces the placeholder, such
  /// as `REJECTED`. `UNKNOWN_KEY` leaves the value as your app wrote it.
  ///
  /// @param approovResults is the secure string fetch result
  /// @param queryKey is the query parameter key being substituted
  /// @return true to apply substitution, false to skip it
  /// @throws ApproovException if an overriding implementation aborts the request, which the default never
  /// does
  FutureOr<bool> handleInterceptorQueryParamSubstitutionResult(
      ApproovTokenFetchResult approovResults, String queryKey) {
    return approovResults.tokenFetchStatus == ApproovTokenFetchStatus.SUCCESS;
  }

  /// Called after interceptor processing finishes for a request.
  ///
  /// Default behavior is a no-op.
  ///
  /// @param request is the processed request object (typically `HttpClientRequest`)
  /// @param changes describes all mutations applied during processing
  FutureOr<void> handleInterceptorProcessedRequest(
      dynamic request, ApproovRequestMutations changes) {}

  /// Decides whether pinning setup should run for a request.
  ///
  /// Default behavior always enables pinning processing.
  ///
  /// @param request is the request snapshot at pinning decision point
  /// @return true to apply pinning behavior, false to bypass pinning setup
  FutureOr<bool> handlePinningShouldProcessRequest(
      ApproovRequestSnapshot request) {
    return true;
  }
}

// CLOSE_FAILURE uses the decisions of ApproovServiceMutator unchanged
class _CloseFailureMutator extends ApproovServiceMutator {
  @override
  String toString() {
    return "ApproovServiceMutator.CLOSE_FAILURE";
  }
}

// ALWAYS_PROCEED lets every token fetch status proceed, except UNKNOWN_URL and UNPROTECTED_URL
class _AlwaysProceedMutator extends ApproovServiceMutator {
  @override
  String toString() {
    return "ApproovServiceMutator.ALWAYS_PROCEED";
  }

  @override
  FutureOr<bool> handleInterceptorFetchTokenResult(
      ApproovTokenFetchResult approovResults, String url) {
    switch (approovResults.tokenFetchStatus) {
      case ApproovTokenFetchStatus.UNKNOWN_URL:
      case ApproovTokenFetchStatus.UNPROTECTED_URL:
        // continue without any headers for unprotected URLs
        return false;
      default:
        // SUCCESS adds the token, while any failure other than BAD_URL proceeds with an empty token
        // header or the status
        return true;
    }
  }
}

// the exceptions raised by the standard request decisions of ApproovServiceMutator
final Expando<bool> _standardDecisions = Expando<bool>('standardDecision');

/// Records an exception raised by a standard request decision of [ApproovServiceMutator], so that the
/// service layer passes it to the app unchanged whether the installed mutator inherited or called the
/// decision.
///
/// @param exception is the exception the decision raises
/// @return the exception, to be thrown
E approovStandardDecision<E extends ApproovException>(E exception) {
  _standardDecisions[exception] = true;
  return exception;
}

/// Determines if an exception was raised by a standard request decision of [ApproovServiceMutator].
///
/// @param exception is the exception to check
/// @return true if the exception was raised by a standard decision, false otherwise
bool isApproovStandardDecision(Object exception) {
  return _standardDecisions[exception] ?? false;
}

/// Gets a URL in a form that can be logged or put in an exception message, without its user info,
/// query and fragment, as they may hold personal data or a secret. A value that is not an http or
/// https URL is not shown.
///
/// @param url is the URL string
/// @return the URL without user info, query or fragment
String approovLoggableURL(String? url) {
  final parsed = (url == null) ? null : Uri.tryParse(url);
  if ((parsed == null) ||
      ((parsed.scheme != "http") && (parsed.scheme != "https")) ||
      parsed.host.isEmpty) {
    return "(URL not shown)";
  }
  return Uri(
    scheme: parsed.scheme,
    host: parsed.host,
    port: parsed.hasPort ? parsed.port : null,
    path: parsed.path,
  ).toString();
}

// ApproovException is thrown if there is an error from Approov.
class ApproovException implements Exception {
  /// Root failure reason.
  String? cause;

  /// The original error that caused this exception, or null if there is none.
  final Object? error;

  /// Creates a new exception with a message.
  ///
  /// @param cause is the underlying error reason
  /// @param error is the original error that caused this exception, or null if none
  ApproovException(String cause, {this.error}) {
    this.cause = cause;
  }

  @override
  String toString() {
    return "ApproovException: $cause";
  }
}

// ApproovNetworkException indicates a temporary network-related failure, where a user initiated retry
// should be allowed.
class ApproovNetworkException extends ApproovException {
  /// Creates a new network exception.
  ///
  /// @param cause is the underlying error reason
  /// @param error is the original error that caused this exception, or null if none
  ApproovNetworkException(String cause, {Object? error})
      : super(cause, error: error);

  @override
  String toString() {
    return "ApproovNetworkException: $cause";
  }
}

// ApproovRejectionException carries explicit rejection metadata from Approov.
class ApproovRejectionException extends ApproovException {
  /// Attestation response code associated with the rejection.
  String? arc;

  /// Detailed rejection reasons associated with the rejection.
  String? rejectionReasons;

  /// Creates a rejection exception with ARC and rejection reason details.
  ///
  /// @param cause is the underlying error reason
  /// @param arc is the attestation response code
  /// @param rejectionReasons is the detailed rejection reason text
  /// @param error is the original error that caused this exception, or null if none
  ApproovRejectionException(String cause, String arc, String rejectionReasons,
      {Object? error})
      : super(cause, error: error) {
    this.arc = arc;
    this.rejectionReasons = rejectionReasons;
  }

  @override
  String toString() {
    return "ApproovRejectionException: $cause ARC:$arc reasons:$rejectionReasons";
  }
}
