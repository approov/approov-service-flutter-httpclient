/*
 * Copyright (c) 2022-2025 Approov Ltd.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
 * documentation files (the "Software"), to deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all copies or substantial portions of the
 * Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
 * WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
 * OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */

import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:core';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';
import 'package:crypto/crypto.dart';
import 'package:collection/collection.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart' as httpio;
import 'package:logger/logger.dart';
import 'package:pem/pem.dart';
import 'package:mutex/mutex.dart';
import 'src/message_signing.dart';
import 'src/request_mutator.dart';
export 'src/message_signing.dart'
    show
        ApproovDefaultMessageSigning,
        ApproovMessageSigning,
        ApproovSigningContext,
        RequiredBodyDigestException,
        SignatureBaseBuilder,
        SignatureDigest,
        SignatureParameters,
        SignatureParametersFactory,
        UnsupportedSignatureAlgorithmException;
export 'src/request_mutator.dart'
    show
        ApproovException,
        ApproovNetworkException,
        ApproovRejectionException,
        ApproovRequestMutations,
        ApproovRequestSnapshot,
        ApproovServiceMutator,
        ApproovTokenFetchResult,
        ApproovTokenFetchStatus;

/// Service-layer logging levels for the Approov Flutter integration.
///
/// - [OFF]: disables all package logging output.
/// - [ERROR]: logs only errors.
/// - [WARNING]: logs warnings and errors.
/// - [INFO]: logs information, warnings and errors.
/// - [DEBUG]: logs everything, including the loggable token of each token fetch.
/// - [TRACE]: the same as [DEBUG].
enum ApproovLogLevel {
  OFF,
  ERROR,
  WARNING,
  INFO,
  DEBUG,
  @Deprecated('Use DEBUG')
  TRACE
}

ApproovLogLevel _approovLoggingLevel = ApproovLogLevel.INFO;

class _ApproovLogFilter extends LogFilter {
  @override
  bool shouldLog(LogEvent event) {
    switch (_approovLoggingLevel) {
      case ApproovLogLevel.OFF:
        return false;
      case ApproovLogLevel.ERROR:
        return event.level.index >= Level.error.index;
      case ApproovLogLevel.WARNING:
        return event.level.index >= Level.warning.index;
      case ApproovLogLevel.INFO:
        return event.level.index >= Level.info.index;
      case ApproovLogLevel.DEBUG:
      // ignore: deprecated_member_use_from_same_package
      case ApproovLogLevel.TRACE:
        return true;
    }
  }
}

// Logger
final Logger Log = Logger(
  filter: _ApproovLogFilter(),
  printer: PrettyPrinter(
    methodCount: 0,
    errorMethodCount: 8,
    lineLength: 120,
    colors: false,
    printEmojis: false,
    dateTimeFormat: DateTimeFormat.onlyTimeAndSinceStart,
  ),
);

// ApproovService is a singleton for managing the underlying Approov SDK itself. It provides a number of user accessible
// methods and management for its configuration.
class ApproovService {
  // logging tag
  static const String TAG = "ApproovService";

  /// Version of this service layer, reported to the Approov SDK as a user
  /// property at initialization so the attestation record shows which layer and
  /// which release produced it. `approov-service-okhttp` reports the same way.
  ///
  /// Keep this in lock-step with `pubspec.yaml` `version`, the podspec
  /// `s.version` and the top CHANGELOG entry: a release bumps all four.
  /// `test/approov_bypass_mode_test.dart` fails if this drifts from
  /// `pubspec.yaml`.
  static const String serviceLayerVersion = "3.7.0";

  /// Identifier reported through `Approov.setUserProperty`. The prefix is what
  /// the attester matches against the account's permitted service-layer
  /// prefixes; the version suffix rides along in the attestation request body.
  static const String _userPropertyPrefix =
      "approov-service-flutter-httpclient";

  // foreground channel for communicating with the platform specific layers (used by the root isolate) - this is
  // used in all cases where the operation is not expected to block for an extended period and also from the root
  // isolate where a callback may be received
  static const MethodChannel _fgChannel =
      const MethodChannel('approov_service_flutter_httpclient_fg');

  // background channel for communicating with the platform specific layers  - this is
  // used by background isolates & in cases where the operation may block for an extended period and to ensure potentially blocking calls,
  // such as initialize or getPins, do not tie up the caller's thread
  static const MethodChannel _bgChannel =
      const MethodChannel('approov_service_flutter_httpclient_bg');

  // header that will be added to Approov enabled requests
  static const String APPROOV_HEADER = "Approov-Token";

  // header that will carry the Approov TraceID associated with a token fetch
  static const String APPROOV_TRACE_ID_HEADER = "Approov-TraceID";

  // any prefix to be added before the Approov token, such as "Bearer "
  static const String APPROOV_TOKEN_PREFIX = "";

  // mutex to control access to the initialization process
  static final _initMutex = Mutex();

  // mutex held while a request sets its token binding value and fetches its token
  static final _bindingMutex = Mutex();

  // future for the SDK initialization that should be awaited on before performing any other SDK operations
  static Future<void>? _futureInitialization = null;

  // header used when adding the Approov Token to network requests
  static String _approovTokenHeader = APPROOV_HEADER;

  // header used when adding the Approov TraceID to network requests, null disables the header
  static String? _approovTraceIDHeader = APPROOV_TRACE_ID_HEADER;

  // prefix for the above header (like Bearer)
  static String _approovTokenPrefix = APPROOV_TOKEN_PREFIX;

  // indicates whether the Approov SDK has been initialized
  static bool _isInitialized = false;

  // initial configuration string provided
  static String? _initialConfig = null;

  // the ARC of the most recent token, secure string or custom JWT fetch, or empty if there is none
  static String _lastARC = "";

  // Sentinel recorded as _initialConfig when this isolate initialized with an
  // empty config but the process-wide native layer was already protected: the
  // isolate then behaves as protected (every guard here only tests emptiness)
  // without knowing the real config string, which is held natively.
  static const String _nativeProtectedConfig = "<native-protected>";

  /// Reads a boolean state flag from the native layer, returning null when neither channel could
  /// answer. The foreground channel is tried first because that is where these queries are
  /// registered; the background channel - served by the same native handler - is tried as a
  /// fallback so a transient failure on one channel does not get reported as an established state.
  ///
  /// This is belt-and-braces, not a fix for a known defect: every other native call in this file
  /// (token fetch, secure-string substitution, `getDeviceID`, message signatures) goes over the
  /// foreground channel unconditionally and works from background isolates, so "the foreground
  /// channel is unreachable from a background isolate" - the reason an earlier version of this
  /// comment gave - cannot be true. If it were, request processing itself would be broken there.
  static Future<bool?> _queryNativeFlag(String method) async {
    for (final probe in <Future<bool?> Function()>[
      () => _invokeFgMethod<bool>(method),
      () => _invokeBgMethod<bool>(method),
    ]) {
      try {
        final bool? reported = await probe();
        if (reported != null) return reported;
      } catch (_) {
        // try the next channel
      }
    }
    return null;
  }

  /// True when this isolate holds an active, non-empty configuration, i.e. Approov protection is
  /// live here. Bypass mode (empty config) and the never-initialized state both read false. Named
  /// rather than repeated inline so every guard tests protection the same way.
  static bool get _isApproovActive => _initialConfig?.isNotEmpty ?? false;

  // configuration epoch used to determine if the configuration has changed to allow caches at
  // higher levels to be invalidated. This is actually obtained from the platform layer since
  // only it can provide common state between all isolates and we want a dynamic configuration
  // upddate in one isolate to impact the caching of all of them.
  static int _configEpoch = 0;

  // shows if this is the root or a background isolate
  static bool _isRootIsolate = false;

  // true if network-related token fetch failures should be injected in the configured
  // token header as status enum values when no token is available.
  static bool _useApproovStatusIfNoToken = false;

  // any header to be used for binding in Approov tokens or null if not set
  static String? _bindingHeader = null;

  // map of headers that should have their values substituted for secure strings, mapped to their
  // required prefixes
  static Map<String, String> _substitutionHeaders = {};

  // map of query parameter keys that should have their values substituted for secure strings,
  // mapped to compiled regular expressions that capture the value.
  static Map<String, RegExp> _substitutionQueryParams = {};

  // map of URL regexs that should be excluded from any Approov protection, mapped to the regular expressions
  static Map<String, RegExp> _exclusionURLRegexs = {};

  // mutator used to customize Approov behavior.
  static ApproovServiceMutator _serviceMutator = ApproovServiceMutator.DEFAULT;

  // configuration for automatically signing outbound requests using Approov
  static ApproovMessageSigning? _messageSigning;
  static bool _installMessageSigningAvailable = true;

  // true once the use of the device clock for the server adjusted time has been logged at warning level
  static bool _serverTimeFallbackLogged = false;

  // true once a missing install signature, a missing account signature, and a request left unsigned for
  // want of any signature have been logged at a visible level, after which they are logged at debug level
  static bool _installMissingLogged = false;
  static bool _accountMissingLogged = false;
  static bool _unsignedLogged = false;

  // true once a request signed by a service mutator while enableMessageSigning is configured too has
  // been logged at warning level
  static bool _signerAndEnabledSigningLogged = false;

  // true once a request made before initialize has been logged at warning level
  static bool _requestBeforeInitializeLogged = false;

  // cached host certificates obtaining from probing the relevant host domains
  static Map<String, List<Uint8List>?> _hostCertificates =
      Map<String, List<Uint8List>?>();

  // next transaction ID to be used for the next asynchronous transaction - we choose this randomly for
  // each isolate to avoid collisions between transactions in isolates since they share a common native plugin
  static int transactionID = Random().nextInt(1000000);

  // map of transactions that are being performed asynchronously in the platform layer
  static Map<String, Completer<dynamic>> _platformTransactions =
      Map<String, Completer<dynamic>>();

  static const int _maxTraceLogValueLength = 1200;
  static const int _maxTraceLogStringLength = 256;

  static bool _isSensitiveLogField(String? key) {
    if (key == null) return false;
    final lowerKey = key.toLowerCase();
    const sensitiveFields = <String>[
      "token",
      "securestring",
      "signature",
      "authorization",
      "devkey",
      "initialconfig",
      "payload",
      "newdef",
      "message",
      "data",
      "measurementconfig",
      "loggabletoken",
      "traceid",
      "attrs",
    ];
    for (final field in sensitiveFields) {
      if (lowerKey.contains(field)) return true;
    }
    return false;
  }

  static dynamic _sanitizeForTraceLog(dynamic value,
      {String? fieldName, int depth = 0}) {
    if (depth > 4) return "<depth-limit>";
    if (value == null) return "null";
    if (value is Uint8List) return "<Uint8List len=${value.length}>";
    if (value is ByteData) return "<ByteData len=${value.lengthInBytes}>";
    if (value is Map) {
      final sanitized = <String, dynamic>{};
      value.forEach((key, mapValue) {
        final mapKey = key.toString();
        sanitized[mapKey] =
            _sanitizeForTraceLog(mapValue, fieldName: mapKey, depth: depth + 1);
      });
      return sanitized;
    }
    if (value is Iterable) {
      return value
          .map((entry) => _sanitizeForTraceLog(entry, depth: depth + 1))
          .toList(growable: false);
    }
    if (value is String) {
      if (_isSensitiveLogField(fieldName)) {
        return "<redacted len=${value.length}>";
      }
      // a URL is logged without its user info, query and fragment, as they may hold personal data
      if ((fieldName != null) && fieldName.toLowerCase().contains("url")) {
        return approovLoggableURL(value);
      }
      if (value.length > _maxTraceLogStringLength) {
        return "${value.substring(0, _maxTraceLogStringLength)}...(${value.length} chars)";
      }
      return value;
    }
    if (value is num || value is bool) return value;
    return value.toString();
  }

  static String _traceLogValue(dynamic value, {String? fieldName}) {
    final sanitized = _sanitizeForTraceLog(value, fieldName: fieldName);
    final asString = sanitized.toString();
    if (asString.length <= _maxTraceLogValueLength) return asString;
    final overflow = asString.length - _maxTraceLogValueLength;
    return "${asString.substring(0, _maxTraceLogValueLength)}...(+$overflow chars)";
  }

  static Future<T?> _invokeMethodChannel<T>(
    MethodChannel channel,
    String channelName,
    String method, [
    dynamic arguments,
  ]) async {
    final stopWatch = Stopwatch()..start();
    Log.d(
        "$TAG: -> [$channelName] $method args=${_traceLogValue(arguments, fieldName: method)}");
    try {
      final result = await channel.invokeMethod<T>(method, arguments);
      Log.d(
          "$TAG: <- [$channelName] $method ${stopWatch.elapsedMilliseconds}ms result=${_traceLogValue(result, fieldName: method)}");
      return result;
    } on PlatformException catch (err) {
      Log.e(
          "$TAG: [$channelName] $method failed after ${stopWatch.elapsedMilliseconds}ms: ${err.code} ${err.message}");
      Log.d(
          "$TAG: [$channelName] $method details=${_traceLogValue(err.details, fieldName: method)}");
      rethrow;
    } catch (err, stack) {
      Log.e(
          "$TAG: [$channelName] $method failed after ${stopWatch.elapsedMilliseconds}ms: $err");
      Log.d("$TAG: [$channelName] $method stack: $stack");
      rethrow;
    }
  }

  static Future<T?> _invokeFgMethod<T>(String method,
      [dynamic arguments]) async {
    return await _invokeMethodChannel<T>(_fgChannel, "fg", method, arguments);
  }

  static Future<T?> _invokeBgMethod<T>(String method,
      [dynamic arguments]) async {
    return await _invokeMethodChannel<T>(_bgChannel, "bg", method, arguments);
  }

  /**
   * Handles a response from the platform layer for an asynchronous transaction. This
   * provides arguments including a unique transaction ID which is used to match up
   * with the request. Each transaction is associated with a Completer which is used
   * to mark when the request is complete.
   * 
   * @param arguments are the arguments provided by the platform layer
   */
  static void _handleResponse(dynamic arguments) {
    final String transactionID = arguments["TransactionID"] as String;
    final Completer<dynamic>? transaction =
        _platformTransactions[transactionID];
    if (transaction != null) {
      transaction.complete(arguments);
      _platformTransactions.remove(transactionID);
    }
  }

  /// Creates a detached snapshot of headers for callback-safe mutation logic.
  ///
  /// @param headers are the live request headers to snapshot
  /// @return map copy of header names to value lists
  static Map<String, List<String>> _snapshotHeaders(HttpHeaders headers) {
    final snapshot = <String, List<String>>{};
    headers.forEach((name, values) {
      snapshot[name] = List<String>.from(values);
    });
    return snapshot;
  }

  /// Checks whether a URL matches any configured exclusion regex.
  ///
  /// @param url is the URL string to test
  /// @return true if request protection should be excluded, otherwise false
  static bool _isExcludedUrl(String url) {
    for (final regExp in _exclusionURLRegexs.values) {
      if (regExp.hasMatch(url)) return true;
    }
    return false;
  }

  /// Normalizes a host as the pins are looked up, in lowercase with one trailing dot removed.
  ///
  /// @param host is the host to normalize
  /// @return the normalized host
  static String _normalizeHost(String host) {
    final lower = host.toLowerCase();
    return lower.endsWith(".") ? lower.substring(0, lower.length - 1) : lower;
  }

  /// Determines if a host is an Approov API domain, that is a key of the public-key-sha256 pin set other
  /// than the "*" managed trust roots key, compared without regard to case and ignoring one trailing
  /// dot. A pin set that cannot be read lists no host.
  ///
  /// @param host is the request host
  /// @return true if the host is a key of the pin set, false otherwise
  static Future<bool> _isApproovApiHost(String host) async {
    Map pins;
    try {
      pins = await getPins("public-key-sha256");
    } catch (err) {
      Log.e("$TAG: getPins failed: $err");
      return false;
    }
    final wanted = _normalizeHost(host);
    for (final domain in pins.keys) {
      if ((domain is String) &&
          (domain != "*") &&
          (_normalizeHost(domain) == wanted)) {
        return true;
      }
    }
    return false;
  }

  /// Gets the value written in place of a placeholder whose secure string fetch failed while the request
  /// continues, which is the status name, such as "REJECTED". SUCCESS has none, as it substitutes the
  /// secure string. UNKNOWN_KEY has none either: the value is not a secure string key, so it is left as
  /// the app wrote it.
  ///
  /// @param fetchResult is the secure string fetch result
  /// @return the status to write in place of the placeholder, or null for SUCCESS and UNKNOWN_KEY
  static String? _failureStatusValue(ApproovTokenFetchResult fetchResult) {
    final status = fetchResult.tokenFetchStatus;
    if ((status == ApproovTokenFetchStatus.SUCCESS) ||
        (status == ApproovTokenFetchStatus.UNKNOWN_KEY)) {
      return null;
    }
    return status.name;
  }

  /// Determines why a request whose token fetch returned the given status receives no secure strings,
  /// since they are only sent to a token-protected (SUCCESS) or secrets-only (UNPROTECTED_URL) API over
  /// https.
  ///
  /// @param uri is the request URL
  /// @param status is the token fetch status
  /// @return the reason, or null if secure strings may be substituted
  static String? _undeliveredReason(Uri uri, ApproovTokenFetchStatus status) {
    if (uri.scheme != "https") return "request is not https";
    if ((status == ApproovTokenFetchStatus.SUCCESS) ||
        (status == ApproovTokenFetchStatus.UNPROTECTED_URL)) {
      return null;
    }
    return "token fetch status ${status.name}";
  }

  /// Logs a placeholder that is left in place, as a warning for a configuration problem (the request is
  /// not https, or the SDK reports the URL as `BAD_URL`) or at debug level otherwise. A value is never
  /// logged.
  ///
  /// @param uri is the request URL
  /// @param status is the token fetch status, or null if there is none
  /// @param message is the log message
  static void _logPlaceholderLeft(
      Uri uri, ApproovTokenFetchStatus? status, String message) {
    if ((uri.scheme != "https") || (status == ApproovTokenFetchStatus.BAD_URL)) {
      Log.w("$TAG: $message");
    } else {
      Log.d("$TAG: $message");
    }
  }

  /// Builds a request snapshot for mutator callbacks.
  ///
  /// @param method is the request HTTP method
  /// @param uri is the request URI
  /// @param headers are request headers at snapshot time
  /// @return immutable snapshot for mutator decision callbacks
  static ApproovRequestSnapshot _requestSnapshotFromUri(
      String method, Uri uri, Map<String, List<String>> headers) {
    return ApproovRequestSnapshot(
      requestMethod: method,
      uri: uri,
      headers: headers,
      isURLExcluded: _isExcludedUrl(uri.toString()),
    );
  }

  /// Invokes a hook of the service mutator, handling sync and async implementations the same way.
  ///
  /// An error that is not an [ApproovException] is logged naming the hook and converted to an
  /// [ApproovException] with the original as its `error`. On the request path an [ApproovException] is
  /// only passed through unchanged if a standard decision of [ApproovServiceMutator] raised it; one that
  /// the app's own hook raised is converted in the same way. For a direct method, such as fetchToken, an
  /// [ApproovException] is always passed through unchanged.
  ///
  /// @param hook is the name of the hook, for the log and the exception message
  /// @param callback is the call into the mutator
  /// @param mutator is the mutator to call, or null for the one currently installed
  /// @param isRequestPath is true if the hook is called while a request is processed
  /// @return the result of the hook
  /// @throws ApproovException if the hook fails
  static Future<T> _invokeMutator<T>(String hook,
      FutureOr<T> Function(ApproovServiceMutator mutator) callback,
      {ApproovServiceMutator? mutator, bool isRequestPath = false}) async {
    final selectedMutator = mutator ?? _serviceMutator;
    try {
      return await Future.sync(() => callback(selectedMutator));
    } on ApproovException catch (err) {
      if (!isRequestPath || isApproovStandardDecision(err)) rethrow;
      throw _mutatorFailure(hook, err);
    } catch (err) {
      throw _mutatorFailure(hook, err);
    }
  }

  /// Converts an error thrown by a hook of the service mutator into an [ApproovException] with the
  /// original as its `error`, logged at error level naming the hook.
  ///
  /// @param hook is the name of the hook
  /// @param err is the error the hook threw
  /// @return the exception to throw
  static ApproovException _mutatorFailure(String hook, Object err) {
    final message = "ApproovServiceMutator.$hook failed: $err";
    Log.e("$TAG: $message");
    return ApproovException(message, error: err);
  }

  /// Initialize the Approov SDK. This must be called prior to any other methods on the ApproovService.
  /// The returned future completes once initialization has finished: a non-empty [config] is forwarded
  /// to the native Approov SDK and awaited, so a failure (for instance a different configuration string
  /// already in force in this process) surfaces here as an [ApproovException] and leaves the service
  /// layer state unchanged. Other methods that require initialization await the same result.
  ///
  /// An empty [config] enters bypass mode: the service layer reports itself initialized and forwards
  /// requests untouched, with no token injection, trace headers, message signing, secure string
  /// substitution or Approov dynamic pinning. Ordinary TLS certificate validation still applies. An
  /// empty [config] supplied after a valid one is ignored, so protection cannot be dropped that way.
  ///
  /// The [comment] is forwarded unchanged to the native Approov SDK.
  ///
  /// @param config is the configuration string, or empty for bypass mode
  /// @param comment is an optional comment used during initialization or null if not required
  /// @throws ApproovException if the initialization is rejected by the native SDK
  static Future<void> initialize(String config, [String? comment]) async {
    // An upgrade out of bypass mode gates requests from the moment it is called. A request made before
    // the previous initialization has been awaited would otherwise find bypass mode still in force and
    // go out without Approov protection.
    if (_isInitialized && !_isApproovActive && config.isNotEmpty) {
      final previousInitialization = _futureInitialization;
      final upgrade = () async {
        try {
          await previousInitialization;
        } catch (_) {
          // a failed previous attempt does not block this one
        }
        await _initializeAsync(config, comment);
      }();
      _futureInitialization = upgrade;
      try {
        await upgrade;
      } catch (_) {
        // bypass mode stays in force, so restore a resolved future unless a newer attempt replaced it
        if (_isInitialized && identical(_futureInitialization, upgrade)) {
          _futureInitialization = Future<void>.value();
        }
        rethrow;
      }
      return;
    }
    if (_futureInitialization != null) {
      // ensure we wait in case initialize has been called previously - a failure
      // in that previous attempt must not block this one: it is either a retry
      // of the same config or a bypass-mode recovery (e.g. the documented
      // try/catch(e) { initialize('') } pattern), so swallow it and proceed
      // regardless of how the previous attempt ended.
      try {
        await _futureInitialization;
      } catch (_) {
        // ignored - see above
      }
    }
    // Whether Approov protection is ALREADY ACTIVE decides if this attempt is
    // allowed to become the future that _requireInitialized() awaits.
    //
    // Note this is deliberately narrower than _isInitialized alone. Bypass mode
    // is "initialized but not protected", so _isInitialized is true there: using
    // it on its own would leave an initialize(realConfig) upgrade out of bypass
    // unpublished, _requireInitialized() would resolve instantly against the
    // stale bypass future, and every request issued during the upgrade would go
    // out with no token and no Approov pinning because _isApproovActive is still
    // false. An upgrade from an empty configuration to a valid one must gate
    // traffic until it resolves, which the bypass branch above does from the call.
    final bool alreadyProtected = _isInitialized && _isApproovActive;
    final attemptedInitialization = _initializeAsync(config, comment);
    if (!alreadyProtected) {
      // No traffic is being protected yet - either nothing has ever initialized
      // successfully, or the layer is in bypass mode - so there is no protected
      // state worth shielding and requests must not race ahead of this attempt.
      // Publishing it means concurrent callers of _requireInitialized() wait for
      // it and, if it fails, rethrow this original initialization error rather
      // than the generic "has not been initialized" message of the never-called
      // case, preserving the root cause for diagnosis while remaining
      // fail-closed.
      _futureInitialization = attemptedInitialization;
    }
    // When protection IS already active, the attempt is deliberately NOT
    // published while it is in flight. _futureInitialization keeps pointing at
    // the already-resolved successful future, so requests issued during a
    // re-initialization continue to be served under the config that is actually
    // still in force. Publishing the in-flight attempt would fail every
    // concurrent request with that attempt's error even though the layer remains
    // fully functional under the original config: a layer that was protecting
    // traffic with the original config continues to do so.
    try {
      await attemptedInitialization;
    } catch (_) {
      // This attempt failed. If a successful initialization is still in effect,
      // restore a freshly resolved future so the still-valid state remains
      // usable. _isInitialized is read here, at catch time, because a
      // concurrently overlapping initialize may have committed a success after
      // this attempt started; a flag captured at entry would be stale. A
      // captured earlier future is deliberately never restored: with
      // overlapping calls that future may itself be a failed attempt, and
      // installing it would make every _requireInitialized() rethrow a stale
      // error while the native layer is healthy. The identical() guard leaves
      // _futureInitialization alone when a newer attempt already replaced it,
      // and also makes this a no-op when the attempt was never published.
      if (_isInitialized &&
          identical(_futureInitialization, attemptedInitialization)) {
        _futureInitialization = Future<void>.value();
      }
      rethrow;
    }
    if (alreadyProtected) {
      // The attempt succeeded but was never published (nothing else assigns
      // _futureInitialization, so on this branch it is never the attempt).
      // Install a freshly resolved future so _requireInitialized() can never
      // observe a stale failed future left behind by an earlier attempt.
      _futureInitialization = Future<void>.value();
    }
  }

  /// Internal method to ensure that the Approov SDK has been initialized before any other methods are called.
  ///
  /// @throws ApproovException if the SDK has not been initialized
  static Future<void> _requireInitialized() async {
    if (_futureInitialization == null)
      throw ApproovException("ApproovService has not been initialized");
    else
      await _futureInitialization;
  }

  /// Provide the initialization config for the Approov SDK. This is done asynchronously and other methods called in the SDK may
  /// wait upon this. If an initial configuration has been provided previously and this one is different then an error is thrown.
  ///
  /// @param config is the configuration string
  /// @param comment is the comment used during initialization or null if not required
  /// @throws ApproovException if the provided configuration is not valid
  static Future<void> _initializeAsync(String config, String? comment) async {
    // protect the initialization in a critical section to avoid multiple
    // concurrent initializations
    await _initMutex.protect(() async {
      bool isRootIsolate = (RootIsolateToken.instance != null);
      String isolate = isRootIsolate ? "root" : "background";
      if (_isInitialized &&
          config.isEmpty &&
          _isApproovActive) {
        // Empty configuration after a valid/protected initialization is
        // ignored outright, regardless of any comment - it must never
        // silently drop an already-active configuration back into bypass mode.
        Log.d(
            "$TAG: $isolate initialization ignoring empty configuration; already initialized");
      } else {
        // Reached when: never initialized, OR previously in bypass mode and now
        // given any config (the "Empty Then Valid Configuration" upgrade path -
        // this must fall through to a real initialization below), OR any
        // non-empty reinitialization. All non-empty initialization attempts must
        // be forwarded to the native SDK; the native result is the source of
        // truth for same-config success and different-config failure.
        // perform the actual initialization
        try {
          // initialize the Approov SDK
          Map<String, dynamic> arguments = <String, dynamic>{
            "initialConfig": config,
            "updateConfig": "auto",
            "comment": comment,
          };
          await _invokeBgMethod('initialize', arguments);

          // Determine the effective protection mode. An empty config normally
          // means bypass mode, but the native layer applies its own
          // empty-after-valid guard: a fresh isolate (or hot restart) sending
          // an empty config while the process-wide native layer is already
          // protected gets a successful no-op, NOT a downgrade. Committing ''
          // locally in that case would make only this isolate run unprotected
          // while isApproovEnabled() (native-backed) still reports true, so
          // query native and record protected mode instead
          // (the empty call must not affect existing functionality).
          String effectiveConfig = config;
          if (config.isEmpty) {
            // Ask the native layer whether the process is already protected. The
            // foreground channel is tried first because that is where the state
            // queries are registered, with the background channel - served by the
            // same native handler - as a fallback, so a transient failure on one
            // channel does not silently become an assumption of bypass.
            //
            // If neither channel can answer, bypass is assumed, because
            // an empty config with no prior initialization must enter bypass mode. Note that this is the
            // permissive outcome: no token injection and no Approov pinning. It is
            // therefore logged at error level rather than passed over quietly, so an
            // isolate running unprotected because a probe failed is visible in the
            // logs instead of looking like a deliberate bypass.
            final bool? reported = await _queryNativeFlag('isApproovEnabled');
            final bool nativeEnabled = reported ?? false;
            if (reported == null) {
              Log.e(
                  "$TAG: $isolate could not determine native protection state; "
                  "assuming bypass mode - requests from this isolate will carry no "
                  "Approov token and will not be pinned");
            }
            if (nativeEnabled) {
              effectiveConfig = _nativeProtectedConfig;
              Log.d(
                  "$TAG: $isolate empty configuration ignored; native layer already protected");
            } else {
              Log.d(
                  "$TAG: $isolate initialized without the Approov SDK (bypass mode)");
            }
          }

          // setup ready for callbacks from the platform layer if we are running
          // in the root isolate (this is not possible in background isolates)
          if (isRootIsolate) {
            _fgChannel.setMethodCallHandler((call) async {
              switch (call.method) {
                case "response":
                  _handleResponse(call.arguments);
              }
              return null;
            });
          }

          // initialization was successful - reset the runtime configuration and
          // commit the Dart state now, before any best-effort follow-up, so a
          // failure in telemetry cannot desynchronize Dart (bypass) from the
          // already-committed native state (protected). This matches
          // approov-service-okhttp, which commits service-layer state before
          // setting the user property.
          //
          // The reset sits immediately before the commit and nothing that can
          // throw is allowed between the two: a failure landing in that window
          // would wipe the runtime configuration (token headers, substitution
          // maps, exclusion regexes, mutator) while _initialConfig still named
          // the previous config, leaving a half-applied state behind a failed
          // attempt. State must only change on success.
          _resetServiceStateAfterSuccessfulInitialization();
          _isInitialized = true;
          _initialConfig = effectiveConfig;
          _isRootIsolate = isRootIsolate;
          Log.d("$TAG: $isolate initialization complete");
        } catch (err, stack) {
          Log.e("$TAG: $isolate initialization exception $err: $stack");
          throw ApproovException('$err', error: err);
        }

        if (config.isNotEmpty) {
          // best-effort: record the framework in use for metrics. The native
          // SDK is initialized at this point (this is skipped in bypass mode,
          // where it is not); a failure here must not fail the
          // already-committed initialization.
          try {
            final userProperty = "$_userPropertyPrefix/$serviceLayerVersion";
            await _invokeFgMethod('setUserProperty', <String, dynamic>{
              "property": userProperty,
            });
            // Debug level, so it appears only with
            // setLoggingLevel(ApproovLogLevel.TRACE): enough to confirm on a device
            // which version reported itself, without adding noise to normal runs.
            Log.d("$TAG: $isolate reported user property $userProperty");
          } catch (err) {
            Log.e("$TAG: $isolate setUserProperty failed (ignored): $err");
          }
        }
      }
    });
  }

  static void _resetServiceStateAfterSuccessfulInitialization() {
    _lastARC = "";
    _approovTokenHeader = APPROOV_HEADER;
    _approovTraceIDHeader = APPROOV_TRACE_ID_HEADER;
    _approovTokenPrefix = APPROOV_TOKEN_PREFIX;
    _useApproovStatusIfNoToken = false;
    _bindingHeader = null;
    _substitutionHeaders = {};
    _substitutionQueryParams = {};
    _exclusionURLRegexs = {};
    _serviceMutator = ApproovServiceMutator.DEFAULT;
    _messageSigning = null;
    _installMessageSigningAvailable = true;
    _hostCertificates = Map<String, List<Uint8List>?>();
    _configEpoch++;
  }

  /// Sets whether the Approov fetch status is used as the value of the token header when no token is
  /// available. When the token fetch fails and the service mutator lets the request proceed, the token
  /// header is sent with an empty token after any prefix by default. With this flag the token fetch
  /// status name, such as "NO_NETWORK" or "REJECTED", is sent instead, which lets your backend API see
  /// why a particular request carries no valid token. With this flag the default mutator also lets a
  /// request proceed on the network failures NO_NETWORK, POOR_NETWORK and MITM_DETECTED.
  ///
  /// @param shouldUse is true if the fetch status should be used as the token header value when no
  /// token is available
  static void setUseApproovStatusIfNoToken(bool shouldUse) {
    Log.d("$TAG: setUseApproovStatusIfNoToken $shouldUse");
    _useApproovStatusIfNoToken = shouldUse;
  }

  /// Gets whether status fallback in the configured token header is enabled.
  ///
  /// @return true if status fallback is enabled, otherwise false
  static bool getUseApproovStatusIfNoToken() {
    return _useApproovStatusIfNoToken;
  }

  /// Builds the value of the Approov token header from a token fetch result. If no token is available
  /// and setUseApproovStatusIfNoToken is enabled then the fetch status name is used instead of the
  /// empty token.
  ///
  /// @param prefix is the prefix to be placed before the token
  /// @param fetchResult is the token fetch result
  /// @return the value to set on the Approov token header
  static String _buildTokenHeaderValue(
      String prefix, ApproovTokenFetchResult fetchResult) {
    if (fetchResult.token.isEmpty && _useApproovStatusIfNoToken) {
      return prefix + fetchResult.tokenFetchStatus.name;
    }
    return prefix + fetchResult.token;
  }

  /// Adds the Approov token header, and the trace ID header if the SDK provides a trace ID, to a request
  /// that proceeds with Approov headers. After a failed fetch the token header holds an empty token after
  /// any prefix, or the status if setUseApproovStatusIfNoToken is enabled.
  ///
  /// @param setHeader sets a header on the request
  /// @param fetchResult is the token fetch result
  /// @param requestMutations records the headers that are set
  static void _applyTokenFetchResultHeaders(
    void Function(String name, String value) setHeader,
    ApproovTokenFetchResult fetchResult,
    ApproovRequestMutations requestMutations,
  ) {
    // the token header name and prefix are read together
    final String tokenHeader = _approovTokenHeader;
    final String tokenPrefix = _approovTokenPrefix;
    setHeader(tokenHeader, _buildTokenHeaderValue(tokenPrefix, fetchResult));
    requestMutations.setTokenHeaderKey(tokenHeader);

    // the trace ID header is added whenever the SDK provides a trace ID
    final String? traceIDHeader = _approovTraceIDHeader;
    final String traceID = fetchResult.traceID;
    if ((traceIDHeader != null) && traceID.isNotEmpty) {
      setHeader(traceIDHeader, traceID);
      requestMutations.setTraceIDHeaderKey(traceIDHeader);
    }
  }

  @visibleForTesting
  static void applyTokenFetchResultHeadersForTesting(
    Map<String, String> headers,
    ApproovTokenFetchResult fetchResult,
    ApproovRequestMutations requestMutations,
  ) {
    _applyTokenFetchResultHeaders(
      (name, value) => headers[name] = value,
      fetchResult,
      requestMutations,
    );
  }

  /// Sets service-layer logging level, which is INFO by default.
  ///
  /// This controls all logging emitted by this package. Set [ApproovLogLevel.DEBUG] when collecting
  /// diagnostics. Note that DEBUG logs the loggable token of each token fetch, which carries the
  /// device ID.
  ///
  /// @param level is the desired service-layer logging level
  static void setLoggingLevel(ApproovLogLevel level) {
    _approovLoggingLevel = level;
    Log.d("$TAG: logging level set to ${level.name}");
  }

  /// Gets the currently configured service-layer logging level.
  ///
  /// @return current service-layer logging level
  static ApproovLogLevel getLoggingLevel() {
    return _approovLoggingLevel;
  }

  /// Sets a development key indicating that the app is a development version and it should
  /// pass attestation even if the app is not registered or it is running on an emulator. The
  /// development key value can be rotated at any point in the account if a version of the app
  /// containing the development key is accidentally released. This is primarily
  /// used for situations where the app package must be modified or resigned in
  /// some way as part of the testing process.
  ///
  /// @param devKey is the development key to be used
  /// @throws ApproovException if there was a problem
  static Future<void> setDevKey(String devKey) async {
    Log.d("$TAG: setDevKey");
    await _requireInitialized();
    if (!_isApproovActive) {
      // Bypass mode (empty initial config): there is no active Approov SDK
      // instance to accept a development key, so reject rather than
      // forwarding a doomed call to the platform channel.
      throw ApproovException("Approov is not enabled");
    }
    final Map<String, dynamic> arguments = <String, dynamic>{
      "devKey": devKey,
    };
    try {
      await _invokeFgMethod('setDevKey', arguments);
    } catch (err) {
      throw ApproovException('$err', error: err);
    }
  }

  /// Sets the header that the Approov token is added on, as well as an optional prefix String (such as
  /// "Bearer "). By default the token is provided on "Approov-Token" with no prefix. Note that if no token
  /// could be obtained and the service mutator lets the request proceed, then the header is sent with an
  /// empty token after the prefix, or with the token fetch status if setUseApproovStatusIfNoToken is
  /// enabled.
  ///
  /// @param header is the header to place the Approov token on
  /// @param prefix is any prefix String for the Approov token header, or null for no prefix
  static void setTokenHeader(String header, String? prefix) {
    Log.d("$TAG: setTokenHeader $header, $prefix");
    _approovTokenHeader = header;
    _approovTokenPrefix = prefix ?? APPROOV_TOKEN_PREFIX;
  }

  /// Gets the header that is used to add the Approov token.
  ///
  /// @return the header used for the Approov token
  static String getTokenHeader() {
    return _approovTokenHeader;
  }

  /// Gets the prefix that is added before the Approov token in the header.
  ///
  /// @return the prefix added before the Approov token
  static String getTokenPrefix() {
    return _approovTokenPrefix;
  }

  /// Sets the header that any Approov TraceID value provided by the SDK is added on. By default the
  /// TraceID is provided on "Approov-TraceID" if one is available.
  ///
  /// @param header is the header to place the Approov TraceID on, or null to disable the header
  static void setTraceIDHeader(String? header) {
    Log.d("$TAG: setTraceIDHeader $header");
    _approovTraceIDHeader = header;
  }

  /// Gets the header that is used to add the Approov TraceID.
  ///
  /// @return the header used for the Approov TraceID, or null if disabled
  static String? getTraceIDHeader() {
    return _approovTraceIDHeader;
  }

  /// Sets the header that the Approov token is added on, as well as an optional prefix String.
  /// Deprecated: use setTokenHeader instead.
  ///
  /// @param header is the header to place the Approov token on
  /// @param prefix is any prefix String for the Approov token header, or null for no prefix
  @Deprecated('Use setTokenHeader')
  static void setApproovHeader(String header, String? prefix) {
    setTokenHeader(header, prefix);
  }

  /// Sets the header that any Approov TraceID value is added on. Deprecated: use setTraceIDHeader
  /// instead.
  ///
  /// @param header is the header to carry the Approov TraceID, or null to disable
  @Deprecated('Use setTraceIDHeader')
  static void setApproovTraceIDHeader(String? header) {
    setTraceIDHeader(header);
  }

  /// Gets the header used to carry the Approov TraceID, or null if disabled. Deprecated: use
  /// getTraceIDHeader instead.
  ///
  /// @return the header used for the Approov TraceID, or null if disabled
  @Deprecated('Use getTraceIDHeader')
  static String? getApproovTraceIDHeader() {
    return getTraceIDHeader();
  }

  /// Enables automatic message signing for outgoing requests. The Approov SDK provides the signing key after a
  /// successful attestation and the resulting signature is attached to each protected request via the standard
  /// `Signature` and `Signature-Input` headers as defined by the HTTP Message Signatures specification. Provide
  /// a [defaultFactory] to control which components are included in the canonical representation, or optionally
  /// override the configuration for specific hosts via [hostFactories].
  static void enableMessageSigning({
    SignatureParametersFactory? defaultFactory,
    Map<String, SignatureParametersFactory>? hostFactories,
  }) {
    final effectiveDefaultFactory =
        defaultFactory ?? SignatureParametersFactory.generateDefaultFactory();
    if (hostFactories != null) {
      for (final entry in hostFactories.entries) {
        if (entry.key.isEmpty) {
          throw ArgumentError('Each host key must be a non-empty string');
        }
      }
    }
    final messageSigning = ApproovMessageSigning()
      ..setDefaultFactory(effectiveDefaultFactory);
    hostFactories?.forEach(messageSigning.putHostFactory);
    _messageSigning = messageSigning;
    Log.d("$TAG: enableMessageSigning configured");
  }

  /// Disables automatic Approov message signing for subsequent requests.
  static void disableMessageSigning() {
    if (_messageSigning != null) Log.d("$TAG: disableMessageSigning");
    _messageSigning = null;
  }

  @visibleForTesting
  static ApproovMessageSigning? messageSigningForTesting() => _messageSigning;

  /// Snapshot of the mutable runtime configuration, so tests can assert that a
  /// successful (re-)initialization resets every field
  /// rather than the subset with individual getters.
  @visibleForTesting
  static Map<String, Object?> runtimeStateForTesting() => <String, Object?>{
        'approovTokenHeader': _approovTokenHeader,
        'approovTraceIDHeader': _approovTraceIDHeader,
        'approovTokenPrefix': _approovTokenPrefix,
        'useApproovStatusIfNoToken': _useApproovStatusIfNoToken,
        'bindingHeader': _bindingHeader,
        'substitutionHeaders': Map<String, String>.of(_substitutionHeaders),
        'substitutionQueryParams': _substitutionQueryParams.keys.toSet(),
        'exclusionURLRegexs': _exclusionURLRegexs.keys.toSet(),
        'hostCertificateHosts': _hostCertificates.keys.toSet(),
      };

  /// Sets a binding header that must be present on all requests using the Approov service. A
  /// header should be chosen whose value is unchanging for most requests (such as an
  /// Authorization header). A hash of the header value is included in the issued Approov tokens
  /// to bind them to the value. This may then be verified by the backend API integration. This
  /// method should typically only be called once.
  ///
  /// @param header is the header to use for Approov token binding
  static void setBindingHeader(String header) {
    Log.d("$TAG: setBindingHeader $header");
    _bindingHeader = header;
  }

  /// Sets the service mutator that makes the decisions in the Approov flows, such as
  /// [ApproovServiceMutator.CLOSE_FAILURE] or [ApproovServiceMutator.ALWAYS_PROCEED], or your own
  /// subclass. Passing null restores [ApproovServiceMutator.DEFAULT], which is CLOSE_FAILURE.
  ///
  /// @param mutator is the mutator implementation, or null to reset to default
  static void setServiceMutator(ApproovServiceMutator? mutator) {
    _serviceMutator = mutator ?? ApproovServiceMutator.DEFAULT;
    Log.d("$TAG: setServiceMutator $_serviceMutator");
  }

  /// Gets the currently configured service mutator.
  ///
  /// @return the active mutator implementation
  static ApproovServiceMutator getServiceMutator() {
    return _serviceMutator;
  }

  /// Adds the name of a header which should be subject to secure strings substitution. This
  /// means that if the header is present then the value will be used as a key to look up a
  /// secure string value which will be substituted into the header value instead. This allows
  /// easy migration to the use of secure strings. A required prefix may be specified to deal with
  /// cases such as the use of "Bearer " prefixed before values in an authorization header. Note that a
  /// secure string is only substituted into a request sent over https to a token-protected or
  /// secrets-only API. If the secure string fetch fails and the request proceeds, the fetch status name
  /// (such as "REJECTED") replaces the placeholder after the prefix.
  ///
  /// @param header is the header to be marked for substitution
  /// @param requiredPrefix is any required prefix to the value being substituted or null if not required
  static void addSubstitutionHeader(String header, String? requiredPrefix) {
    Log.d("$TAG: addSubstitutionHeader $header");
    if (requiredPrefix == null)
      _substitutionHeaders[header] = "";
    else
      _substitutionHeaders[header] = requiredPrefix;
  }

  /// Removes a header previously added using addSubstitutionHeader.
  ///
  /// @param header is the header to be removed for substitution
  static void removeSubstitutionHeader(String header) {
    Log.d("$TAG: removeSubstitutionHeader $header");
    _substitutionHeaders.remove(header);
  }

  /// Adds a query parameter key for automatic secure string substitution.
  ///
  /// When this key is present in an outgoing URL, the existing value is treated as a secure string key
  /// and replaced before the request is opened. Every occurrence of the key in the query is
  /// substituted. Note that a secure string is only substituted into a request sent over https to a
  /// token-protected or secrets-only API. If the secure string fetch fails and the request proceeds, the
  /// fetch status name (such as "REJECTED") becomes the value instead.
  ///
  /// @param key is the query parameter key to register for substitution
  static void addSubstitutionQueryParam(String key) {
    Log.d("$TAG: addSubstitutionQueryParam $key");
    final pattern = _queryParamPattern(key);
    if (pattern != null) _substitutionQueryParams[key] = pattern;
  }

  /// Removes a query parameter key previously registered for substitution.
  ///
  /// @param key is the query parameter key to unregister
  static void removeSubstitutionQueryParam(String key) {
    Log.d("$TAG: removeSubstitutionQueryParam $key");
    _substitutionQueryParams.remove(key);
  }

  /// Adds an exclusion URL regular expression. If a URL for a request matches this regular expression
  /// then it will not be subject to any Approov protection. Note that this facility must be used with
  /// EXTREME CAUTION due to the impact of dynamic pinning. Pinning may be applied to all domains added
  /// using Approov, and updates to the pins are received when an Approov fetch is performed. If you
  /// exclude some URLs on domains that are protected with Approov, then these will be protected with
  /// Approov pins but without a path to update the pins until a URL is used that is not excluded. Thus
  /// you are responsible for ensuring that there is always a possibility of calling a non-excluded
  /// URL, or you should make an explicit call to fetchToken if there are persistent pinning failures.
  /// Conversely, use of those option may allow a connection to be established before any dynamic pins
  /// have been received via Approov, thus potentially opening the channel to a MitM.
  ///
  /// @param urlRegex is the regular expression that will be compared against URLs to exclude them
  static void addExclusionURLRegex(String urlRegex) {
    try {
      RegExp regExp = RegExp(urlRegex);
      _exclusionURLRegexs[urlRegex] = regExp;
      Log.d("$TAG: addExclusionURLRegex $urlRegex");
    } on FormatException catch (e) {
      Log.d("$TAG: addExclusionURLRegex $urlRegex: ${e.message}");
    }
  }

  /// Removes an exclusion URL regular expression previously added using addExclusionURLRegex.
  ///
  /// @param urlRegex is the regular expression that will be compared against URLs to exclude them
  static void removeExclusionURLRegex(String urlRegex) {
    Log.d("$TAG: removeExclusionURLRegex $urlRegex");
    _exclusionURLRegexs.remove(urlRegex);
  }

  /// Performs a precheck to determine if the app will pass attestation. This requires secure
  /// strings to be enabled for the account, although no strings need to be set up. This will
  /// likely require network access so may take some time to complete. It should always be called
  /// with await to allow capture of any ApproovException thrown, if the precheck fails or if there
  /// is some other problem. ApproovRejectionException is thrown if the app has failed Approov checks
  /// or ApproovNetworkException for networking issues where a user initiated retry of the operation
  /// should be allowed. An ApproovRejectionException may provide additional information about the
  /// cause of the rejection.
  ///
  /// @throws ApproovException if there was a problem
  static Future<void> precheck() async {
    // try and fetch a non-existent secure string in order to check for a rejection
    // setup a Completer for the transaction ID we are going to use
    await _requireInitialized();
    if (!_isApproovActive) {
      // Bypass mode (empty initial config): there is no active Approov SDK
      // instance to attest, so reject rather than forwarding a doomed call
      // to the platform channel.
      throw ApproovException("Approov is not enabled");
    }
    Completer<dynamic> completer = new Completer<dynamic>();
    String transactionID = ApproovService.transactionID.toString();
    ApproovService.transactionID++;
    _platformTransactions[transactionID] = completer;

    // setup the arguments for the fetch
    final Map<String, dynamic> arguments = <String, dynamic>{
      "transactionID": transactionID,
      "key": "precheck-dummy-key",
      "newDef": null,
      "performCallBack": _isRootIsolate ? "YES" : "NO",
    };

    // initiate the fetch at the platform layer
    try {
      await _invokeFgMethod('fetchSecureString', arguments);
    } catch (err) {
      throw ApproovException('$err', error: err);
    }

    // if we are running in a background isolate then we cannot receive callbacks
    // so we must wait on the result, but we do this in the background channel which
    // uses a background thread so that we don't block the main thread
    if (!_isRootIsolate) {
      final Map<String, dynamic> waitArgs = <String, dynamic>{
        "transactionID": transactionID,
      };
      final results = await _invokeBgMethod('waitForFetchValue', waitArgs);
      completer.complete(results);
      _platformTransactions.remove(transactionID);
    }

    // wait for the secure string fetch to complete
    ApproovTokenFetchResult fetchResult;
    try {
      Map fetchResultMap = await completer.future;
      fetchResult = ApproovTokenFetchResult.fromTokenFetchResultMap(
        fetchResultMap,
        useApproovStatusIfNoToken: _useApproovStatusIfNoToken,
      );
      _recordLastARC(fetchResult);
      String isolate = _isRootIsolate ? "root" : "background";
      Log.d("$TAG: $isolate precheck: ${fetchResult.tokenFetchStatus.name}");
    } catch (err) {
      _recordLastARC(null);
      throw ApproovException('$err', error: err);
    }

    await _invokeMutator("handlePrecheckResult",
        (mutator) => mutator.handlePrecheckResult(fetchResult));
  }

  /// Gets the device ID used by Approov to identify the particular device that the SDK is running on. Note that
  /// different Approov apps on the same device will return a different ID. Moreover, the ID may be changed by an
  /// uninstall and reinstall of the app.
  ///
  /// @return String representation of the device ID
  static Future<String> getDeviceID() async {
    await _requireInitialized();
    if (!_isApproovActive) {
      // Bypass mode (empty initial config): there is no active Approov SDK
      // instance to provide a device ID, so reject rather than forwarding a
      // doomed call to the platform channel.
      throw ApproovException("Approov is not enabled");
    }
    try {
      String deviceID = await _invokeFgMethod('getDeviceID');
      Log.d("$TAG: getDeviceID: $deviceID");
      return deviceID;
    } catch (err) {
      throw ApproovException('$err', error: err);
    }
  }

  /// Determines if the ApproovService is enabled, which is true once any initialize has succeeded,
  /// including bypass mode with an empty configuration. This is the same as [isInitialized].
  ///
  /// @return true if the service has been enabled by a successful initialize, false otherwise
  static Future<bool> isApproovServiceEnabled() {
    return isInitialized();
  }

  /// Determines if Approov protection is enabled, which is true once the Approov SDK has been initialized
  /// with a non-empty configuration. It is false before initialization and in bypass mode. This is the
  /// same as [isApproovEnabled].
  ///
  /// @return true if the Approov SDK is initialized and requests are protected, false otherwise
  static Future<bool> isApproovProtectionEnabled() {
    return isApproovEnabled();
  }

  /// Sets an install attributes token to be sent to the server and associated with this particular app
  /// installation for future Approov token fetches. The token must be signed, within its expiry time and
  /// bound to the correct device ID for it to be accepted by the server. Calling this method ensures that
  /// the next call to fetch an Approov token will not use a cached version, so that this information can
  /// be transmitted to the server.
  ///
  /// @param attrs is the signed JWT holding the new install attributes
  /// @throws ApproovException if the attrs parameter is invalid, or if Approov protection is not enabled
  static Future<void> setInstallAttributes(String attrs) async {
    Log.d("$TAG: setInstallAttributes");
    await _requireInitialized();
    if (!_isApproovActive) {
      // bypass mode: there is no active Approov SDK instance to accept the install attributes
      throw ApproovException("setInstallAttributes: Approov is not enabled");
    }
    final Map<String, dynamic> arguments = <String, dynamic>{
      "attrs": attrs,
    };
    try {
      await _invokeFgMethod('setInstallAttrsInToken', arguments);
    } catch (err) {
      throw ApproovException("setInstallAttributes: $err", error: err);
    }
  }

  /// Returns whether the Approov service layer has been initialized. This is true
  /// even when initialized in bypass mode with an empty configuration string - it
  /// does not indicate that Approov protection is actually active. Use
  /// [isApproovEnabled] for that. The answer is read from the native layer, which
  /// holds the state process-wide - a static, so it is shared by every
  /// FlutterEngine in the process, not just the one this isolate belongs to -
  /// rather than a local Dart flag: Dart-level
  /// state is per-isolate and a background isolate that never itself called
  /// [initialize] would otherwise report false even though the SDK is already
  /// initialized from another isolate. Returns false, rather than throwing, only
  /// when the native layer reports uninitialized or is unreachable.
  ///
  /// @return true if the service layer has been initialized
  static Future<bool> isInitialized() async {
    // Settle any in-flight initialize started by *this* isolate so a same-isolate
    // caller gets a consistent answer. An absent or failed local attempt is not
    // decisive - another isolate may have initialized the process-wide native SDK
    // - so always fall through to the authoritative native query.
    if (_futureInitialization != null) {
      try {
        await _futureInitialization;
      } catch (_) {
        // ignore - native is the source of truth, queried below
      }
    }
    try {
      return await _queryNativeFlag('isInitialized') ?? false;
    } catch (_) {
      return false;
    }
  }

  /// Returns whether Approov-backed protection (token injection, pinning, secure
  /// string substitution) is actually active. Returns false when the service
  /// layer is initialized in bypass mode with an empty configuration string. Like
  /// [isInitialized], the answer is read from process-wide native state (a static,
  /// shared across FlutterEngines) rather than a per-isolate Dart flag, and returns
  /// false (rather than throwing) only when the native layer reports protection
  /// inactive or is unreachable.
  ///
  /// @return true if Approov protection is active
  static Future<bool> isApproovEnabled() async {
    // See [isInitialized] - settle this isolate's own initialize if any, then
    // defer to native as the authoritative, cross-isolate source of truth.
    if (_futureInitialization != null) {
      try {
        await _futureInitialization;
      } catch (_) {
        // ignore - native is the source of truth, queried below
      }
    }
    try {
      return await _queryNativeFlag('isApproovEnabled') ?? false;
    } catch (_) {
      return false;
    }
  }

  /// Gets the Attestation Response Code (ARC) from the most recent token, secure string or custom JWT
  /// fetch made by this layer, either for a request or by a direct method. It performs no fetch of its
  /// own, so it can be read after a rejected request to correlate with your backend API. An empty string
  /// is returned if no fetch has been made, if the last fetch carried no ARC or failed without a result,
  /// or if ARC is not enabled for the account. Note that it is preferable to obtain the ARC on the server
  /// side where possible.
  ///
  /// @return the ARC of the most recent fetch, or an empty string
  static Future<String> getLastARC() async {
    return _lastARC;
  }

  /// Records the ARC of a fetch result as the most recent one. An empty ARC, or a fetch that failed
  /// without a result, clears the previous value, as the ARC belongs to the last fetch.
  ///
  /// @param fetchResult is the fetch result, or null if the fetch failed without a result
  static void _recordLastARC(ApproovTokenFetchResult? fetchResult) {
    _lastARC = (fetchResult != null) ? fetchResult.arc : "";
  }

  /// Sets a hash of the given data value into any future Approov tokens obtained in the 'pay' claim. If the data values
  /// are transmitted to the API backend along with the Approov token then this allows the backend to check that the
  /// data value was indeed known to the app at the time of the token fetch and hasn't been spoofed. If the data is the
  /// same as any previous one set then the token does not need to be updated. Otherwise the next token fetch causes a
  /// new attestation to fetch a new token. Note that this should not be done frequently due to the additional latency on
  /// token fetching that will be caused. The hash appears in the 'pay' claim of the Approov token as a base64 encoded
  /// string of the SHA256 hash of the data. Note that the data is hashed locally and never sent to the Approov cloud service.
  ///
  /// @param data is the data whose SHA256 hash is to be included in future Approov tokens
  /// @throws ApproovException if there was a problem
  static Future<void> setDataHashInToken(String data) async {
    Log.d("$TAG: setDataHashInToken");
    await _requireInitialized();
    if (!_isApproovActive) {
      // Bypass mode (empty initial config): this only stages data for a
      // future token fetch that will never happen in bypass mode, so
      // silently accept and do nothing rather than forwarding a doomed call
      // to the platform channel.
      Log.d("$TAG: setDataHashInToken skipped in bypass mode");
      return;
    }
    final Map<String, dynamic> arguments = <String, dynamic>{
      "data": data,
    };
    try {
      await _invokeFgMethod('setDataHashInToken', arguments);
    } catch (err) {
      throw ApproovException('$err', error: err);
    }
  }

  /// Initiates a request to obtain an Approov token and other results. If an Approov token fetch has been completed
  /// previously and the tokens are unexpired then this may return the same one without a need to perform a network
  /// transaction. Note though that the caller should never cache the Approov token as it may become invalidated at any point.
  ///
  /// If a new Approov token is required then a more extensive app measurement is performed that involves communicating
  /// with the Approov cloud service. Thus this method may take up to several seconds to complete. Note that if the
  /// attestation is rejected by the Approov cloud service then a token is still returned, it just won't be signed
  /// with the correct signature so the failure is detected when any API, to which the token is presented, verifies it.
  ///
  /// All calls must provide the full request URL (including path) of the API to which the Approov token is going
  /// to be sent. Different API domains will have different Approov tokens associated with them so it is important that
  /// the Approov token is only sent to requests for that URL. If the domain has not been configured using the Approov
  /// CLI then an ApproovException is thrown. Note that there are various other reasons that an ApproovException might also
  /// be thrown. If the fetch fails due to a networking issue, and should be retried at some later point, then an
  /// ApproovNetworkException is thrown.
  ///
  /// @param url provides the full request URL (including path) for which a token is being fetched
  /// @return results of fetching a token
  /// @throws ApproovException if there was a problem
  static Future<String> fetchToken(String url) async {
    // Ensure initialization has genuinely settled before consulting
    // _initialConfig below. This is safe even though _fetchApproovToken calls
    // _requireInitialized() again internally: awaiting an already-completed
    // Future a second time is harmless, and it also gives the correct,
    // specific "not initialized" error for the genuinely-never-initialized
    // case rather than the misleading "Approov is not enabled".
    await _requireInitialized();
    if (!_isApproovActive) {
      // Bypass mode (empty initial config): there is no active Approov SDK
      // instance to fetch a token from, so reject rather than forwarding a
      // doomed call to the platform channel.
      throw ApproovException("Approov is not enabled");
    }
    // fetch the Approov token
    ApproovTokenFetchResult fetchResult = await _fetchApproovToken(url);
    String isolate = _isRootIsolate ? "root" : "background";
    Log.d(
        "$TAG: $isolate fetchToken for ${approovLoggableURL(url)}: ${fetchResult.loggableToken}");

    await _invokeMutator("handleFetchTokenResult",
        (mutator) => mutator.handleFetchTokenResult(fetchResult));
    return fetchResult.token;
  }

  /// Gets the signature for the given message using the account message signing key. Deprecated: use
  /// getAccountMessageSignature instead.
  ///
  /// @param message is the message whose content is to be signed
  /// @return base64 encoded signature of the message
  /// @throws ApproovException if there was a problem
  @Deprecated('Use getAccountMessageSignature')
  static Future<String> getMessageSignature(String message) {
    return getAccountMessageSignature(message);
  }

  /// Gets the account message signature from a platform layer that has no getAccountMessageSignature
  /// method.
  ///
  /// @param message is the message whose content is to be signed
  /// @return base64 encoded signature of the message
  /// @throws ApproovException if there was a problem
  static Future<String> _getLegacyMessageSignature(String message) async {
    final Map<String, dynamic> arguments = <String, dynamic>{
      "message": message,
    };
    try {
      String messageSignature =
          await _invokeFgMethod('getMessageSignature', arguments);
      return messageSignature;
    } catch (err) {
      throw ApproovException('$err', error: err);
    }
  }

  /// Gets the signature for the given message using the account message signing key. This key is
  /// transmitted to the SDK after a successful token fetch if the facility is enabled for the account.
  /// Note that if the attestation failed then the signing key provided is actually random so that the
  /// signature will be incorrect. An Approov token should always be included in the message being signed
  /// and sent alongside this signature to prevent replay attacks.
  ///
  /// @param message is the message whose content is to be signed
  /// @return base64 encoded signature of the message
  /// @throws ApproovException if there was a problem
  static Future<String> getAccountMessageSignature(String message) async {
    Log.d("$TAG: getAccountMessageSignature");
    await _requireInitialized();
    if (!_isApproovActive) {
      // bypass mode: there is no active Approov SDK instance to provide a signing key
      throw ApproovException("Approov is not enabled");
    }
    final Map<String, dynamic> arguments = <String, dynamic>{
      "message": message,
    };
    try {
      return await _invokeFgMethod('getAccountMessageSignature', arguments);
    } on MissingPluginException {
      return await _getLegacyMessageSignature(message);
    } catch (err) {
      throw ApproovException('$err', error: err);
    }
  }

  /// Gets the signature for the given message using the **install** message signing
  /// key, the per-installation ECDSA P-256 key whose public half is carried in the
  /// Approov token as the `ipk` claim. A backend verifies the signature with that
  /// public key, so the token must be sent alongside the signature.
  ///
  /// This is the manual counterpart to install message signing applied
  /// automatically by [enableMessageSigning]; use it when the automatic
  /// interceptor path cannot be used, for example when signing a payload that is
  /// not an HTTP request.
  ///
  /// The returned signature is base64 of the **raw** 64-byte r||s form, converted
  /// from the DER encoding the platform SDK produces, which is what RFC 9421
  /// `ecdsa-p256-sha256` verifiers expect.
  ///
  /// @param message is the message whose signature is to be computed
  /// @return base64 encoded raw ECDSA signature of the message
  /// @throws ApproovException if the service layer is in bypass mode, the platform
  ///     does not support install message signing, or no signature could be produced
  static Future<String> getInstallMessageSignature(String message) async {
    Log.d("$TAG: getInstallMessageSignature");
    await _requireInitialized();
    if (!_isApproovActive) {
      // Bypass mode (empty initial config): there is no active Approov SDK
      // instance holding an install key, so reject rather than forwarding a
      // doomed call to the platform channel.
      throw ApproovException("Approov is not enabled");
    }
    try {
      return await _getInstallMessageSignature(message);
    } on ApproovException {
      rethrow;
    } catch (err) {
      // The internal helper signals every failure as StateError, including
      // "not supported on this platform"; surface it in this API's own currency
      // so callers catch one exception type across the whole service layer.
      throw ApproovException('getInstallMessageSignature: $err', error: err);
    }
  }

  /// Gets the current time in milliseconds since the epoch, adjusted by the offset between the device
  /// clock and the clock of the Approov servers that the SDK learns at each attestation. Before the
  /// first attestation of the installation it is the device clock. Message signatures take their created
  /// and expires times from it, so that a device whose clock is wrong still signs within the window your
  /// backend accepts. Note that this gives the device clock if the server adjusted time is not available.
  ///
  /// @return the current time in milliseconds since the epoch, adjusted to the Approov servers' clock
  /// @throws ApproovException if Approov is not initialized or is in bypass mode
  static Future<int> getServerAdjustedCurrentTimeMS() async {
    await _requireInitialized();
    if (!_isApproovActive) throw ApproovException("Approov is not enabled");
    return _serverAdjustedTimeMS();
  }

  /// Gets the server adjusted time from the SDK, using the device clock with one warning if the SDK does
  /// not give it. Message signing calls this directly, so that it never fails on the time.
  ///
  /// @return the current time in milliseconds since the epoch
  static Future<int> _serverAdjustedTimeMS() async {
    String reason;
    try {
      final time =
          await _fgChannel.invokeMethod<int>('getServerAdjustedCurrentTimeMS');
      if ((time != null) && (time > 0)) return time;
      reason = "no time returned";
    } on Exception catch (err) {
      reason = "$err";
    }
    final line =
        "$TAG: getServerAdjustedCurrentTimeMS unavailable, using the device clock: $reason";
    if (_serverTimeFallbackLogged) {
      Log.d(line);
    } else {
      _serverTimeFallbackLogged = true;
      Log.w(line);
    }
    return DateTime.now().millisecondsSinceEpoch;
  }

  /// Clears the once per process flags of the message signing logs, so that each test sees the first
  /// log of a kind at its visible level.
  @visibleForTesting
  static void resetMissingSignatureLogsForTesting() {
    _serverTimeFallbackLogged = false;
    _installMissingLogged = false;
    _accountMissingLogged = false;
    _unsignedLogged = false;
    _signerAndEnabledSigningLogged = false;
  }

  /// Fetches a secure string with the given key. If newDef is not null then a
  /// secure string for the particular app instance may be defined. In this case the
  /// new value is returned as the secure string. Use of an empty string for newDef removes
  /// the string entry. Note that this call may require network transaction and thus may take some
  /// time. You should always call with await. If the attestation fails for any reason then an
  /// ApproovException is thrown. This will be ApproovRejectionException if the app has failed
  /// Approov checks or ApproovNetworkException for networking issues where a user initiated retry
  /// of the operation should be allowed. Note that the returned string should NEVER be cached by
  /// your app, you should call this function when it is needed.
  ///
  /// @param key is the secure string key to be looked up
  /// @param newDef is any new definition for the secure string, or null for lookup only
  /// @return secure string (should not be cached by your app) or null if it was not defined
  /// @throws ApproovException if there was a problem
  static Future<String?> fetchSecureString(String key, String? newDef) async {
    // ensure the SDK is initialized
    await _requireInitialized();
    if (!_isApproovActive) {
      // Bypass mode (empty initial config): there is no active Approov SDK
      // instance to fetch secure strings from, so reject rather than
      // forwarding a doomed call to the platform channel.
      throw ApproovException("Approov is not enabled");
    }

    // determine the type of operation as the values themselves cannot be logged
    String type = "lookup";
    if (newDef != null) type = "definition";

    // setup a Completer for the transaction ID we are going to use
    Completer<dynamic> completer = new Completer<dynamic>();
    String transactionID = ApproovService.transactionID.toString();
    ApproovService.transactionID++;
    _platformTransactions[transactionID] = completer;

    // setup the arguments for the fetch
    final Map<String, dynamic> arguments = <String, dynamic>{
      "transactionID": transactionID,
      "key": key,
      "newDef": newDef,
      "performCallBack": _isRootIsolate ? "YES" : "NO",
    };

    // start the secure string fetch in the platform layer
    try {
      await _invokeFgMethod('fetchSecureString', arguments);
    } catch (err) {
      throw ApproovException('$err', error: err);
    }

    // if we are running in a background isolate then we cannot receive callbacks
    // so we must wait on the result, but we do this in the background channel which
    // uses a background thread so that we don't block the main thread
    if (!_isRootIsolate) {
      final Map<String, dynamic> waitArgs = <String, dynamic>{
        "transactionID": transactionID,
      };
      final results = await _invokeBgMethod('waitForFetchValue', waitArgs);
      completer.complete(results);
      _platformTransactions.remove(transactionID);
    }

    // wait for the secure string fetch to complete
    ApproovTokenFetchResult fetchResult;
    try {
      Map fetchResultMap = await completer.future;
      fetchResult = ApproovTokenFetchResult.fromTokenFetchResultMap(
        fetchResultMap,
        useApproovStatusIfNoToken: _useApproovStatusIfNoToken,
      );
      _recordLastARC(fetchResult);
      String isolate = _isRootIsolate ? "root" : "background";
      Log.d(
          "$TAG: $isolate fetchSecureString $type: $key, ${fetchResult.tokenFetchStatus.name}");
    } catch (err) {
      _recordLastARC(null);
      throw ApproovException('$err', error: err);
    }

    await _invokeMutator("handleFetchSecureStringResult",
        (mutator) => mutator.handleFetchSecureStringResult(fetchResult, type, key));
    return fetchResult.secureString;
  }

  /// Fetches a custom JWT with the given payload. Note that this call will require network
  /// transaction and thus will take some time. It should always be called with await.
  /// If the attestation fails for any reason then an ApproovException is thrown. This will be
  /// ApproovRejectionException if the app has failed Approov checks or ApproovNetworkException
  /// for networking issues where a user initiated retry of the operation should be allowed.
  ///
  /// @param payload is the marshaled JSON object for the claims to be included
  /// @return custom JWT string
  /// @throws ApproovException if there was a problem
  static Future<String> fetchCustomJWT(String payload) async {
    // wait on any pending initialization
    await _requireInitialized();
    if (!_isApproovActive) {
      // Bypass mode (empty initial config): there is no active Approov SDK
      // instance to fetch a custom JWT from, so reject rather than
      // forwarding a doomed call to the platform channel.
      throw ApproovException("Approov is not enabled");
    }

    // start the custom JWT creation in the platform layer
    // setup a Completer for the transaction ID we are going to use
    Completer<dynamic> completer = new Completer<dynamic>();
    String transactionID = ApproovService.transactionID.toString();
    ApproovService.transactionID++;
    _platformTransactions[transactionID] = completer;

    // setup the arguments for the fetch
    final Map<String, dynamic> arguments = <String, dynamic>{
      "transactionID": transactionID,
      "payload": payload,
      "performCallBack": _isRootIsolate ? "YES" : "NO",
    };

    // start the custom JWT creation in the platform layer
    try {
      await _invokeFgMethod('fetchCustomJWT', arguments);
    } catch (err) {
      throw ApproovException('$err', error: err);
    }

    // if we are running in a background isolate then we cannot receive callbacks
    // so we must wait on the result, but we do this in the background channel which
    // uses a background thread so that we don't block the main thread
    if (!_isRootIsolate) {
      final Map<String, dynamic> waitArgs = <String, dynamic>{
        "transactionID": transactionID,
      };
      final results = await _invokeBgMethod('waitForFetchValue', waitArgs);
      completer.complete(results);
      _platformTransactions.remove(transactionID);
    }

    // wait until the custom JWT creation is completed
    ApproovTokenFetchResult fetchResult;
    try {
      Map fetchResultMap = await completer.future;
      fetchResult = ApproovTokenFetchResult.fromTokenFetchResultMap(
        fetchResultMap,
        useApproovStatusIfNoToken: _useApproovStatusIfNoToken,
      );
      _recordLastARC(fetchResult);
      String isolate = _isRootIsolate ? "root" : "background";
      Log.d(
          "$TAG: $isolate fetchCustomJWT: ${fetchResult.tokenFetchStatus.name}");
    } catch (err) {
      _recordLastARC(null);
      throw ApproovException('$err', error: err);
    }

    await _invokeMutator("handleFetchCustomJWTResult",
        (mutator) => mutator.handleFetchCustomJWTResult(fetchResult));

    // provide the custom JWT
    return fetchResult.token;
  }

  /// Fetches the current configuration for the SDK. Normally this method returns the latest configuration that is
  /// available and is cached in the SDK. Thus the method will return quickly. However, if this method is called when
  /// there has been no prior call to fetch an Approov token then a network request to the Approov cloud service will be
  /// made to obtain any latest configuration update. The maximum timeout period is set to be quite short but the caller
  /// must be aware that this delay may occur. This also updates the current configuration epoch which is stored at
  /// the platform layer and used to determine if the configuration has changed across isolates.
  ///
  /// @return String representation of the configuration
  /// @throws ApproovException if there was a problem
  static Future<String> _fetchConfig() async {
    await _requireInitialized();
    try {
      String config = await _invokeFgMethod('fetchConfig');
      _configEpoch = await _invokeFgMethod('getConfigEpoch');
      return config;
    } catch (err) {
      throw ApproovException('$err', error: err);
    }
  }

  /// Fetches the pins from the current configuration of the SDK. This is returned as a map from URL domain (hostname
  /// only) to the possible pins for that domain. If there is no map entry for a domain then that indicates that the
  /// connection is not specifically pinned, or managed trust roots should be used if they are present (keyed from the
  /// "*" domain). The type of pin requested determines the data in each of the pins. This is typically the base64 encoding
  /// of the hash of some aspect of the certificate. A connection is considered to be valid if any certificate in the chain
  /// presented is one with the same hash as one in the array of hashes.
  ///
  /// @param pinType is the type of pinning information that is required
  /// @return Map from domain to the list of strings providing the pins
  /// @throws ApproovException if there was a problem
  static Future<Map> getPins(String pinType) async {
    await _requireInitialized();
    if (!_isApproovActive) {
      // Bypass mode (empty initial config): there is no active pinning
      // configuration, so an empty map ("no pinning info") is the
      // informationally correct answer rather than an error. This also
      // keeps getLastARC's internal use of getPins on its normal success
      // path rather than forcing it through an exception branch.
      return {};
    }
    final Map<String, dynamic> arguments = <String, dynamic>{
      "pinType": pinType,
    };
    try {
      Map pins = await _invokeBgMethod('getPins', arguments);
      return pins;
    } catch (err) {
      throw ApproovException('$err', error: err);
    }
  }

  /// Internal method for fetching an Approov token from the SDK.
  ///
  /// @param url provides the full request URL (including path) for which a token is being fetched
  /// @return results of fetching a token
  /// @throws ApproovException if there was a problem
  static Future<ApproovTokenFetchResult> _fetchApproovToken(String url) async {
    await _requireInitialized();
    try {
      // setup a Completer for the transaction ID we are going to use
      Completer<dynamic> completer = new Completer<dynamic>();
      String transactionID = ApproovService.transactionID.toString();
      ApproovService.transactionID++;
      _platformTransactions[transactionID] = completer;

      // create the arguments for the transaction
      final Map<String, dynamic> arguments = <String, dynamic>{
        "transactionID": transactionID,
        "url": url,
        "performCallBack": _isRootIsolate ? "YES" : "NO",
      };

      // start the Approov token fetching process
      await _invokeFgMethod('fetchApproovToken', arguments);

      // if we are running in a background isolate then we cannot receive callbacks
      // so we must wait on the result, but we do this in the background channel which
      // uses a background thread so that we don't block the main thread
      if (!_isRootIsolate) {
        final Map<String, dynamic> waitArgs = <String, dynamic>{
          "transactionID": transactionID,
        };
        final results = await _invokeBgMethod('waitForFetchValue', waitArgs);
        completer.complete(results);
        _platformTransactions.remove(transactionID);
      }

      // wait for the transaction to complete
      final results = await completer.future;
      _configEpoch = results['ConfigEpoch'];
      ApproovTokenFetchResult tokenFetchResult =
          ApproovTokenFetchResult.fromTokenFetchResultMap(
        results,
        requestURL: url,
        useApproovStatusIfNoToken: _useApproovStatusIfNoToken,
      );
      _recordLastARC(tokenFetchResult);
      return tokenFetchResult;
    } catch (err) {
      _recordLastARC(null);
      throw ApproovException('$err', error: err);
    }
  }

  /// Substitutes the given query parameter in the Uri. Every occurrence of the parameter in the query
  /// has its value looked up as a secure string key. A value that is a secure string key is replaced by
  /// the secure string, a value that is not one (UNKNOWN_KEY) is left as it is, and for any other fetch
  /// status the status name, such as "REJECTED", is written in its place. The rest of the query keeps
  /// its encoding. If no substitution is made then the original Uri is returned, otherwise a new one is
  /// constructed. Since this modifies the Uri itself this must be done before making the request.
  ///
  /// @param uri is the Uri being analyzed for substitution
  /// @param queryParameter is the parameter to be potentially substituted
  /// @return Uri passed in, or modified with a new Uri if required
  /// @throws ApproovException if there was a problem
  static Future<Uri> substituteQueryParam(
      Uri uri, String queryParameter) async {
    await _requireInitialized();
    if (!_isApproovActive) {
      // bypass mode: the Uri is returned unchanged, as the request pipeline does in bypass mode
      Log.d("$TAG: substituteQueryParam skipped in bypass mode");
      return uri;
    }

    // check if the URL matches one of the exclusion regexs and just return the provided Uri if so
    if (_isExcludedUrl(uri.toString())) return uri;
    final pattern = _queryParamPattern(queryParameter);
    if (pattern == null) return uri;
    return await _substituteQueryOccurrences(
        uri, queryParameter, pattern, _serviceMutator,
        isRequestPath: false);
  }

  /// Creates the pattern that finds a query parameter, whose group 1 is its value. The key is matched as
  /// a literal string, so that a key such as "a.b" never matches another parameter.
  ///
  /// @param key is the query parameter key
  /// @return the pattern, or null if one cannot be created
  static RegExp? _queryParamPattern(String key) {
    try {
      return RegExp("[\\?&]${RegExp.escape(key)}=([^&;]+)");
    } on FormatException catch (e) {
      Log.e("$TAG: query parameter pattern for $key: ${e.message}");
      return null;
    }
  }

  /// Substitutes every occurrence of a query parameter in the query of a Uri, looking up each value as
  /// its own secure string key. The substitution works on the query as it is encoded, so the rest of
  /// the query keeps its encoding.
  ///
  /// @param uri is the Uri to substitute
  /// @param queryKey is the query parameter key
  /// @param pattern is the query parameter pattern, whose group 1 is its value
  /// @param mutator is the service mutator to consult
  /// @param isRequestPath is true if the substitution is made while a request is processed
  /// @param requestMutations records the parameters given a secure string, or null if not required
  /// @param appUri is the URL the app wrote, recorded with the mutations, or null to use uri
  /// @return the Uri passed in, or a new one with the substitutions
  /// @throws ApproovException if the mutator aborts the request or there was a problem
  static Future<Uri> _substituteQueryOccurrences(Uri uri, String queryKey,
      RegExp pattern, ApproovServiceMutator mutator,
      {required bool isRequestPath,
      ApproovRequestMutations? requestMutations,
      Uri? appUri}) async {
    if (!uri.hasQuery) return uri;

    // the search runs over the encoded query with a leading '?', so that the first parameter matches
    var query = "?${uri.query}";
    var from = 0;
    var changed = false;
    var substituted = false;
    while (true) {
      final match = pattern.allMatches(query, from).firstOrNull;
      if (match == null) break;

      // the value follows the separator, the key and the '='
      final valueStart = match.start + 2 + queryKey.length;
      final valueEnd = match.end;
      final encodedValue = match.group(1)!;
      String key;
      try {
        key = Uri.decodeQueryComponent(encodedValue);
      } catch (_) {
        key = encodedValue;
      }

      // look up the value as a secure string key
      final fetchResult = await _fetchSecureStringForRequest(key);
      String isolate = _isRootIsolate ? "root" : "background";
      Log.d("$TAG: $isolate substituting query parameter $queryKey: "
          "${fetchResult.tokenFetchStatus.name}");
      final shouldSubstitute = await _invokeMutator(
          "handleInterceptorQueryParamSubstitutionResult",
          (mutator) => mutator.handleInterceptorQueryParamSubstitutionResult(
              fetchResult, queryKey),
          mutator: mutator,
          isRequestPath: isRequestPath);
      final secureString = fetchResult.secureString;
      final failureStatus = _failureStatusValue(fetchResult);
      String? replacement;
      if (shouldSubstitute && (secureString != null) && secureString.isNotEmpty) {
        replacement = Uri.encodeQueryComponent(secureString);
        substituted = true;
      } else if (shouldSubstitute && (secureString != null)) {
        // an empty secure string is not a value, so the placeholder is kept
        Log.w("$TAG: Secure string not substituted in query parameter $queryKey: "
            "empty secure string, placeholder left");
      } else if (failureStatus != null) {
        Log.d("$TAG: Secure string not substituted in query parameter $queryKey: "
            "secure string fetch status $failureStatus, status sent in its place");
        replacement = failureStatus;
      } else {
        Log.d("$TAG: Secure string not substituted in query parameter $queryKey: "
            "${fetchResult.tokenFetchStatus.name}, placeholder left");
      }

      // replace this occurrence and continue after it
      if (replacement != null) {
        query = query.substring(0, valueStart) +
            replacement +
            query.substring(valueEnd);
        from = valueStart + replacement.length;
        changed = true;
      } else {
        from = valueEnd;
      }
    }
    if (!changed) return uri;
    if (substituted && (requestMutations != null)) {
      requestMutations.addSubstitutionQueryParamKey(
          queryKey, (appUri ?? uri).toString());
    }
    return uri.replace(query: query.substring(1));
  }

  /// Prepares request mutation and pinning decisions before opening a request.
  ///
  /// This method evaluates mutator gates, applies automatic query parameter
  /// substitution (if configured), and records resulting mutation metadata.
  ///
  /// @param method is the HTTP request method
  /// @param uri is the original request URI
  /// @param mutator is the service mutator that governs the request, or null for the current one
  /// @param substituteQueryParams is false to leave the query of the URI as it is
  /// @return preparation payload with effective URI and processing decisions
  /// @throws ApproovException if preparation callbacks fail
  static Future<_ApproovRequestPreparation> _prepareRequestForApproov(
      String method, Uri uri,
      {ApproovServiceMutator? mutator, bool substituteQueryParams = true}) async {
    if (!(await _awaitProtectionForRequest())) {
      // Before initialization or in bypass mode (empty initial config): skip
      // Approov entirely for this real request. The mutator is deliberately never consulted for either
      // gate here - a custom ApproovServiceMutator must not be able to
      // re-enable token processing or pinning while running without a real
      // Approov config, so both flags are forced to false before any call
      // into _invokeMutator.
      return _ApproovRequestPreparation(
        uri: uri,
        appUri: uri,
        shouldProcessApproov: false,
        shouldApplyPinning: false,
        requestMutations: ApproovRequestMutations(),
        mutator: mutator ?? _serviceMutator,
      );
    }

    // the mutator in force now governs the whole request
    final serviceMutator = mutator ?? _serviceMutator;
    final snapshot = _requestSnapshotFromUri(method, uri, const {});
    final shouldProcessApproov = await _invokeMutator(
        "handleInterceptorShouldProcessRequest",
        (mutator) => mutator.handleInterceptorShouldProcessRequest(snapshot),
        mutator: serviceMutator,
        isRequestPath: true);
    final shouldApplyPinning = await _invokeMutator(
        "handlePinningShouldProcessRequest",
        (mutator) => mutator.handlePinningShouldProcessRequest(snapshot),
        mutator: serviceMutator,
        isRequestPath: true);

    final requestMutations = ApproovRequestMutations();
    var effectiveUri = uri;
    if (shouldProcessApproov &&
        substituteQueryParams &&
        _substitutionQueryParams.isNotEmpty) {
      effectiveUri = await _substituteQueryParamsBeforeOpen(
          uri, serviceMutator, requestMutations);
    }

    return _ApproovRequestPreparation(
      uri: effectiveUri,
      appUri: uri,
      shouldProcessApproov: shouldProcessApproov,
      shouldApplyPinning: shouldApplyPinning,
      requestMutations: requestMutations,
      mutator: serviceMutator,
    );
  }

  /// Substitutes the query parameters registered with addSubstitutionQueryParam in the URL of a request
  /// before it is opened, as dart:io fixes the URL when the request is opened. The URL the app wrote is
  /// classified with a token fetch first, as a secure string is only substituted for a token-protected
  /// (SUCCESS) or secrets-only (UNPROTECTED_URL) API over https. The SDK caches the token, so the later
  /// fetch for the request is served from that cache.
  ///
  /// @param uri is the URL the app wrote
  /// @param mutator is the service mutator that governs the request
  /// @param requestMutations records the parameters given a secure string
  /// @return the URL to open
  /// @throws ApproovException if the mutator aborts the request or there was a problem
  static Future<Uri> _substituteQueryParamsBeforeOpen(Uri uri,
      ApproovServiceMutator mutator, ApproovRequestMutations requestMutations) async {
    // find the substitution query parameters the query carries
    if (!uri.hasQuery) return uri;
    final query = "?${uri.query}";
    final present = <String, RegExp>{};
    for (final entry in _substitutionQueryParams.entries) {
      if (entry.value.hasMatch(query)) present[entry.key] = entry.value;
    }
    if (present.isEmpty) return uri;

    // classify the URL, leaving every placeholder if it may not receive secure strings
    String? reason;
    ApproovTokenFetchStatus? status;
    if (uri.scheme != "https") {
      reason = "request is not https";
    } else {
      try {
        status = (await _fetchApproovToken(uri.toString())).tokenFetchStatus;
        reason = _undeliveredReason(uri, status);
      } catch (err) {
        reason = "token fetch failed: $err";
      }
    }
    if (reason != null) {
      for (final queryKey in present.keys) {
        _logPlaceholderLeft(uri, status, "Secure string not substituted in query parameter $queryKey: "
            "$reason, placeholder left");
      }
      return uri;
    }

    // substitute every occurrence of each parameter
    var effectiveUri = uri;
    for (final entry in present.entries) {
      effectiveUri = await _substituteQueryOccurrences(
          effectiveUri, entry.key, entry.value, mutator,
          isRequestPath: true, requestMutations: requestMutations, appUri: uri);
    }
    return effectiveUri;
  }

  /// Test-only accessor for [_prepareRequestForApproov].
  ///
  /// Exposes the bypass-mode short-circuit (and the normal mutator-driven
  /// path) so tests can assert on the resulting processing/pinning flags
  /// without needing a real platform channel or a live HTTP request.
  @visibleForTesting
  static Future<_ApproovRequestPreparation> prepareRequestForApproovForTesting(
      String method, Uri uri) {
    return _prepareRequestForApproov(method, uri);
  }

  /// Adds Approov to the given request. An Approov token is fetched for the URL the app wrote and the
  /// protection its status allows is applied: on a token-protected API (SUCCESS) the token and trace
  /// headers, the secure strings and any message signature; and on a failure status the service mutator
  /// lets proceed the token header with an empty token or the status and any trace header. A `BAD_URL`
  /// failure, or a failure for a host that is not an Approov API domain, leaves the request untouched,
  /// unless the mutator aborts it.
  ///
  /// @param request is the HttpClientRequest to which Approov is being added
  /// @param pendingBodyBytes holds any buffered body bytes available before the request is sent, or null for streaming
  /// @param shouldProcessApproov is true if the request is to be processed
  /// @param requestMutations records the changes made to the request
  /// @param mutator is the service mutator the request was first processed with, or null for the current one
  /// @param appUri is the URL the app wrote, before any query substitution, or null to use the request URL
  /// @throws ApproovException if the request is to be aborted
  static Future<void> _updateRequest(
      HttpClientRequest request, Uint8List? pendingBodyBytes,
      {required bool shouldProcessApproov,
      required ApproovRequestMutations requestMutations,
      ApproovServiceMutator? mutator,
      Uri? appUri,
      int? notApiDomainEpoch}) async {
    if (!shouldProcessApproov) return;
    final serviceMutator = mutator ?? _serviceMutator;

    // request an Approov token for the URL the app wrote, bound to the value of any token binding header
    final stopWatch = Stopwatch();
    stopWatch.start();
    final Uri requestUri = appUri ?? request.uri;
    final String host = requestUri.host;
    final String requestUrl = requestUri.toString();
    ApproovTokenFetchResult fetchResult =
        await _bindAndFetchToken(request, requestUrl);

    // provide information about the obtained token or error (note "approov token -check" can
    // be used to check the validity of the token and if you use token annotations they
    // will appear here to determine why a request is being rejected), only at debug level as the
    // loggable token carries the device ID
    String isolate = _isRootIsolate ? "root" : "background";
    Log.d(
        "$TAG: $isolate updateRequest for $host: ${fetchResult.loggableToken}, ${stopWatch.elapsedMilliseconds}ms");

    // if there was a configuration change we fetch a new configuration, which will update
    // the configuration epoch across all isolates and cause all delegate HttpClient caches to be
    // cleared since the pins may have changed
    if (fetchResult.isConfigChanged) {
      await _fetchConfig();
      Log.d("$TAG: $isolate updateRequest, dynamic configuration update");
    }

    // the token fetch status decides the channel: SUCCESS is a token-protected API, UNPROTECTED_URL a
    // secrets-only API, UNKNOWN_URL a host not added to Approov and every other status a failure
    final status = fetchResult.tokenFetchStatus;
    final bool tokenProtected = (status == ApproovTokenFetchStatus.SUCCESS);
    final bool secretsOnly = (status == ApproovTokenFetchStatus.UNPROTECTED_URL);
    final bool failure = !tokenProtected &&
        !secretsOnly &&
        (status != ApproovTokenFetchStatus.UNKNOWN_URL);
    if (failure && !(await _isApproovApiHost(host))) {
      // a failure status says nothing about the host, so a host that is not an Approov API domain is
      // treated like UNKNOWN_URL and the request is sent untouched; the hook is still consulted so that
      // an app's own mutator may abort it, while the standard decisions never do
      try {
        await _invokeMutator(
            "handleInterceptorFetchTokenResult",
            (mutator) =>
                mutator.handleInterceptorFetchTokenResult(fetchResult, requestUrl),
            mutator: serviceMutator,
            isRequestPath: true);
      } on ApproovException catch (err) {
        if (!isApproovStandardDecision(err)) rethrow;
        Log.d("$TAG: handleInterceptorFetchTokenResult: abort ignored for $host, "
            "not an Approov API domain");
      }
      Log.d("$TAG: Approov token fetch for $host: ${status.name}, not an Approov API domain, "
          "proceeding untouched");
      return;
    }
    final bool proceedWithHeaders = await _invokeMutator(
        "handleInterceptorFetchTokenResult",
        (mutator) =>
            mutator.handleInterceptorFetchTokenResult(fetchResult, requestUrl),
        mutator: serviceMutator,
        isRequestPath: true);
    if (status == ApproovTokenFetchStatus.UNKNOWN_URL) {
      // a host not added to Approov has nothing added or substituted, whatever the mutator decided
      _logUndeliveredHeaders(request, requestUri, status);
      return;
    }
    if (failure && !proceedWithHeaders) {
      // the mutator decided to send the request untouched on a failure status, so it also carries no
      // secure strings
      Log.d("$TAG: Approov token fetch for $host: ${status.name}, proceeding with no Approov header");
      _logUndeliveredHeaders(request, requestUri, status);
      return;
    }
    if ((status == ApproovTokenFetchStatus.BAD_URL) ||
        (requestUri.scheme.toLowerCase() != "https")) {
      // the SDK does not protect this URL, or the URL is not https, so a request that proceeds is sent
      // as the app wrote it: no token or trace header, no secure string and no signature
      final arc = fetchResult.arc.isEmpty ? "" : ", ARC ${fetchResult.arc}";
      final reasons = fetchResult.rejectionReasons.isEmpty
          ? ""
          : ", reasons ${fetchResult.rejectionReasons}";
      Log.d("$TAG: Approov token fetch for $host: ${status.name}$arc$reasons, "
          "proceeding with no Approov header");
      _logUndeliveredHeaders(request, requestUri, status);
      return;
    }

    // a connection made while the host was not an Approov API domain is not pinned, so if a later
    // configuration made the host an API domain then nothing that the package adds may go over it; the
    // mutator decides the request as it decides BAD_URL, so it is not sent (and a retry gets a new
    // connection that is set up for the pins) or it is sent as the app wrote it
    if ((notApiDomainEpoch != null) &&
        (notApiDomainEpoch != _configEpoch) &&
        await _isApproovApiHost(host)) {
      final unpinnedFailure = ApproovNetworkException(
          "Approov configuration changed for $host after its connection was made, retry the request");
      if (requestMutations.substitutionQueryParamKeys.isNotEmpty) {
        // the URL carries a secure string, so the request cannot be sent as the app wrote it
        Log.w("$TAG: $host became an Approov API domain after its connection was made without pins, "
            "so the request is not sent");
        throw unpinnedFailure;
      }
      try {
        await _invokeMutator(
            "handleInterceptorFetchTokenResult",
            (mutator) => mutator.handleInterceptorFetchTokenResult(
                _badUrlResult(fetchResult), requestUrl),
            mutator: serviceMutator,
            isRequestPath: true);
      } on ApproovException catch (err) {
        if (!isApproovStandardDecision(err)) rethrow;
        Log.w("$TAG: $host became an Approov API domain after its connection was made without pins, "
            "so the request is not sent");
        throw unpinnedFailure;
      }
      Log.w("$TAG: $host became an Approov API domain after its connection was made without pins, "
          "so the request is sent with no Approov header");
      _logUndeliveredHeaders(request, requestUri, ApproovTokenFetchStatus.BAD_URL);
      return;
    }
    if (failure) {
      Log.d("$TAG: Approov token fetch for $host: ${status.name}, " +
          (_useApproovStatusIfNoToken
              ? "proceeding with the status in the token header"
              : "proceeding with an empty token header"));
    }

    // add the token and trace headers on any request the mutator lets proceed with them, but none on a
    // secrets-only request
    if (proceedWithHeaders && !secretsOnly) {
      _applyTokenFetchResultHeaders(
        (name, value) =>
            request.headers.set(name, value, preserveHeaderCase: true),
        fetchResult,
        requestMutations,
      );
    }

    // we now deal with any header substitutions, which may require further fetches but these should be
    // using cached results. A secure string is only substituted on a token-protected or secrets-only API
    // over https. A failed fetch puts its status in place of the placeholder, as evidence for the backend.
    final String? undelivered = _undeliveredReason(request.uri, status);
    if (undelivered != null) {
      _logUndeliveredHeaders(request, request.uri, status);
    } else {
      for (final entry in _substitutionHeaders.entries) {
        final String header = entry.key;
        final String prefix = entry.value;
        final String? value = request.headers.value(header);
        if ((value == null) ||
            !value.startsWith(prefix) ||
            (value.length <= prefix.length)) {
          continue;
        }
        final secureStringFetchResult =
            await _fetchSecureStringForRequest(value.substring(prefix.length));
        Log.d(
            "$TAG: $isolate updateRequest substituting header $header: ${secureStringFetchResult.tokenFetchStatus.name}");
        final shouldSubstitute = await _invokeMutator(
            "handleInterceptorHeaderSubstitutionResult",
            (mutator) => mutator.handleInterceptorHeaderSubstitutionResult(
                secureStringFetchResult, header),
            mutator: serviceMutator,
            isRequestPath: true);
        final secureString = secureStringFetchResult.secureString;
        final failureStatus = _failureStatusValue(secureStringFetchResult);
        if (shouldSubstitute && (secureString != null) && secureString.isNotEmpty) {
          // substitute the header value
          request.headers
              .set(header, prefix + secureString, preserveHeaderCase: true);
          requestMutations.addSubstitutionHeaderKey(header);
        } else if (shouldSubstitute && (secureString != null)) {
          // an empty secure string is not a value, so the placeholder is kept
          Log.w("$TAG: Secure string not substituted in header $header: empty secure string, "
              "placeholder left");
        } else if (failureStatus != null) {
          // the failure status replaces the placeholder, after any required prefix
          Log.d("$TAG: Secure string not substituted in header $header: secure string fetch status "
              "$failureStatus, status sent in its place");
          request.headers
              .set(header, prefix + failureStatus, preserveHeaderCase: true);
        } else {
          Log.d("$TAG: Secure string not substituted in header $header: "
              "${secureStringFetchResult.tokenFetchStatus.name}, placeholder left");
        }
      }
    }

    // Message signing needs the artifacts the token fetch delivers, and both of them
    // come from the token itself: install signing is verified against the public key
    // carried in the Approov token, and account signing uses the `mskid` claim inside
    // it. A SUCCESS with an empty token therefore has neither, so signing headers
    // would be unverifiable by any backend (sign only when the required artifacts exist). Skipping is
    // the fail-open outcome the layer already applies elsewhere in the signing flow.
    MessageSigningStep? signingStep;
    if (fetchResult.tokenFetchStatus == ApproovTokenFetchStatus.SUCCESS) {
      if (fetchResult.token.isEmpty) {
        Log.d("$TAG: message signing skipped, the token fetch succeeded without a "
            "token so neither the install public key nor the account mskid is available");
      } else {
        signingStep = (signing) => _applyMessageSigning(
            request, pendingBodyBytes, signing, requestMutations);
        setSigningStep(requestMutations, signingStep);
      }
    }

    // the request is signed after the processed-request hook, so that the signature covers its changes,
    // by an ApproovDefaultMessageSigning service mutator in its hook or otherwise here
    MessageSigningStep? untakenStep;
    try {
      await _invokeMutator(
          "handleInterceptorProcessedRequest",
          (mutator) =>
              mutator.handleInterceptorProcessedRequest(request, requestMutations),
          mutator: serviceMutator,
          isRequestPath: true);
    } finally {
      untakenStep = takeSigningStep(requestMutations);
    }
    await _applyEnabledMessageSigning(signingStep, untakenStep);
  }

  /// Signs a request with the configuration of enableMessageSigning, unless a service mutator has
  /// already signed it, in which case the service mutator wins and a warning is logged once.
  ///
  /// @param signingStep is the signing step of the request, or null if it is not to be signed
  /// @param untakenStep is the signing step if no service mutator took it, or null otherwise
  /// @throws ApproovException if a required body digest cannot be generated or an algorithm is unsupported
  static Future<void> _applyEnabledMessageSigning(
      MessageSigningStep? signingStep, MessageSigningStep? untakenStep) async {
    final messageSigning = _messageSigning;
    if ((signingStep == null) || (messageSigning == null)) return;
    if (untakenStep != null) {
      await untakenStep(messageSigning);
    } else if (!_signerAndEnabledSigningLogged) {
      _signerAndEnabledSigningLogged = true;
      Log.w("$TAG: Message signing: both ApproovDefaultMessageSigning and enableMessageSigning "
          "are configured, signing with the service mutator only");
    }
  }

  /// Fetches the token for a request, bound to the value of the token binding header if the request
  /// carries it. The SDK holds one binding value for the process, so setting the value and fetching the
  /// token are done under a lock, as otherwise two requests binding different values could each get a
  /// token bound to the value of the other. Requests without a binding value fetch concurrently.
  ///
  /// @param request is the request that may carry the binding header
  /// @param url is the URL to fetch the token for
  /// @return the fetch result
  /// @throws ApproovException if there was a problem
  static Future<ApproovTokenFetchResult> _bindAndFetchToken(
      HttpClientRequest request, String url) async {
    final String? bindingHeader = _bindingHeader;
    final String? bindingValue =
        (bindingHeader != null) ? request.headers[bindingHeader]?.last : null;
    if (bindingValue == null) return await _fetchApproovToken(url);

    // set the binding value and fetch the token, holding the lock across the two SDK calls only
    return await _bindingMutex.protect(() async {
      await setDataHashInToken(bindingValue);
      return await _fetchApproovToken(url);
    });
  }

  /// Gets a copy of a token fetch result with the status `BAD_URL` and no token, for the mutator to decide
  /// a request on a connection that is not pinned for its host.
  ///
  /// @param fetchResult is the token fetch result of the request
  /// @return the copy
  static ApproovTokenFetchResult _badUrlResult(
      ApproovTokenFetchResult fetchResult) {
    return ApproovTokenFetchResult(
      tokenFetchStatus: ApproovTokenFetchStatus.BAD_URL,
      token: "",
      secureString: fetchResult.secureString,
      arc: fetchResult.arc,
      rejectionReasons: fetchResult.rejectionReasons,
      isConfigChanged: fetchResult.isConfigChanged,
      isForceApplyPins: fetchResult.isForceApplyPins,
      measurementConfig: fetchResult.measurementConfig,
      loggableToken: fetchResult.loggableToken,
      traceID: fetchResult.traceID,
      requestURL: fetchResult.requestURL,
      useApproovStatusIfNoToken: fetchResult.useApproovStatusIfNoToken,
    );
  }

  /// Logs by name each substitution header a request carries that is left unchanged because the request
  /// may not receive secure strings. A value is never logged.
  ///
  /// @param request is the request carrying any placeholders
  /// @param uri is the request URL
  /// @param status is the token fetch status
  static void _logUndeliveredHeaders(
      HttpClientRequest request, Uri uri, ApproovTokenFetchStatus status) {
    final reason = _undeliveredReason(uri, status);
    if (reason == null) return;
    for (final entry in _substitutionHeaders.entries) {
      final value = request.headers.value(entry.key);
      if ((value != null) &&
          value.startsWith(entry.value) &&
          (value.length > entry.value.length)) {
        _logPlaceholderLeft(uri, status, "Secure string not substituted in header ${entry.key}: $reason, "
            "placeholder left");
      }
    }
  }

  /// Fetches a secure string for the substitution of a header or query parameter of a request.
  ///
  /// @param key is the secure string key
  /// @return the fetch result
  /// @throws ApproovException if there was a problem
  static Future<ApproovTokenFetchResult> _fetchSecureStringForRequest(
      String key) async {
    // setup a Completer for the transaction ID we are going to use
    Completer<dynamic> completer = new Completer<dynamic>();
    String transactionID = ApproovService.transactionID.toString();
    ApproovService.transactionID++;
    _platformTransactions[transactionID] = completer;

    // setup the arguments to perform a request to get the secure string
    final Map<String, dynamic> arguments = <String, dynamic>{
      "transactionID": transactionID,
      "key": key,
      "newDef": null,
      "performCallBack": _isRootIsolate ? "YES" : "NO",
    };
    try {
      // initiate the secure string fetch in the platform layer
      await _invokeFgMethod('fetchSecureString', arguments);

      // if we are running in a background isolate then we cannot receive callbacks so we must wait on
      // the result, but we do this in the background channel which uses a background thread so that we
      // don't block the main thread
      if (!_isRootIsolate) {
        final Map<String, dynamic> waitArgs = <String, dynamic>{
          "transactionID": transactionID,
        };
        final results = await _invokeBgMethod('waitForFetchValue', waitArgs);
        completer.complete(results);
        _platformTransactions.remove(transactionID);
      }

      // wait for the secure string fetch to complete
      Map fetchResultMap = await completer.future;
      final fetchResult = ApproovTokenFetchResult.fromTokenFetchResultMap(
        fetchResultMap,
        useApproovStatusIfNoToken: _useApproovStatusIfNoToken,
      );
      _recordLastARC(fetchResult);
      return fetchResult;
    } catch (err) {
      _platformTransactions.remove(transactionID);
      _recordLastARC(null);
      throw ApproovException('$err', error: err);
    }
  }

  /// Signs a request with the signatures configured for its host, adding them as the members of the
  /// Signature and Signature-Input headers. A signature that cannot be produced is left out, and the
  /// request proceeds unsigned if none is produced, since the backend is the enforcement point.
  ///
  /// @param request is the request to sign
  /// @param pendingBodyBytes holds any buffered body bytes, or null for streaming
  /// @param messageSigning is the message signing configuration
  /// @param requestMutations is the protection applied to the request
  /// @throws ApproovException if a required body digest cannot be generated or an algorithm is unsupported
  static Future<void> _applyMessageSigning(
      HttpClientRequest request,
      Uint8List? pendingBodyBytes,
      ApproovMessageSigning messageSigning,
      ApproovRequestMutations requestMutations) async {
    try {
      // Header mutations are staged and applied to the live request only after
      // the whole signing flow succeeds, so a fail-open exit leaves the request
      // untouched. Staging is list-valued and replayed with the same set/add
      // semantics the signing context applies to its own snapshot (set replaces
      // every value, add appends), so the wire headers always match the signed
      // base - collapsing an added multi-value header would produce a signature
      // the server can never verify.
      //
      // Staging is keyed by the LOWERCASED name, because ApproovSigningContext
      // lowercases its own keys: a factory mixing `X-Foo` and `x-foo` would
      // otherwise stage two entries whose replay order no longer reproduces the
      // single entry the signature covered. `stagedNames` keeps the first casing
      // seen so the wire header still looks the way the caller wrote it.
      final stagedHeaders = <String, List<String>>{};
      final stagedNames = <String, String>{};
      final stagedReplacements = <String>{};
      final context = ApproovSigningContext(
        requestMethod: request.method,
        uri: request.uri,
        headers: _snapshotHeaders(request.headers),
        bodyBytes: pendingBodyBytes,
        tokenHeaderName:
            _approovTokenHeader.isEmpty ? null : _approovTokenHeader,
        onSetHeader: (name, value) {
          final key = name.toLowerCase();
          stagedNames.putIfAbsent(key, () => name);
          stagedReplacements.add(key);
          stagedHeaders[key] = <String>[value];
        },
        onAddHeader: (name, value) {
          final key = name.toLowerCase();
          stagedNames.putIfAbsent(key, () => name);
          stagedHeaders.putIfAbsent(key, () => <String>[]).add(value);
        },
      );
      setTraceIDHeaderName(context, requestMutations.traceIDHeaderKey);

      // the created and expires parameters take the server adjusted time, which is only fetched if needed
      final factory = factoryForHost(messageSigning, request.uri.host);
      if (factory == null) {
        Log.d("$TAG: no message signing factory for ${request.uri.host}");
        return;
      }
      if (needsSigningTime(factory)) {
        setSigningTimeMillis(context, await _serverAdjustedTimeMS());
      }

      final params = messageSigning.buildParametersFor(request.uri, context);
      if (params == null) {
        Log.d("$TAG: no message signing parameters for ${request.uri.host}");
        return;
      }

      // determine the algorithms to sign with, which is the algorithm of the parameters if they set one
      // or otherwise the algorithms configured on the factory
      final paramsAlg = params.algorithmIdentifier;
      final algs = (paramsAlg != null) ? <String>[paramsAlg] : factory.getAlgs();
      if (algs.isEmpty) {
        Log.e("$TAG: Message signing: no usable algorithm, proceeding unsigned: "
            "empty algorithm list");
        return;
      }
      for (final alg in algs) {
        if (!_isSupportedSignatureAlgorithm(alg)) {
          throw UnsupportedSignatureAlgorithmException(
              'Unsupported signature alg: $alg');
        }
      }

      // generate a signature per algorithm over the same covered components, each with its own
      // signature base since the base includes the algorithm
      final signatures = <String, Uint8List>{};
      final signatureInputs = <String, SignatureParameters>{};
      final signatureBases = <String, String>{};
      final missing = <String, String>{};
      for (final alg in algs) {
        final algParams = SignatureParameters.copy(params)..setAlg(alg);
        final signatureBase =
            SignatureBaseBuilder(algParams, context).createSignatureBase();
        final signatureID = _signatureLabelForAlg(alg);
        final signature = (alg == _installSignatureAlg)
            ? await _installSignature(signatureBase, missing)
            : await _accountSignature(signatureBase, missing);
        if (signature == null) continue;
        signatures[signatureID] = signature;
        signatureInputs[signatureID] = algParams;
        signatureBases[signatureID] = signatureBase;
      }
      if (signatures.isEmpty) {
        final reasons = missing.entries
            .map((entry) => ": ${entry.key} signature ${entry.value}")
            .join();
        final line =
            "$TAG: Message signing: no signature produced, proceeding unsigned$reasons";
        if (_unsignedLogged) {
          Log.d(line);
        } else {
          _unsignedLogged = true;
          Log.e(line);
        }
        return;
      }
      missing.forEach((signatureID, reason) {
        final line =
            "$TAG: Message signing: $signatureID signature $reason, signed without it";
        final isInstall = (signatureID == 'install');
        if (isInstall ? _installMissingLogged : _accountMissingLogged) {
          Log.d(line);
          return;
        }
        if (isInstall) {
          _installMissingLogged = true;
        } else {
          _accountMissingLogged = true;
        }
        Log.w(line);
      });

      // each signature is a byte sequence member of the same Signature and Signature-Input dictionaries
      void stageReplacement(String name, String value) {
        final key = name.toLowerCase();
        stagedNames[key] = name;
        stagedReplacements.add(key);
        stagedHeaders[key] = <String>[value];
      }

      stageReplacement('Signature', serializeByteSequenceDictionary(signatures));
      stageReplacement(
          'Signature-Input', serializeSignatureInputDictionary(signatureInputs));
      if (params.debugMode) {
        final digests = signatureBases.map((signatureID, signatureBase) =>
            MapEntry(signatureID,
                Uint8List.fromList(sha256.convert(utf8.encode(signatureBase)).bytes)));
        stageReplacement(
            'Signature-Base-Digest', serializeByteSequenceDictionary(digests));
      }

      stagedHeaders.forEach((key, values) {
        final name = stagedNames[key] ?? key;
        if (stagedReplacements.contains(key)) {
          request.headers.removeAll(name);
        }
        for (final value in values) {
          request.headers.add(name, value, preserveHeaderCase: true);
        }
      });
    } catch (err) {
      // only a required body digest that cannot be generated and an unsupported signing algorithm
      // fail the request, with the original as its error, while anything else proceeds unsigned as
      // the backend is the enforcement point
      if (err is RequiredBodyDigestException ||
          err is UnsupportedSignatureAlgorithmException) {
        throw approovStandardDecision(
            ApproovException("Message signing failed: $err", error: err));
      }
      Log.e("$TAG: Message signing: failed to add the signatures, proceeding unsigned: $err");
    }
  }

  // The supported signing algorithms, mapped to the signature label used for each. Single source
  // of truth: the support check, the signing dispatch and the label lookup all read this map, so a
  // new algorithm cannot be added to one and forgotten in the others.
  static const String _installSignatureAlg = 'ecdsa-p256-sha256';
  static const String _accountSignatureAlg = 'hmac-sha256';
  static const Map<String, String> _signatureAlgorithmLabels = {
    _installSignatureAlg: 'install',
    _accountSignatureAlg: 'account',
  };

  static bool _isSupportedSignatureAlgorithm(String algorithmIdentifier) {
    return _signatureAlgorithmLabels.containsKey(algorithmIdentifier);
  }

  static String _signatureLabelForAlg(String algorithmIdentifier) {
    final label = _signatureAlgorithmLabels[algorithmIdentifier];
    if (label == null) {
      throw UnsupportedSignatureAlgorithmException(
          'Unsupported signature alg: $algorithmIdentifier');
    }
    return label;
  }

  /// Gets the install message signature over a message as base64 of the raw r||s form.
  ///
  /// @param message is the message to sign
  /// @return base64 of the raw install message signature
  /// @throws StateError if the signature is not available
  static Future<String> _getInstallMessageSignature(String message) async {
    final missing = <String, String>{};
    final signature = await _installSignature(message, missing);
    if (signature == null) {
      throw StateError('install message signature ${missing.values.join()}');
    }
    return base64Encode(signature);
  }

  /// Produces the install message signature over a message as the raw 64 byte r||s value that
  /// ecdsa-p256-sha256 requires.
  ///
  /// @param message is the signature base
  /// @param missing receives the reason, by signature identifier, if the signature is not available
  /// @return the signature bytes, or null if not available
  static Future<Uint8List?> _installSignature(
      String message, Map<String, String> missing) async {
    const signatureID = 'install';
    if (!_installMessageSigningAvailable) {
      missing[signatureID] = "unavailable: not supported on this platform";
      return null;
    }

    // get the DER signature from the SDK
    String? encoded;
    try {
      encoded = await _fgChannel.invokeMethod<String>(
          'getInstallMessageSignature', <String, dynamic>{"message": message});
    } on MissingPluginException {
      _installMessageSigningAvailable = false;
      missing[signatureID] = "unavailable: not supported on this platform";
      return null;
    } catch (err) {
      missing[signatureID] = "unavailable: $err";
      return null;
    }
    if ((encoded == null) || encoded.isEmpty) {
      missing[signatureID] = "unavailable";
      return null;
    }

    // decode the signature from ASN.1 DER format
    Uint8List der;
    try {
      der = base64Decode(encoded);
    } catch (err) {
      missing[signatureID] = "not base64: $err";
      return null;
    }
    try {
      return _decodeDerEcdsaSignature(der);
    } catch (err) {
      missing[signatureID] = "not ASN.1 DER ES256: $err";
      return null;
    }
  }

  /// Produces the account message signature over a message, which may not be available as the account
  /// key is only delivered on a successful attestation.
  ///
  /// @param message is the signature base
  /// @param missing receives the reason, by signature identifier, if the signature is not available
  /// @return the signature bytes, or null if not available
  static Future<Uint8List?> _accountSignature(
      String message, Map<String, String> missing) async {
    const signatureID = 'account';

    // get the signature from the SDK, with the older method name for a platform layer without the newer
    String? encoded;
    final arguments = <String, dynamic>{"message": message};
    try {
      try {
        encoded = await _fgChannel.invokeMethod<String>(
            'getAccountMessageSignature', arguments);
      } on MissingPluginException {
        encoded = await _fgChannel.invokeMethod<String>(
            'getMessageSignature', arguments);
      }
    } catch (err) {
      missing[signatureID] = "unavailable: $err";
      return null;
    }
    if ((encoded == null) || encoded.isEmpty) {
      missing[signatureID] = "unavailable";
      return null;
    }
    try {
      return base64Decode(encoded);
    } catch (err) {
      missing[signatureID] = "not base64: $err";
      return null;
    }
  }

  /// Converts an ASN.1 DER encoded ECDSA P-256 signature, as the SDK returns the install message
  /// signature, to the raw 64 byte r||s form that ecdsa-p256-sha256 requires. Only the canonical DER
  /// encoding is accepted: the parsed r and s are encoded again and must give the same bytes.
  ///
  /// @param der is the DER encoded signature
  /// @return the raw r||s signature
  /// @throws StateError if der is not a canonical DER ECDSA P-256 signature
  static Uint8List _decodeDerEcdsaSignature(Uint8List der) {
    var offset = 0;

    // reads a length, in the short form or the long form of up to 2 bytes
    int readLength() {
      if (offset >= der.length) {
        throw StateError('Invalid DER signature: truncated length');
      }
      final first = der[offset++];
      if (first < 0x80) return first;
      final count = first & 0x7f;
      if ((count == 0) || (count > 2) || (offset + count > der.length)) {
        throw StateError('Invalid DER signature: unsupported length encoding');
      }
      var length = 0;
      for (var i = 0; i < count; i++) {
        length = (length << 8) | der[offset++];
      }
      return length;
    }

    // reads a positive integer of at most 33 bytes
    Uint8List readInteger(String name) {
      if ((offset >= der.length) || (der[offset] != 0x02)) {
        throw StateError('Invalid DER signature: expected an integer for $name');
      }
      offset++;
      final length = readLength();
      if (length == 0) {
        throw StateError('Invalid DER signature: $name is empty');
      }
      if (length > 33) {
        throw StateError('Invalid DER signature: $name is longer than 33 bytes');
      }
      if (offset + length > der.length) {
        throw StateError('Invalid DER signature: $name exceeds the signature');
      }
      final value = Uint8List.sublistView(der, offset, offset + length);
      offset += length;
      if ((value[0] & 0x80) != 0) {
        throw StateError('Invalid DER signature: $name is negative');
      }
      return value;
    }

    // read the sequence of r and s, which must fill the signature exactly
    if (der.isEmpty || (der[0] != 0x30)) {
      throw StateError('Invalid DER signature: missing sequence');
    }
    offset = 1;
    final sequenceLength = readLength();
    if (sequenceLength != (der.length - offset)) {
      throw StateError(
          'Invalid DER signature: sequence length does not match the signature');
    }
    final r = readInteger('r');
    final s = readInteger('s');
    if (offset != der.length) {
      throw StateError('Invalid DER signature: trailing bytes');
    }

    // only the canonical encoding of the raw signature is accepted
    final raw = Uint8List(64);
    _toFixedLength(r, raw, 0);
    _toFixedLength(s, raw, 32);
    if (!listEquals(_encodeDerEcdsaSignature(raw), der)) {
      throw StateError('Invalid DER signature: not the canonical encoding');
    }
    return raw;
  }

  /// Encodes a raw r||s ECDSA P-256 signature in canonical ASN.1 DER, with the minimal encoding of each
  /// integer.
  ///
  /// @param raw is the raw 64 byte r||s signature
  /// @return the DER encoded signature
  static Uint8List _encodeDerEcdsaSignature(Uint8List raw) {
    // encodes a 32 byte unsigned value as a minimal positive integer
    List<int> encodeInteger(Uint8List value) {
      var start = 0;
      while ((start < (value.length - 1)) && (value[start] == 0)) {
        start++;
      }
      final bytes = Uint8List.sublistView(value, start);
      final padding = ((bytes[0] & 0x80) != 0) ? const [0x00] : const <int>[];
      return [0x02, padding.length + bytes.length, ...padding, ...bytes];
    }

    final body = [
      ...encodeInteger(Uint8List.sublistView(raw, 0, 32)),
      ...encodeInteger(Uint8List.sublistView(raw, 32, 64)),
    ];
    return Uint8List.fromList([0x30, body.length, ...body]);
  }

  /// Copies an unsigned integer into 32 bytes of the raw signature, right aligned.
  ///
  /// @param value is the integer bytes, which may have a leading zero
  /// @param raw is the raw signature to copy into
  /// @param start is the offset of the 32 bytes in the raw signature
  /// @throws StateError if the integer value is longer than 32 bytes
  static void _toFixedLength(Uint8List value, Uint8List raw, int start) {
    const targetLength = 32;
    var offset = 0;
    while ((offset < value.length) && (value[offset] == 0x00)) {
      offset++;
    }
    final stripped = Uint8List.sublistView(value, offset);
    if (stripped.length > targetLength) {
      throw StateError(
          'Invalid DER signature: integer longer than $targetLength bytes');
    }
    raw.setRange(start + targetLength - stripped.length, start + targetLength,
        stripped);
  }

  /// Gets the key of the certificate cache for a host and port, as the probe connects to that port.
  ///
  /// @param host is the host
  /// @param port is the port
  /// @return the cache key
  static String _certificateCacheKey(String host, int port) {
    return "${_normalizeHost(host)}:$port";
  }

  /// Retrieves the certificates in the chain for the specified URL. These are cached based on the host and
  /// port used in the URL (since the certificates are not URL specific). If the certificates are not cached
  /// then they are obtained at the platform level by probing the origin of the URL, without its path or
  /// query, and we cache them so subsequent requests don't require another probe.
  ///
  /// @param requestUrl is the URL of the request whose host certificates are required
  /// @return a list of certificates (each as a Uint8list) for the host specified in the URL or null if an error occurred
  static Future<List<Uint8List>?> _fetchHostCertificates(Uri requestUrl) async {
    final url = Uri(
        scheme: requestUrl.scheme,
        host: requestUrl.host,
        port: requestUrl.port,
        path: "/");
    final cacheKey = _certificateCacheKey(url.host, url.port);
    List<Uint8List>? hostCertificates = _hostCertificates[cacheKey];
    if (hostCertificates == null) {
      // certificates are not cached so we need to fetch them
      await _requireInitialized();
      String isolate = _isRootIsolate ? "root" : "background";
      Log.d(
          "$TAG: $isolate fetching host certificates for ${approovLoggableURL(url.toString())}");
      try {
        // setup a Completer for the transaction ID we are going to use
        Completer<dynamic> completer = new Completer<dynamic>();
        String transactionID = ApproovService.transactionID.toString();
        ApproovService.transactionID++;
        _platformTransactions[transactionID] = completer;

        // determine the channel to be used depending on if it is the root or
        // a background isolate
        MethodChannel channel = _isRootIsolate ? _fgChannel : _bgChannel;
        String channelName = _isRootIsolate ? "fg" : "bg";

        // create the arguments for the transaction
        final Map<String, dynamic> arguments = <String, dynamic>{
          "transactionID": transactionID,
          "url": url.toString(),
          "performCallBack": _isRootIsolate ? "YES" : "NO",
        };

        // start the certificate fetching process
        await _invokeMethodChannel(
            channel, channelName, 'fetchHostCertificates', arguments);

        // if we are running in a background isolate then we cannot receive callbacks
        // so we must wait on the result, but we do this in the background channel which
        // uses a background thread so that we don't block the main thread
        if (!_isRootIsolate) {
          final Map<String, dynamic> waitArgs = <String, dynamic>{
            "transactionID": transactionID,
          };
          final results = await _invokeMethodChannel(
              channel, channelName, 'waitForHostCertificates', waitArgs);
          completer.complete(results);
          _platformTransactions.remove(transactionID);
        }

        // wait on the transaction to complete and process the results
        final results = await completer.future;
        if (results is Map<Object?, Object?>) {
          if (results.containsKey("Certificates")) {
            // certificate were fetched so we cache them
            List fetchedHostCertificates =
                results["Certificates"] as List<dynamic>;
            hostCertificates = [];
            for (final cert in fetchedHostCertificates) {
              hostCertificates.add(cert as Uint8List);
            }
            _hostCertificates[cacheKey] = hostCertificates;
            Log.d(
                "$TAG: $isolate fetchHostCertificates ${url.host} obtained ${hostCertificates.length} certificates");
          } else if (results.containsKey("Error")) {
            // there was a specific error fetching the certificates
            String error = results["Error"] as String;
            Log.d("$TAG: $isolate fetchHostCertificates ${url.host}: $error");
            return null;
          } else {
            // there was an unknown error fetching the certificates
            Log.d("$TAG: $isolate fetchHostCertificates ${url.host} error");
            return null;
          }
        } else {
          // there was an unknown return format fetching the certificates
          Log.d(
              "$TAG: $isolate fetchHostCertificates ${url.host} bad response");
          return null;
        }
      } catch (err) {
        throw ApproovException('$err', error: err);
      }
    }
    return hostCertificates;
  }

  /// Removes the certificates for the specified host and port from the cache. This causes them to be
  /// retrieved over the network the next time _fetchHostCertificates() is called.
  ///
  /// @param host is the host for which to remove the certificates (e.g. "www.example.com")
  /// @param port is the port for which to remove the certificates
  static void _removeCertificates(String host, int port) {
    _hostCertificates.remove(_certificateCacheKey(host, port));
  }

  /// Waits for any initialization in progress before a request is processed and determines if Approov
  /// protection applies. A request made before initialize is sent without Approov protection, while a
  /// request made while initialize is in progress waits for it.
  ///
  /// @return true if Approov protection is active, false otherwise
  /// @throws ApproovException if the initialization that was awaited failed
  static Future<bool> _awaitProtectionForRequest() async {
    final initialization = _futureInitialization;
    if (initialization == null) {
      if (!_requestBeforeInitializeLogged) {
        _requestBeforeInitializeLogged = true;
        Log.w("$TAG: request made before initialize, sent without Approov protection");
      } else {
        Log.d("$TAG: request made before initialize, sent without Approov protection");
      }
      return false;
    }
    await initialization;
    return _isApproovActive;
  }

  /// Computes the SHA256 digest of the Subject Public Key Info (SPKI) of an ASN1.DER encoded certificate.
  ///
  /// @param certificate for which to compute the SPKI digest
  /// @return the SHA256 digest of the certificate's SPKI
  static Digest _spkiSha256Digest(Uint8List certificate) {
    ASN1Parser asn1Parser = ASN1Parser(certificate);
    ASN1Sequence signedCert = asn1Parser.nextObject() as ASN1Sequence;
    ASN1Sequence cert = signedCert.elements[0] as ASN1Sequence;
    ASN1Sequence spki = cert.elements[6] as ASN1Sequence;
    Digest spkiDigest = sha256.convert(spki.encodedBytes);
    return spkiDigest;
  }

  /// Gets all certificates of a host that match the Approov pins for that host. A match is determined by comparing
  /// the certificate's SPKI's SHA256 digest with the Approov pins. We firstly get the certificate chain for the
  /// host (which may have been previously cached) and then we restrict it to those corresponding to pinned
  /// certificates).
  ///
  /// @param host is the hostname being pinned
  /// @param approovPins is the set of pins for the host as configured in Approov
  /// @param hostCerts are the certificates obtained for the host
  /// @return a list of host certificates that match the Approov pins
  static Future<List<Uint8List>> _hostPinCertificates(
      String host, Set<String> approovPins, List<Uint8List> hostCerts) async {
    String info = "certificate chain for $host: ";
    bool isFirst = true;
    List<Uint8List> hostPinCerts = [];
    for (final cert in hostCerts) {
      Uint8List serverSpkiSha256Digest =
          Uint8List.fromList(_spkiSha256Digest(cert).bytes);
      if (!isFirst) info += ", ";
      isFirst = false;
      info += base64.encode(serverSpkiSha256Digest);
      for (final pin in approovPins) {
        if (ListEquality().equals(base64.decode(pin), serverSpkiSha256Digest)) {
          hostPinCerts.add(cert);
          info += " pinned";
        }
      }
    }
    Log.d("$TAG: $info");
    return hostPinCerts;
  }

  /// Create a security context that enforces pinning to host certificates whose SPKI SHA256 digest match an Approov
  /// pin. If no certificates match, the security context does not contain any host certificates and creating a TLS
  /// connection to the host will fail. These certificates that match a pin are set to the trusted certificates for the
  /// security context so that connections are restricted to ensure one of those certificates is present.
  ///
  /// @param host that is being pinned
  /// @param approovPins is the set of pins for the host as configured in Approov
  /// @param hostCerts are the fetech certificates for the host
  /// @return a security context that enforces pinning by using the host certificates that match the pins set in Approov
  static Future<SecurityContext> _pinnedSecurityContext(
    String host,
    Set<String> approovPins,
    List<Uint8List> hostCerts,
  ) async {
    // determine the list of X.509 ASN.1 DER host certificates that match any Approov pins for the host - if this
    // returns an empty list then nothing will be trusted
    List<Uint8List> pinCerts =
        await ApproovService._hostPinCertificates(host, approovPins, hostCerts);

    // add the certificates to create the security context of trusted certs
    SecurityContext securityContext = SecurityContext(withTrustedRoots: false);
    for (final pinCert in pinCerts) {
      String pemCertificate = PemCodec(PemLabel.certificate).encode(pinCert);
      Uint8List pemCertificatesBytes = AsciiEncoder().convert(pemCertificate);
      securityContext.setTrustedCertificatesBytes(pemCertificatesBytes);
    }
    String isolate = _isRootIsolate ? "root" : "background";
    Log.d(
        "$TAG: $isolate pinned security context with ${pinCerts.length} trusted certs, from ${approovPins.length} possible pins");
    return securityContext;
  }

  /// Restores static initialization and runtime configuration state, so one
  /// test cannot leak state into the next. [_isRootIsolate] is included
  /// deliberately: it is written by a successful [initialize] and then selects
  /// between the callback and blocking background-channel paths, so leaving it
  /// set would make later tests order-dependent.
  @visibleForTesting
  static void resetInitStateForTesting() {
    _futureInitialization = null;
    _isInitialized = false;
    _initialConfig = null;
    _lastARC = "";
    _isRootIsolate = false;
    _resetServiceStateAfterSuccessfulInitialization();
    _configEpoch = 0;
    _platformTransactions.clear();
  }
}

class _ApproovRequestPreparation {
  /// Creates a request-preparation payload for open/openUrl processing.
  ///
  /// @param uri is the URI to use when opening the request
  /// @param appUri is the URI the app wrote, before any substitution
  /// @param shouldProcessApproov indicates if request mutation should execute
  /// @param shouldApplyPinning indicates if pinning setup should execute
  /// @param requestMutations tracks pre-request mutations already applied
  /// @param mutator is the service mutator that governs the request
  _ApproovRequestPreparation({
    required this.uri,
    required this.appUri,
    required this.shouldProcessApproov,
    required this.shouldApplyPinning,
    required this.requestMutations,
    required this.mutator,
  });

  /// Effective URI after any pre-open substitutions.
  final Uri uri;

  /// URI the app wrote, before any substitution.
  final Uri appUri;

  /// Service mutator that governs the request.
  final ApproovServiceMutator mutator;

  /// True when interceptor mutation should execute on the request.
  final bool shouldProcessApproov;

  /// True when pinning setup should be used for the request.
  final bool shouldApplyPinning;

  /// Mutation tracker passed into later processing callbacks.
  final ApproovRequestMutations requestMutations;
}

/// Possible write operations that may need to be placed in the pending list
enum _WriteOpType {
  unknown,
  add,
  addError,
  write,
  writeAll,
  writeCharCode,
  writeln
}

/// Holds a pending write operation that must be delayed because issuing it immediately
/// would cause the headers to become immutable, but it is not possible to update the headers
/// because this can only be done in an async method that returns a Future to ensure that the
/// caller will wait for it to be completed.
class _PendingWriteOp {
  // state held for an individual pending write operation
  _WriteOpType type = _WriteOpType.unknown;
  List<int>? data;
  Object? error;
  StackTrace? stackTrace;
  Object? object;
  Iterable? objects;
  String? separator;
  int charCode = 0;

  void add(List<int> data) {
    this.type = _WriteOpType.add;
    this.data = data;
  }

  void addError(Object error, [StackTrace? stackTrace]) {
    this.type = _WriteOpType.addError;
    this.error = error;
    this.stackTrace = stackTrace;
  }

  void write(Object? object) {
    this.type = _WriteOpType.write;
    this.object = object;
  }

  void writeAll(Iterable objects, [String separator = ""]) {
    this.type = _WriteOpType.writeAll;
    this.objects = objects;
    this.separator = separator;
  }

  void writeCharCode(int charCode) {
    this.type = _WriteOpType.writeCharCode;
    this.charCode = charCode;
  }

  void writeln([Object? object = ""]) {
    this.type = _WriteOpType.writeln;
    this.object = object;
  }

  void performOperation(HttpClientRequest delegateRequest) {
    switch (type) {
      case _WriteOpType.add:
        delegateRequest.add(data!);
        break;
      case _WriteOpType.addError:
        delegateRequest.addError(error!, stackTrace);
        break;
      case _WriteOpType.write:
        delegateRequest.write(object);
        break;
      case _WriteOpType.writeAll:
        delegateRequest.writeAll(objects!, separator!);
        break;
      case _WriteOpType.writeCharCode:
        delegateRequest.writeCharCode(charCode);
        break;
      case _WriteOpType.writeln:
        delegateRequest.writeln(object);
        break;
      default:
        break;
    }
  }
}

/// Approov version of an HttpClientRequest, which delegates to an HttpClientRequest provided by the standard HttpClient. This
/// is necessary because Approov needs to be able to read, add and modify outgoing headers. This cannot be done at the time
/// of initial connection since the headers will not have been added at this time, and these are required for the token binding
/// and secret protection options (where a placeholder value in a header is replaced by the actual secret). Things are complicated
/// by the fact that headers are only mutable until anything is written to the body. Thus the headers are updated just before any
/// operation that updates the body. This is further limited by the fact that the updates can only be done on functions that return
/// a future (since the Approov fetch is an asynchronous operation), so some operaions have to be delayed until a suitable method is
/// called, knowing that in the worst case it can be performed when "close" is called.
class _ApproovHttpClientRequest implements HttpClientRequest {
  // request to be delegated to
  late HttpClientRequest _delegateRequest;

  // true if request should go through Approov processing.
  final bool _shouldProcessApproov;

  // changes applied before and during request mutation.
  final ApproovRequestMutations _requestMutations;

  // the service mutator that governs the request
  final ApproovServiceMutator _mutator;

  // the URL the app wrote, before any query substitution
  final Uri _appUri;

  // the client that opened the request, which also opens the request for any redirect
  final ApproovHttpClient _client;

  // the configuration epoch at which the delegate of this request was made for a host that was not an
  // Approov API domain, so without pinning, or null if the delegate was not made for such a host
  final int? _notApiDomainEpoch;

  // true if a redirect response is to be followed, which the request does itself rather than its delegate
  bool _followRedirects = true;

  // the headers the app wrote, captured before Approov changed the request
  Map<String, List<String>> _appHeaders = <String, List<String>>{};

  // the redirects followed to reach this request
  final List<RedirectInfo> _redirects = <RedirectInfo>[];

  // the response of the request, after any redirects, once close has been called
  Future<HttpClientResponse>? _closeFuture;

  // list of write operations (that update the body of the request) which have been delayed until there
  // is a possibility of updating the headers in the request with Approov
  List<_PendingWriteOp> _pendingWriteOps = <_PendingWriteOp>[];

  // true if the request has been updated with Approov related headers
  bool _requestUpdated = false;

  // true if the body will be provided through a stream, meaning we cannot cache the payload bytes
  bool _hasStreamBody = false;

  // Construct a new _ApproovHttpClientRequest that delegates to the given request. This adds Approov as late as possible while
  // the headers are still mutable.
  //
  // @param request is the HttpClientRequest to be delegated to
  // @param shouldProcessApproov indicates if this request should be mutated by Approov
  // @param requestMutations tracks all request mutations for callback reporting
  // @param mutator is the service mutator that governs the request
  // @param appUri is the URL the app wrote, before any query substitution
  // @param client is the client that opened the request
  _ApproovHttpClientRequest(
    HttpClientRequest request, {
    required bool shouldProcessApproov,
    required ApproovRequestMutations requestMutations,
    required ApproovServiceMutator mutator,
    required Uri appUri,
    required ApproovHttpClient client,
    int? notApiDomainEpoch,
  })  : _shouldProcessApproov = shouldProcessApproov,
        _notApiDomainEpoch = notApiDomainEpoch,
        _requestMutations = requestMutations,
        _mutator = mutator,
        _appUri = appUri,
        _client = client {
    _delegateRequest = request;

    // the delegate never follows a redirect, as each redirect is protected afresh for its target
    _delegateRequest.followRedirects = false;
  }

  // Updates the request if that is required. This may require the headers to be updated and therefore it cannot be
  // done after write operations to the body which make the headers immutable (as they may have already been transmitted).
  // Thus pending write operations are held and issue after the header updates.
  Future _updateRequestIfRequired() async {
    if (!_requestUpdated) {
      // keep the headers the app wrote, so that a redirect can be given them without the changes of Approov
      final appHeaders = <String, List<String>>{};
      _delegateRequest.headers.forEach((name, values) {
        appHeaders[name] = List<String>.of(values);
      });
      _appHeaders = appHeaders;

      final Uint8List? pendingBodyBytes = _snapshotPendingBodyBytes();
      // update the request while the headers can still be mutated; a failure aborts the delegate request,
      // so that it is never sent, and any error that is not an ApproovException is converted to one
      try {
        await ApproovService._updateRequest(
          _delegateRequest,
          pendingBodyBytes,
          shouldProcessApproov: _shouldProcessApproov,
          requestMutations: _requestMutations,
          mutator: _mutator,
          appUri: _appUri,
          notApiDomainEpoch: _notApiDomainEpoch,
        );
      } catch (err, stackTrace) {
        final ApproovException failure = (err is ApproovException)
            ? err
            : ApproovException("Approov request update failed: $err",
                error: err);
        if (failure != err) Log.e("${ApproovService.TAG}: ${failure.cause}");
        _delegateRequest.abort(failure, stackTrace);
        throw failure;
      }
      _requestUpdated = true;

      // now perform any pending write operations
      for (final pendingWriteOp in _pendingWriteOps) {
        pendingWriteOp.performOperation(_delegateRequest);
      }
      _pendingWriteOps = <_PendingWriteOp>[];
    }
  }

  /// Builds a best-effort byte snapshot of pending buffered request body writes.
  ///
  /// This is used by message signing so the signature can include request body
  /// bytes when the body has been written with buffered write APIs.
  ///
  /// @return buffered body bytes, empty bytes if none, or null for stream bodies
  Uint8List? _snapshotPendingBodyBytes() {
    if (_hasStreamBody) {
      return null;
    }
    if (_pendingWriteOps.isEmpty) {
      return Uint8List(0);
    }
    final encoding = _delegateRequest.encoding;
    final builder = BytesBuilder(copy: false);
    for (final pending in _pendingWriteOps) {
      switch (pending.type) {
        case _WriteOpType.add:
          if (pending.data != null) builder.add(pending.data!);
          break;
        case _WriteOpType.write:
          final str = pending.object?.toString() ?? "";
          builder.add(encoding.encode(str));
          break;
        case _WriteOpType.writeAll:
          if (pending.objects != null) {
            final sep = pending.separator ?? "";
            var isFirst = true;
            for (final element in pending.objects!) {
              if (!isFirst && sep.isNotEmpty) {
                builder.add(encoding.encode(sep));
              }
              final str = element?.toString() ?? "";
              builder.add(encoding.encode(str));
              isFirst = false;
            }
          }
          break;
        case _WriteOpType.writeCharCode:
          builder.add(encoding.encode(String.fromCharCode(pending.charCode)));
          break;
        case _WriteOpType.writeln:
          final str = pending.object?.toString() ?? "";
          builder.add(encoding.encode(str));
          builder.add(encoding.encode("\n"));
          break;
        default:
          break;
      }
    }
    return builder.toBytes();
  }

  @override
  set bufferOutput(bool _bufferOutput) =>
      _delegateRequest.bufferOutput = _bufferOutput;
  @override
  bool get bufferOutput => _delegateRequest.bufferOutput;

  @override
  HttpConnectionInfo? get connectionInfo => _delegateRequest.connectionInfo;

  @override
  set contentLength(int _contentLength) =>
      _delegateRequest.contentLength = _contentLength;
  @override
  int get contentLength => _delegateRequest.contentLength;

  @override
  List<Cookie> get cookies => _delegateRequest.cookies;

  // the delegate request completes with the first response, so done gives the response after any redirects
  @override
  Future<HttpClientResponse> get done =>
      _delegateRequest.done.then((response) => _closeFuture ?? Future.value(response));

  @override
  set encoding(Encoding _encoding) => _delegateRequest.encoding = _encoding;
  @override
  Encoding get encoding => _delegateRequest.encoding;

  @override
  set followRedirects(bool followRedirects) {
    // the delegate setter throws a StateError once the request has been sent
    _delegateRequest.followRedirects = false;
    _followRedirects = followRedirects;
  }

  @override
  bool get followRedirects => _followRedirects;

  @override
  HttpHeaders get headers => _delegateRequest.headers;

  @override
  set maxRedirects(int _maxRedirects) =>
      _delegateRequest.maxRedirects = _maxRedirects;
  @override
  int get maxRedirects => _delegateRequest.maxRedirects;

  @override
  String get method => _delegateRequest.method;

  @override
  set persistentConnection(bool _persistentConnection) =>
      _delegateRequest.persistentConnection = _persistentConnection;
  @override
  bool get persistentConnection => _delegateRequest.persistentConnection;

  @override
  Uri get uri => _delegateRequest.uri;

  @override
  void abort([Object? exception, StackTrace? stackTrace]) {
    _delegateRequest.abort(exception, stackTrace);
  }

  @override
  void add(List<int> data) {
    if (_requestUpdated)
      _delegateRequest.add(data);
    else {
      _PendingWriteOp pendingWriteOp = new _PendingWriteOp();
      pendingWriteOp.add(data);
      _pendingWriteOps.add(pendingWriteOp);
    }
  }

  @override
  void addError(Object error, [StackTrace? stackTrace]) {
    if (_requestUpdated)
      _delegateRequest.addError(error, stackTrace);
    else {
      _PendingWriteOp pendingWriteOp = new _PendingWriteOp();
      pendingWriteOp.addError(error, stackTrace);
      _pendingWriteOps.add(pendingWriteOp);
    }
  }

  @override
  Future addStream(Stream<List<int>> stream) async {
    _hasStreamBody = true;
    await _updateRequestIfRequired();
    return _delegateRequest.addStream(stream);
  }

  @override
  Future<HttpClientResponse> close() {
    return _closeFuture ??= _closeAndFollowRedirects();
  }

  /// Sends the request and follows any redirect of the response, with the rules dart:io applies to its own
  /// requests: a GET or HEAD follows 301, 302, 303, 307 and 308, a POST follows only 303 (as a GET), and
  /// at most maxRedirects redirects are followed. The body of a redirect response is drained.
  ///
  /// @return the response after any redirects
  /// @throws ApproovException if the request, or the request for a redirect, is to be aborted
  /// @throws RedirectException if a redirect cannot be followed
  Future<HttpClientResponse> _closeAndFollowRedirects() async {
    await _updateRequestIfRequired();
    final response =
        _ApproovHttpClientResponse(await _delegateRequest.close(), this);
    if (!_followRedirects || !response.isRedirect) return response;

    // drain the redirect response, and only follow it if the limit is not reached
    await response.drain<void>();
    if (_redirects.length >= maxRedirects) {
      throw RedirectException("Redirect limit exceeded", _redirects);
    }
    return response.redirect();
  }

  /// Follows a redirect response with a new request through the same ApproovHttpClient, so that the target
  /// gets its own token, pinning, secure strings and signature, with the service mutator of this request.
  /// The new request has the headers the app wrote, with the placeholders of any secure strings, and the
  /// query of the target is not substituted. As dart:io does, the method is GET after a 303 to a POST, a
  /// relative location is resolved against the URL the app wrote, and the authorization, www-authenticate,
  /// cookie and cookie2 headers are only sent to the same host or one of its subdomains.
  ///
  /// @param response is the redirect response
  /// @param method is the method for the new request, or null to derive it from the response
  /// @param url is the URL for the new request, or null to use the Location header of the response
  /// @param followLoops is true to follow a location that has already been followed
  /// @return the response of the new request
  /// @throws RedirectException if the response has no Location header or the redirect is a loop
  Future<HttpClientResponse> _redirect(HttpClientResponse response,
      String? method, Uri? url, bool? followLoops) {
    // the method changes to GET only for a 303 to a POST
    final String redirectMethod = method ??
        (((response.statusCode == HttpStatus.seeOther) && (this.method == "POST"))
            ? "GET"
            : this.method);

    // the location is kept as the server wrote it for the redirect information
    Uri? location = url;
    if (location == null) {
      final String? header = response.headers.value(HttpHeaders.locationHeader);
      if (header == null) {
        throw RedirectException(
            "Server response has no Location header for redirect", _redirects);
      }
      location = Uri.parse(header);
    }
    final Uri redirectLocation = location;
    if (followLoops != true) {
      for (final redirect in _redirects) {
        if (redirect.location == redirectLocation) {
          return Future.error(
              RedirectException("Redirect loop detected", _redirects));
        }
      }
    }

    // open the new request for the target and give it the headers it may carry
    final Uri target = _appUri.resolveUri(redirectLocation);
    Log.d("${ApproovHttpClient.TAG}: following redirect ${response.statusCode} from "
        "${_appUri.host} to ${target.host}");
    return _client
        ._openRedirect(redirectMethod, target, _mutator)
        .then((redirectRequest) {
      redirectRequest
        ..followRedirects = _followRedirects
        ..maxRedirects = maxRedirects;
      _redirectHeaders().forEach((name, values) {
        if ((redirectRequest.headers[name] == null) &&
            _shouldCopyHeaderOnRedirect(name, _appUri, target)) {
          redirectRequest.headers.set(name, values, preserveHeaderCase: true);
        }
      });
      redirectRequest.headers.chunkedTransferEncoding = false;
      redirectRequest.contentLength = 0;
      redirectRequest._redirects
        ..addAll(_redirects)
        ..add(_ApproovRedirectInfo(
            response.statusCode, redirectMethod, redirectLocation));
      return redirectRequest.close();
    });
  }

  /// Gets the headers that a request for a redirect may carry: the headers the app wrote and, as dart:io
  /// writes the cookies of a request into its cookie header, those cookies.
  ///
  /// @return the headers by name
  Map<String, List<String>> _redirectHeaders() {
    final headers = <String, List<String>>{};
    _appHeaders.forEach((name, values) => headers[name] = List<String>.of(values));
    if (cookies.isNotEmpty) {
      final cookieHeader = cookies
          .map((cookie) => "${cookie.name}=${cookie.value}")
          .join("; ");
      final String name = headers.keys.firstWhere(
          (name) => name.toLowerCase() == HttpHeaders.cookieHeader,
          orElse: () => HttpHeaders.cookieHeader);
      headers.putIfAbsent(name, () => <String>[]).add(cookieHeader);
    }
    return headers;
  }

  /// Determines if a header is copied to the request for a redirect, as dart:io does: every header is
  /// copied to the same host or one of its subdomains, and every header but the credentials to another.
  ///
  /// @param name is the name of the header
  /// @param originalUrl is the URL of the request that was redirected
  /// @param redirectUrl is the URL of the request for the redirect
  /// @return true if the header is copied
  static bool _shouldCopyHeaderOnRedirect(
      String name, Uri originalUrl, Uri redirectUrl) {
    final bool isSubdomain = redirectUrl.isScheme(originalUrl.scheme) &&
        (redirectUrl.port == originalUrl.port) &&
        ((redirectUrl.host == originalUrl.host) ||
            redirectUrl.host.endsWith(".${originalUrl.host}"));
    if (isSubdomain) return true;
    const credentialHeaders = [
      "authorization",
      "www-authenticate",
      "cookie",
      "cookie2",
    ];
    return !credentialHeaders.contains(name.toLowerCase());
  }

  @override
  Future flush() async {
    await _updateRequestIfRequired();
    return _delegateRequest.flush();
  }

  @override
  void write(Object? object) {
    if (_requestUpdated)
      _delegateRequest.write(object);
    else {
      _PendingWriteOp pendingWriteOp = new _PendingWriteOp();
      pendingWriteOp.write(object);
      _pendingWriteOps.add(pendingWriteOp);
    }
  }

  @override
  void writeAll(Iterable objects, [String separator = ""]) {
    if (_requestUpdated)
      _delegateRequest.writeAll(objects, separator);
    else {
      _PendingWriteOp pendingWriteOp = new _PendingWriteOp();
      pendingWriteOp.writeAll(objects, separator);
      _pendingWriteOps.add(pendingWriteOp);
    }
  }

  @override
  void writeCharCode(int charCode) {
    if (_requestUpdated)
      _delegateRequest.writeCharCode(charCode);
    else {
      _PendingWriteOp pendingWriteOp = new _PendingWriteOp();
      pendingWriteOp.writeCharCode(charCode);
      _pendingWriteOps.add(pendingWriteOp);
    }
  }

  @override
  void writeln([Object? object = ""]) {
    if (_requestUpdated)
      _delegateRequest.writeln(object);
    else {
      _PendingWriteOp pendingWriteOp = new _PendingWriteOp();
      pendingWriteOp.writeln(object);
      _pendingWriteOps.add(pendingWriteOp);
    }
  }
}

// _ApproovRedirectInfo describes a redirect followed by an ApproovHttpClient request.
class _ApproovRedirectInfo implements RedirectInfo {
  /// Creates the information for a redirect.
  ///
  /// @param statusCode is the status code of the redirect response
  /// @param method is the method of the request for the redirect
  /// @param location is the location of the redirect, as the server wrote it
  const _ApproovRedirectInfo(this.statusCode, this.method, this.location);

  @override
  final int statusCode;

  @override
  final String method;

  @override
  final Uri location;
}

// _ApproovHttpClientResponse is the response of an ApproovHttpClient request. It delegates to the response of
// the delegate request, but lists the redirects the request followed and follows a redirect itself.
class _ApproovHttpClientResponse extends StreamView<List<int>>
    implements HttpClientResponse {
  // response to be delegated to
  final HttpClientResponse _delegateResponse;

  // the request the response is for
  final _ApproovHttpClientRequest _request;

  /// Creates a response that delegates to the response of a delegate request.
  ///
  /// @param response is the response to be delegated to
  /// @param request is the request the response is for
  _ApproovHttpClientResponse(HttpClientResponse response, this._request)
      : _delegateResponse = response,
        super(response);

  @override
  int get statusCode => _delegateResponse.statusCode;

  @override
  String get reasonPhrase => _delegateResponse.reasonPhrase;

  @override
  int get contentLength => _delegateResponse.contentLength;

  @override
  HttpClientResponseCompressionState get compressionState =>
      _delegateResponse.compressionState;

  @override
  bool get persistentConnection => _delegateResponse.persistentConnection;

  @override
  bool get isRedirect => _delegateResponse.isRedirect;

  @override
  List<RedirectInfo> get redirects => _request._redirects;

  @override
  Future<HttpClientResponse> redirect(
      [String? method, Uri? url, bool? followLoops]) {
    return _request._redirect(this, method, url, followLoops);
  }

  @override
  HttpHeaders get headers => _delegateResponse.headers;

  @override
  Future<Socket> detachSocket() => _delegateResponse.detachSocket();

  @override
  List<Cookie> get cookies => _delegateResponse.cookies;

  @override
  X509Certificate? get certificate => _delegateResponse.certificate;

  @override
  HttpConnectionInfo? get connectionInfo => _delegateResponse.connectionInfo;
}

/// ApproovHttpClient is a drop-in replacement for the Dart IO library's HttpClient. If Approov is configured to protect
/// an API on a host, then an ApproovHttpClient will automatically set up pinning and add relevant headers for a request,
/// and also provide secret substitution if required. Otherwise the behaviour of ApproovHttpClient is the same as for the
/// Dart IO library's HttpClient.
class ApproovHttpClient implements HttpClient {
  // logging tag
  static const String TAG = "ApproovService:ApproovHttpClient";

  // global configuration epoch for the delegate HttpClient cache. If the global configuration epoch changes then
  // the cache must be cleared because the pins may have changed that are embodied in the pinned security context.
  int _cachedConfigEpoch = 0;

  // internal HttpClient delegates for each host domain that is connected to. These will be rebuilt if pinning
  // fails, pins change or configurable attributes on the client are modified. We need to have a different delegate
  // per host because they will have different pinning sets. Changes to the properties of the HttpClient need to be
  // delegated to all of the active clients.  Note that a null entry indicates that the no connection client should be used.
  Map<String, Future<HttpClient?>> _delegatePinnedHttpClients = {};

  // list of all delegate HttpClients that have been created. This is used to make sure all delegates are closed
  // when the ApproovHttpClient is closed. We cannot use the map since entries may be removed due to pinning or
  // configuration changes. Note that a null entry indicates that the no connection client should be used.
  List<Future<HttpClient?>> _createdPinnedHttpClients = [];

  // a special client that is used when we want to force a no connection, such as when there is a forced pin
  // update required or if we have failed to fetch the certificates for a host. Note we don't update its
  // attribute state since it is not relevant given it will never actually connect.
  HttpClient _noConnectionClient =
      HttpClient(context: SecurityContext(withTrustedRoots: false));

  // the configuration epoch at which each delegate was made for a host that was not an Approov API domain
  static final Expando<int> _notApiDomainEpochs = Expando<int>();

  // indicates whether the ApproovHttpClient has been closed by calling close()
  bool _isClosed = false;

  // state required to implement getters and setters required by the HttpClient interface
  Future<bool> Function(Uri url, String scheme, String? realm)? _authenticate;
  Future<ConnectionTask<Socket>> Function(
      Uri url, String? proxyHost, int? proxyPort)? _connectionFactory;
  void Function(String line)? _keyLog;
  final List _credentials = [];
  String Function(Uri url)? _findProxy;
  Future<bool> Function(String host, int port, String scheme, String? realm)?
      _authenticateProxy;
  final List _proxyCredentials = [];
  bool Function(X509Certificate cert, String host, int port)?
      _badCertificateCallback;
  Duration _idleTimeout = const Duration(seconds: 15);
  Duration? _connectionTimeout;
  int? _maxConnectionsPerHost;
  bool _autoUncompress = true;
  String? _userAgent;

  /// Pinning failure callback function for the badCertificateCallback of HttpClient. This is called if the pinning
  /// certificate check failed, which can indicate a certificate update on the server or a Man-in-the-Middle (MitM)
  /// attack. It invalidates the certificates for the given host so they will be refreshed and the communication with
  /// the server can be re-established for the case of a certificate update. Returns false to prevent the request to
  /// be sent for the case of a MitM attack.
  ///
  /// @param cert is the certificate which could not be authenticated
  /// @param host is the host name of the server to which the request is being sent
  /// @param port is the port of the server
  /// @return false to prevent the request from being sent
  bool _pinningFailureCallback(X509Certificate cert, String host, int port) {
    // reset host certificates and delegate pinned HttpClient for the host to force
    // them to be recreated
    Log.d("$TAG: pinning failure callback for $host");
    ApproovService._removeCertificates(host, port);
    final normalizedHost = ApproovService._normalizeHost(host);
    _delegatePinnedHttpClients
        .removeWhere((key, _) => key.startsWith('$normalizedHost|'));

    // call any user defined function for its side effects only (as we are going to reject anyway)
    Function(X509Certificate cert, String host, int port)?
        badCertificateCallback = _badCertificateCallback;
    if (badCertificateCallback != null) {
      badCertificateCallback(cert, host, port);
    }

    // prevent the request from being sent
    return false;
  }

  /// Create an HTTP client with pinning enabled for the given host if so configured in Approov. The host
  /// certificates are only probed, and the pins only checked, for an https URL whose host is an Approov API
  /// domain. Any other request goes through an unpinned client. The state for the new HTTP client is
  /// copied from the current delegate.
  ///
  /// @param url for which to set up pinning
  /// @param shouldApplyPinning is true to apply pinning setup, false to bypass
  /// @return the future delegate HTTP client, or null if the no connnection client should be used
  Future<HttpClient?> _createPinnedHttpClient(
    Uri url, {
    required bool shouldApplyPinning,
  }) async {
    // a request made before initialization, in bypass mode, that is not https, or for which the mutator
    // skips pinning goes through an unpinned client
    String isolate = ApproovService._isRootIsolate ? "root" : "background";
    final bool isProtected = await ApproovService._awaitProtectionForRequest();
    if (!isProtected || !shouldApplyPinning || (url.scheme != "https")) {
      final unpinnedHttpClient = HttpClient();
      _copyClientState(unpinnedHttpClient);
      Log.d("$TAG: $isolate client ready for ${url.host}, pinning not applied");
      return unpinnedHttpClient;
    }

    // check if the URL matches one of the exclusion regexs
    final stopWatch = Stopwatch();
    stopWatch.start();
    String urlString = url.toString();
    final bool isExcluded = ApproovService._isExcludedUrl(urlString);

    // perform an Approov token fetching unless the URL is excluded
    Map<dynamic, dynamic> allPins = {};
    if (isExcluded) {
      // get whatever pins we currently have without forcing a fetch of new ones
      allPins = await ApproovService.getPins("public-key-sha256");
    } else {
      // fetch an Approov token to get the latest configuration - but note we do not fail if a token fetch
      // was not possible
      ApproovTokenFetchResult fetchResult =
          await ApproovService._fetchApproovToken(urlString);
      Log.d(
          "$TAG: $isolate pinning setup fetch token for ${url.host}: ${fetchResult.tokenFetchStatus.name}, ${stopWatch.elapsedMilliseconds}ms");

      // if the config has changed then fetch a new configuration which will cause the configuration epoch to change
      // across all isolates, which will cause pinned delegate clients to be cleared since the pins may have changed
      if (fetchResult.isConfigChanged) {
        await ApproovService._fetchConfig();
        Log.d(
            "$TAG: $isolate creating pinning delegate client, dynamic configuration update");
      }

      // get pins from Approov - note that it is still possible at this point if the token fetch failed that no pins
      // have are available, in which case we detect that at the time we are processing a request to add Approov
      allPins = await ApproovService.getPins("public-key-sha256");

      // if we didn't manage to fetch a token before then it is possible we have never fetched a token and therefore
      // not have any available pins - we force another token fetch in that case so that we can check
      if ((fetchResult.tokenFetchStatus != ApproovTokenFetchStatus.SUCCESS) &&
          (fetchResult.tokenFetchStatus !=
              ApproovTokenFetchStatus.UNKNOWN_URL)) {
        // perform another attempted token fetch
        fetchResult = await ApproovService._fetchApproovToken(urlString);
        Log.d(
            "$TAG: $isolate pinning setup retry fetch token for ${url.host}: ${fetchResult.tokenFetchStatus.name}");

        // if we are forced to update pins then this likely means that no pins were ever fetched and in this
        // case we must force a no connection so that another fetch can be tried again. This is because
        // once a connection is made it might not be dropped until the app is executed so there is no possibility
        // to retry and get the pins without restarting the app. We just return the no connection client
        // in this case.
        // A host that the pins show is not an Approov API domain is not blocked. Only an API domain, or
        // any host while no pins are known at all, gets the no connection client.
        if (fetchResult.isForceApplyPins) {
          allPins = await ApproovService.getPins("public-key-sha256");
          final normalizedHost = ApproovService._normalizeHost(url.host);
          final apiDomains = allPins.keys
              .whereType<String>()
              .where((domain) => domain != "*")
              .map(ApproovService._normalizeHost)
              .toSet();
          if (apiDomains.isEmpty || apiDomains.contains(normalizedHost)) {
            Log.d(
                "$TAG: $isolate force apply pins asserted so forcing no connection");
            return null;
          }
        }
      }
    }

    // get any pins defined for the host domain, looked up by the normalized host so that neither a pin key
    // nor a request spelled with a different case or a trailing dot escapes the pins
    final String host = ApproovService._normalizeHost(url.host);
    List? hostPins;
    for (final entry in allPins.entries) {
      final domain = entry.key;
      if ((domain is String) &&
          (domain != "*") &&
          (ApproovService._normalizeHost(domain) == host)) {
        hostPins = (entry.value as List?) ?? const [];
        break;
      }
    }
    if (hostPins == null) {
      // a host that is not an Approov API domain is neither probed nor pinned; the epoch of the pins is
      // kept, so that a request on this client can find that a later configuration added the host
      final unpinnedHttpClient = HttpClient();
      _copyClientState(unpinnedHttpClient);
      _notApiDomainEpochs[unpinnedHttpClient] = ApproovService._configEpoch;
      Log.d("$TAG: $isolate client ready for ${url.host}, not an Approov API domain");
      return unpinnedHttpClient;
    }

    // if there are no pins for the host domain then we use any associated with the managed trust roots instead - note
    // this means that this will only be applied to domains added in Approov
    List pins = hostPins;
    if (pins.isEmpty && (allPins["*"] != null)) pins = (allPins["*"] as List);

    // get the certificates for the host and just force a no connection if they couldn't be obtained
    final certStartTime = stopWatch.elapsedMilliseconds;
    List<Uint8List>? hostCerts =
        await ApproovService._fetchHostCertificates(url);
    if (hostCerts == null) {
      Log.d("$TAG: $isolate cannot get certificates by probing ${url.host}");
      return null;
    }

    // construct a new http client
    HttpClient? newHttpClient;
    if (pins.isEmpty) {
      // if there are no pins then we can just use a standard http client
      newHttpClient = HttpClient();
      Log.d(
          "$TAG: $isolate client ready for ${url.host}, without pinning restriction");
    } else {
      // create HttpClient with pinning enabled by determining the particular certificates we should trust
      Set<String> approovPins = HashSet();
      for (final pin in pins) {
        approovPins.add(pin);
      }
      SecurityContext securityContext =
          await ApproovService._pinnedSecurityContext(
              url.host, approovPins, hostCerts);
      newHttpClient = HttpClient(context: securityContext);
      Log.d(
          "$TAG: $isolate client ready for ${url.host}, pinningFinish ${stopWatch.elapsedMilliseconds - certStartTime}ms");
    }

    // copy state to the new delegate HttpClient
    _copyClientState(newHttpClient);

    // provide the new http client with a pinned security context
    return newHttpClient;
  }

  /// Creates the delegate cache key for a request host, scheme, port and pinning mode.
  ///
  /// @param url is the request URL used to derive host cache identity
  /// @param shouldApplyPinning indicates the requested pinning mode
  /// @return cache key used for delegate client lookup
  String _delegateCacheKey(Uri url, bool shouldApplyPinning) {
    final host = ApproovService._normalizeHost(url.host);
    return "$host|${url.scheme}|${url.port}|p:${shouldApplyPinning ? 1 : 0}";
  }

  /// Copies `HttpClient` configuration state from this wrapper to a delegate.
  ///
  /// @param newHttpClient is the delegate receiving mirrored state
  void _copyClientState(HttpClient newHttpClient) {
    newHttpClient.idleTimeout = _idleTimeout;
    newHttpClient.connectionTimeout = _connectionTimeout;
    if (_maxConnectionsPerHost != null) {
      newHttpClient.maxConnectionsPerHost = _maxConnectionsPerHost;
    }
    newHttpClient.autoUncompress = _autoUncompress;
    newHttpClient.authenticate = _authenticate;
    newHttpClient.connectionFactory = _connectionFactory;
    newHttpClient.keyLog = _keyLog;
    if (_userAgent != null) {
      newHttpClient.userAgent = _userAgent;
    }
    for (var credential in _credentials) {
      newHttpClient.addCredentials(credential[0], credential[1], credential[2]);
    }
    newHttpClient.findProxy = _findProxy;
    newHttpClient.authenticateProxy = _authenticateProxy;
    for (var proxyCredential in _proxyCredentials) {
      newHttpClient.addProxyCredentials(proxyCredential[0], proxyCredential[1],
          proxyCredential[2], proxyCredential[3]);
    }
    newHttpClient.badCertificateCallback = _pinningFailureCallback;
  }

  // Constructor for a custom Approov HttpClient. Either providing the initial
  // configuration string or not. If the config string is missing then the SDK
  // must have been previously initialized, else there will be exceptions when
  // the client is used.
  //
  // PREFER `await ApproovService.initialize(config)` BEFORE CONSTRUCTING. A
  // constructor cannot await, so an initialization started here cannot report
  // its outcome to the caller: `initialize` throws asynchronously on a bad or
  // conflicting configuration, and no try/catch around `ApproovHttpClient(...)`
  // can observe that. The failure is not lost - it is retained by
  // ApproovService and rethrown from the first request made through this client
  // (see `_requireInitialized`), which is a point the caller can await and
  // catch - but it surfaces later and further from its cause than the
  // documented `try { await initialize(config); } catch (_) { ... }` pattern.
  // The `.catchError` below exists only to stop that pending failure being
  // reported as an unhandled asynchronous error; it deliberately does not
  // swallow it for request processing.
  //
  // @param initialConfig optionally provide the config string for account
  //     initialization. If provided, the config must be obtained using the
  //     Approov CLI or from the original onboarding email. Prefer awaiting
  //     `ApproovService.initialize` instead, so failures are catchable.
  // @param initialComment optionally provide the comment string for account
  //     initialization. If no config is provided the comment string is
  //     ignored.
  ApproovHttpClient([String? initialConfig, String? initialComment]) : super() {
    if (initialConfig != null) {
      ApproovService.initialize(initialConfig, initialComment)
          .catchError((Object err) {
        // Retained by ApproovService and rethrown from the first request; logged
        // here so a construction-time failure is still visible immediately.
        Log.e(
            "$TAG: initialization from the ApproovHttpClient constructor failed, "
            "the error will be rethrown from the first request: $err");
      });
    }
  }

  // Gets the delegate HttpClient to be used for the given URL. This looks up the
  // cache of clients per host and creates a new one if there is no entry for the host.
  // The cache is populated with Futures since we want to be able to cache as soon as
  // possible to avoid parallel Http operations from also creating unnecesary new
  // delegate clients for the same host. Any given host may be forced to a no connection
  // client and in this case we don't want to cache this as we want to quickly recover
  // from these cases, e.g. if we were unable to successfully fetch the certificates
  // for the host.
  //
  // @param url for which to get the delegate HttpClient
  // @return the future delegate HttpClient (which will be null for no connection)
  Future<HttpClient?> _getDelegateHttpClient(
    Uri url, {
    required bool shouldApplyPinning,
  }) async {
    // check that the cache is still valid and hasn't been fully invalidated due to
    // a cnnfiguration epoch change which invalidates all clients because the pins
    // may have changed which impacts the pinned security contexts
    if (ApproovService._configEpoch != _cachedConfigEpoch) {
      _delegatePinnedHttpClients.clear();
      _cachedConfigEpoch = ApproovService._configEpoch;
      String isolate = ApproovService._isRootIsolate ? "root" : "background";
      Log.d(
          "$TAG: $isolate configuration epoch changed, clearing delegate cache");
    }

    // lookup the cache and see if a new delegate is required - note that we
    // want to do this without an awaits because we wish parallel fetch operations
    // to the same domain to share the same delegate client if possible
    var createNewDelegate = false;
    final cacheKey = _delegateCacheKey(url, shouldApplyPinning);
    var futureDelegateClient = _delegatePinnedHttpClients[cacheKey];
    if (futureDelegateClient == null) {
      // if the cache is empty for the host then we definitely need to create a new delegate
      // and we don't need to await on its result
      createNewDelegate = true;
    } else {
      // if there is any entry then we await on it to see if it is null (no connection)
      // since we don't want to use the cached version of this because we want to force
      // a reprobing of the certificates in case that was the issue
      final delegateClient = await futureDelegateClient;
      if (delegateClient == null) createNewDelegate = true;
    }

    // create a new delegate if required
    if (createNewDelegate) {
      // don't create new delegates if the ApproovHttpClient has been closed
      if (_isClosed) {
        throw StateError("ApproovHttpClient is closed");
      }

      // create a new delegate client and add its future to the cache
      String isolate = ApproovService._isRootIsolate ? "root" : "background";
      Log.d("$TAG: $isolate creating pinned delegate creation for $cacheKey");
      futureDelegateClient = _createPinnedHttpClient(
        url,
        shouldApplyPinning: shouldApplyPinning,
      );
      _createdPinnedHttpClients.add(futureDelegateClient);
      _delegatePinnedHttpClients[cacheKey] = futureDelegateClient;
    }

    // provide the future delegate client
    return futureDelegateClient;
  }

  /// Opens a request whose Approov processing has been prepared, through the delegate client for its URL.
  ///
  /// @param method is the HTTP request method
  /// @param preparation is the prepared processing of the request
  /// @return the request
  Future<_ApproovHttpClientRequest> _openPrepared(
      String method, _ApproovRequestPreparation preparation) async {
    // the delegate is set up for the URL the app wrote, so that its token fetch never carries a secure
    // string substituted into the query; only the query differs, so the delegate is the same
    var delegateClient = await _getDelegateHttpClient(
      preparation.appUri,
      shouldApplyPinning: preparation.shouldApplyPinning,
    );
    if (delegateClient == null) delegateClient = _noConnectionClient;
    return delegateClient.openUrl(method, preparation.uri).then((request) {
      return _ApproovHttpClientRequest(
        request,
        shouldProcessApproov: preparation.shouldProcessApproov,
        requestMutations: preparation.requestMutations,
        mutator: preparation.mutator,
        appUri: preparation.appUri,
        client: this,
        notApiDomainEpoch: _notApiDomainEpochs[delegateClient!],
      );
    });
  }

  /// Opens the request for a redirect, with the service mutator of the request that was redirected. The
  /// query of the target is not substituted, as the server wrote that URL.
  ///
  /// @param method is the HTTP request method
  /// @param url is the target of the redirect
  /// @param mutator is the service mutator of the request that was redirected
  /// @return the request
  Future<_ApproovHttpClientRequest> _openRedirect(
      String method, Uri url, ApproovServiceMutator mutator) async {
    final preparation = await ApproovService._prepareRequestForApproov(
        method, url,
        mutator: mutator, substituteQueryParams: false);
    return _openPrepared(method, preparation);
  }

  @override
  Future<HttpClientRequest> open(
      String method, String host, int port, String path) async {
    Uri url = Uri(scheme: "https", host: host, port: port, path: path);
    final preparation =
        await ApproovService._prepareRequestForApproov(method, url);
    return _openPrepared(method, preparation);
  }

  @override
  Future<HttpClientRequest> openUrl(String method, Uri url) async {
    // dart:io WebSocket.connect gives port 0 for a wss or ws URL with no port, and dart:io HttpClient
    // reads port 0 as the default port of the scheme, so do the same for the pins and the probe
    if (url.hasPort && (url.port == 0) && (url.scheme == "https" || url.scheme == "http")) {
      url = url.replace(port: (url.scheme == "https") ? 443 : 80);
    }
    final preparation =
        await ApproovService._prepareRequestForApproov(method, url);
    return _openPrepared(method, preparation);
  }

  @override
  Future<HttpClientRequest> get(String host, int port, String path) =>
      open("get", host, port, path);

  @override
  Future<HttpClientRequest> getUrl(Uri url) => openUrl("get", url);

  @override
  Future<HttpClientRequest> post(String host, int port, String path) =>
      open("post", host, port, path);

  @override
  Future<HttpClientRequest> postUrl(Uri url) => openUrl("post", url);

  @override
  Future<HttpClientRequest> put(String host, int port, String path) =>
      open("put", host, port, path);

  @override
  Future<HttpClientRequest> putUrl(Uri url) => openUrl("put", url);

  @override
  Future<HttpClientRequest> delete(String host, int port, String path) =>
      open("delete", host, port, path);

  @override
  Future<HttpClientRequest> deleteUrl(Uri url) => openUrl("delete", url);

  @override
  Future<HttpClientRequest> head(String host, int port, String path) =>
      open("head", host, port, path);

  @override
  Future<HttpClientRequest> headUrl(Uri url) => openUrl("head", url);

  @override
  Future<HttpClientRequest> patch(String host, int port, String path) =>
      open("patch", host, port, path);

  @override
  Future<HttpClientRequest> patchUrl(Uri url) => openUrl("patch", url);

  @override
  set idleTimeout(Duration timeout) {
    _idleTimeout = timeout;
    _delegatePinnedHttpClients.clear();
  }

  @override
  Duration get idleTimeout => _idleTimeout;

  @override
  set connectionTimeout(Duration? timeout) {
    _connectionTimeout = timeout;
    _delegatePinnedHttpClients.clear();
  }

  @override
  Duration? get connectionTimeout => _connectionTimeout;

  @override
  set maxConnectionsPerHost(int? maxConnections) {
    _maxConnectionsPerHost = maxConnections;
    _delegatePinnedHttpClients.clear();
  }

  @override
  int? get maxConnectionsPerHost => _maxConnectionsPerHost;

  @override
  set autoUncompress(bool autoUncompress) {
    _autoUncompress = autoUncompress;
    _delegatePinnedHttpClients.clear();
  }

  @override
  bool get autoUncompress => _autoUncompress;

  @override
  set userAgent(String? userAgent) {
    _userAgent = userAgent;
    _delegatePinnedHttpClients.clear();
  }

  @override
  String? get userAgent => _userAgent;

  @override
  set authenticate(Future<bool> f(Uri url, String scheme, String? realm)?) {
    _authenticate = f;
    _delegatePinnedHttpClients.clear();
  }

  @override
  set connectionFactory(
      Future<ConnectionTask<Socket>> f(
          Uri url, String? proxyHost, int? proxyPort)?) {
    _connectionFactory = f;
    _delegatePinnedHttpClients.clear();
  }

  @override
  set keyLog(void f(String line)?) {
    _keyLog = f;
    _delegatePinnedHttpClients.clear();
  }

  @override
  void addCredentials(
      Uri url, String realm, HttpClientCredentials credentials) {
    _credentials.add({url, realm, credentials});
    _delegatePinnedHttpClients.clear();
  }

  @override
  set findProxy(String f(Uri url)?) {
    _findProxy = f;
    _delegatePinnedHttpClients.clear();
  }

  @override
  set authenticateProxy(
      Future<bool> f(String host, int port, String scheme, String? realm)?) {
    _authenticateProxy = f;
    _delegatePinnedHttpClients.clear();
  }

  @override
  void addProxyCredentials(
      String host, int port, String realm, HttpClientCredentials credentials) {
    _proxyCredentials.add({host, port, realm, credentials});
    _delegatePinnedHttpClients.clear();
  }

  @override
  set badCertificateCallback(
      bool callback(X509Certificate cert, String host, int port)?) {
    _badCertificateCallback = callback;
  }

  @override
  void close({bool force = false}) async {
    _isClosed = true;
    var closeNoConnectionClient = false;
    for (var futureDelegateClient in _createdPinnedHttpClients) {
      final delegateClient = await futureDelegateClient;
      if (delegateClient == null)
        closeNoConnectionClient = true;
      else
        delegateClient.close(force: force);
    }
    if (closeNoConnectionClient) {
      _noConnectionClient.close(force: force);
    }
  }
}

// ApproovClient is a drop-in replacement for client from the Flutter http package (https://pub.dev/packages/http).
// This class is designed to be composable. This makes it easy for external libraries to work with one another to add
// behavior to it. Libraries wishing to add behavior should create a subclass of BaseClient that wraps an ApproovClient
// and adds the desired behavior.
class ApproovClient extends http.BaseClient {
  // logging tag
  static const String TAG = "ApproovService:ApproovClient";

  // internal client delegate used to perform the actual requests
  http.Client? _delegateClient;

  // Constructor for a custom Approov Client. Either providing the initial
  // configuration string or not. If the config string is missing then the SDK
  // must have been previously initialized, else there will be exceptions when
  // the client is used.
  //
  // @param initialConfig optionally provide the config string for account
  //     initialization. If provided, the config must be obtained using the
  //     Approov CLI or from the original onboarding email.
  // @param initialComment optionally provide the comment string for account
  //     initialization. If no config is provided the comment string is
  //     ignored.
  // PREFER `await ApproovService.initialize(config)` BEFORE CONSTRUCTING: this
  // forwards to the ApproovHttpClient constructor, so the same limitation
  // applies - an initialization failure cannot be caught around construction
  // and instead surfaces from the first request through this client.
  ApproovClient([String? initialConfig, String? initialComment])
      : _delegateClient =
            httpio.IOClient(ApproovHttpClient(initialConfig, initialComment)),
        super() {}

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) {
    // preserve old behavior - if the client was closed and then used again,
    // reinitialize the delegate now send using the delegate http client
    if (_delegateClient == null) {
      _delegateClient = httpio.IOClient(ApproovHttpClient());
    }
    return _delegateClient!.send(request);
  }

  @override
  void close() {
    if (_delegateClient != null) {
      _delegateClient!.close();
      _delegateClient = null;
    }
  }
}
