// Query substitution runs before the request is opened, as dart:io fixes the URL then, so the URL the
// app wrote is classified with a token fetch first. A secure string is only substituted for a
// token-protected (SUCCESS) or secrets-only (UNPROTECTED_URL) API over https.

import 'package:approov_service_flutter_httpclient/approov_service_flutter_httpclient.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const MethodChannel fgChannel =
      MethodChannel('approov_service_flutter_httpclient_fg');
  const MethodChannel bgChannel =
      MethodChannel('approov_service_flutter_httpclient_bg');
  late Future<dynamic> Function(MethodCall call) fgHandler;
  late Future<dynamic> Function(MethodCall call) bgHandler;

  setUp(() {
    ApproovService.resetInitStateForTesting();
    fgHandler = (MethodCall call) async => null;
    bgHandler = (MethodCall call) async => null;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(fgChannel, (call) => fgHandler(call));
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(bgChannel, (call) => bgHandler(call));
  });

  tearDown(() {
    ApproovService.removeSubstitutionQueryParam('api_key');
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(fgChannel, null);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(bgChannel, null);
  });

  /// Delivers a fetch result for [transactionID] the way the native side would.
  Future<void> deliver(String transactionID, Map<String, Object?> result) {
    return TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .handlePlatformMessage(
      fgChannel.name,
      fgChannel.codec.encodeMethodCall(MethodCall('response', {
        'TransactionID': transactionID,
        'ARC': '',
        'RejectionReasons': '',
        'IsConfigChanged': false,
        'IsForceApplyPins': false,
        'MeasurementConfig': Uint8List(0),
        'LoggableToken': 'loggable',
        'TraceID': '',
        'ConfigEpoch': 0,
        ...result,
      })),
      null,
    );
  }

  test('the default mutator adds no Approov header for an unprotected URL', () {
    final mutator = ApproovServiceMutator.DEFAULT;
    expect(
      mutator.handleInterceptorFetchTokenResult(
          ApproovTokenFetchResult(
            tokenFetchStatus: ApproovTokenFetchStatus.UNPROTECTED_URL,
            token: '',
            secureString: null,
            arc: '',
            rejectionReasons: '',
            isConfigChanged: false,
            isForceApplyPins: false,
            measurementConfig: Uint8List(0),
            loggableToken: 'loggable',
            traceID: '',
            requestURL: 'https://unprotected.example.com/',
            useApproovStatusIfNoToken: false,
          ),
          'https://unprotected.example.com/'),
      isFalse,
    );
  });

  test('query substitution runs for a secrets-only URL', () async {
    fgHandler = (MethodCall call) async {
      final args = call.arguments as Map;
      if (call.method == 'fetchApproovToken') {
        await deliver('${args['transactionID']}', {
          'TokenFetchStatus': 'UNPROTECTED_URL',
          'Token': '',
        });
      } else if (call.method == 'fetchSecureString') {
        await deliver('${args['transactionID']}', {
          'TokenFetchStatus': 'SUCCESS',
          'Token': '',
          'SecureString': 'resolved-secret',
        });
      }
      return null;
    };

    await ApproovService.initialize('real-config');
    ApproovService.addSubstitutionQueryParam('api_key');

    final preparation = await ApproovService.prepareRequestForApproovForTesting(
        'GET', Uri.parse('https://secrets.example.com/?api_key=secret-id'));

    expect(preparation.uri.queryParameters['api_key'], 'resolved-secret');
    expect(preparation.requestMutations.substitutionQueryParamKeys,
        contains('api_key'));
  });

  test('query substitution is skipped for a URL not added to Approov',
      () async {
    final methods = <String>[];
    fgHandler = (MethodCall call) async {
      methods.add(call.method);
      if (call.method == 'fetchApproovToken') {
        final args = call.arguments as Map;
        await deliver('${args['transactionID']}', {
          'TokenFetchStatus': 'UNKNOWN_URL',
          'Token': '',
        });
      }
      return null;
    };

    await ApproovService.initialize('real-config');
    ApproovService.addSubstitutionQueryParam('api_key');

    final preparation = await ApproovService.prepareRequestForApproovForTesting(
        'GET', Uri.parse('https://unknown.example.com/?api_key=secret-id'));

    expect(preparation.uri.queryParameters['api_key'], 'secret-id');
    expect(methods, isNot(contains('fetchSecureString')),
        reason: 'no secure string may be fetched for a URL not added to Approov');
    expect(preparation.requestMutations.substitutionQueryParamKeys, isEmpty);
  });

  test('query substitution is skipped for a URL that is not https', () async {
    final methods = <String>[];
    fgHandler = (MethodCall call) async {
      methods.add(call.method);
      if (call.method == 'fetchApproovToken') {
        final args = call.arguments as Map;
        await deliver('${args['transactionID']}', {
          'TokenFetchStatus': 'SUCCESS',
          'Token': 'approov-token',
        });
      }
      return null;
    };

    await ApproovService.initialize('real-config');
    ApproovService.addSubstitutionQueryParam('api_key');

    final preparation = await ApproovService.prepareRequestForApproovForTesting(
        'GET', Uri.parse('http://protected.example.com/?api_key=secret-id'));

    expect(preparation.uri.queryParameters['api_key'], 'secret-id');
    expect(methods, isNot(contains('fetchSecureString')));
  });

  test('every occurrence is substituted and the query keeps its encoding',
      () async {
    final classified = <String>[];
    fgHandler = (MethodCall call) async {
      final args = call.arguments as Map;
      if (call.method == 'fetchApproovToken') {
        classified.add(args['url'] as String);
        await deliver('${args['transactionID']}', {
          'TokenFetchStatus': 'SUCCESS',
          'Token': 'approov-token',
        });
      } else if (call.method == 'fetchSecureString') {
        final key = args['key'] as String;
        await deliver('${args['transactionID']}', {
          'TokenFetchStatus': (key == 'unknown') ? 'UNKNOWN_KEY' : 'SUCCESS',
          'Token': '',
          'SecureString': (key == 'unknown') ? null : 'secret-for-$key',
        });
      }
      return null;
    };

    await ApproovService.initialize('real-config');
    ApproovService.addSubstitutionQueryParam('api_key');

    const written =
        'https://protected.example.com/p?a=x%2Fy&api_key=one&b=1+2&api_key=unknown&api_key=two#frag';
    final preparation = await ApproovService.prepareRequestForApproovForTesting(
        'GET', Uri.parse(written));

    expect(preparation.uri.query,
        'a=x%2Fy&api_key=secret-for-one&b=1+2&api_key=unknown&api_key=secret-for-two');
    expect(preparation.uri.fragment, 'frag');
    expect(classified, [written],
        reason: 'the URL is classified as the app wrote it');
  });

  test('a failed secure string fetch writes its status in the query', () async {
    fgHandler = (MethodCall call) async {
      final args = call.arguments as Map;
      if (call.method == 'fetchApproovToken') {
        await deliver('${args['transactionID']}', {
          'TokenFetchStatus': 'SUCCESS',
          'Token': 'approov-token',
        });
      } else if (call.method == 'fetchSecureString') {
        await deliver('${args['transactionID']}', {
          'TokenFetchStatus': 'REJECTED',
          'Token': '',
        });
      }
      return null;
    };

    await ApproovService.initialize('real-config');
    ApproovService.addSubstitutionQueryParam('api_key');

    final preparation = await ApproovService.prepareRequestForApproovForTesting(
        'GET', Uri.parse('https://protected.example.com/?api_key=secret-id'));

    expect(preparation.uri.queryParameters['api_key'], 'REJECTED');
    expect(preparation.requestMutations.substitutionQueryParamKeys, isEmpty,
        reason: 'only parameters given a secure string are recorded');
  });

  test('query substitution still runs for a protected URL', () async {
    // The control: the same configuration on a URL the SDK does protect must substitute, so the
    // guard above cannot pass by disabling the feature outright.
    fgHandler = (MethodCall call) async {
      final args = call.arguments as Map;
      if (call.method == 'fetchApproovToken') {
        await deliver('${args['transactionID']}', {
          'TokenFetchStatus': 'SUCCESS',
          'Token': 'approov-token',
        });
      } else if (call.method == 'fetchSecureString') {
        await deliver('${args['transactionID']}', {
          'TokenFetchStatus': 'SUCCESS',
          'Token': '',
          'SecureString': 'resolved-secret',
        });
      }
      return null;
    };

    await ApproovService.initialize('real-config');
    ApproovService.addSubstitutionQueryParam('api_key');

    final preparation = await ApproovService.prepareRequestForApproovForTesting(
        'GET', Uri.parse('https://protected.example.com/?api_key=secret-id'));

    expect(preparation.uri.queryParameters['api_key'], 'resolved-secret');
    expect(preparation.requestMutations.substitutionQueryParamKeys,
        contains('api_key'));
  });

  test('a URL that cannot be classified is not substituted', () async {
    // An inconclusive classification (no network, internal error) must not leak the secret either:
    // the substitution is skipped and the request proceeds to be judged by the mutator later.
    fgHandler = (MethodCall call) async {
      if (call.method == 'fetchApproovToken') {
        final args = call.arguments as Map;
        await deliver('${args['transactionID']}', {
          'TokenFetchStatus': 'NO_NETWORK',
          'Token': '',
        });
      }
      return null;
    };

    await ApproovService.initialize('real-config');
    ApproovService.addSubstitutionQueryParam('api_key');

    final preparation = await ApproovService.prepareRequestForApproovForTesting(
        'GET', Uri.parse('https://protected.example.com/?api_key=secret-id'));

    expect(preparation.uri.queryParameters['api_key'], 'secret-id');
  });
  test('an empty secure string leaves the query placeholder in place', () async {
    // An empty value is not a value. Rewriting
    // the parameter to `api_key=` would destroy the placeholder the backend needs to see, and the
    // header equivalent would send an empty or prefix-only header.
    fgHandler = (MethodCall call) async {
      final args = call.arguments as Map;
      if (call.method == 'fetchApproovToken') {
        await deliver('${args['transactionID']}', {
          'TokenFetchStatus': 'SUCCESS',
          'Token': 'approov-token',
        });
      } else if (call.method == 'fetchSecureString') {
        await deliver('${args['transactionID']}', {
          'TokenFetchStatus': 'SUCCESS',
          'Token': '',
          'SecureString': '',
        });
      }
      return null;
    };

    await ApproovService.initialize('real-config');
    ApproovService.addSubstitutionQueryParam('api_key');

    final preparation = await ApproovService.prepareRequestForApproovForTesting(
        'GET', Uri.parse('https://protected.example.com/?api_key=secret-id'));

    expect(preparation.uri.queryParameters['api_key'], 'secret-id',
        reason: 'an empty secure string must not overwrite the placeholder');
    expect(preparation.requestMutations.substitutionQueryParamKeys, isEmpty,
        reason: 'no substitution was applied, so none may be recorded');
  });

  test('substituteQueryParam leaves the placeholder for an empty secure string', () async {
    // Same rule through the public API, which apps call directly when they build URLs themselves.
    fgHandler = (MethodCall call) async {
      final args = call.arguments as Map;
      if (call.method == 'fetchSecureString') {
        await deliver('${args['transactionID']}', {
          'TokenFetchStatus': 'SUCCESS',
          'Token': '',
          'SecureString': '',
        });
      }
      return null;
    };

    await ApproovService.initialize('real-config');
    final original = Uri.parse('https://protected.example.com/?api_key=secret-id');
    final result = await ApproovService.substituteQueryParam(original, 'api_key');
    expect(result, original);
  });

}
