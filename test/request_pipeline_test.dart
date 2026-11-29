// Tests of the request path of ApproovHttpClient, using mocked platform channels and a local server. The
// client connects every request to the local server, whatever its URL, so that https URLs on API domains
// can be exercised without TLS.

import 'dart:async';
import 'dart:io';

import 'package:approov_service_flutter_httpclient/approov_service_flutter_httpclient.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

// a request seen by the local server
class _ServerRequest {
  _ServerRequest(this.uri, this.headers);

  final Uri uri;
  final Map<String, List<String>> headers;

  String? header(String name) {
    final values = headers[name.toLowerCase()];
    return (values == null) ? null : values.join(', ');
  }
}

// mocked platform channels and a local server for the request path
class _Harness {
  static const MethodChannel fgChannel =
      MethodChannel('approov_service_flutter_httpclient_fg');
  static const MethodChannel bgChannel =
      MethodChannel('approov_service_flutter_httpclient_bg');

  // every platform call made, in order
  final List<MethodCall> calls = <MethodCall>[];

  // the token fetch result for each URL, or for any URL under the key "*"
  final Map<String, Map<String, Object?>> tokenResults = {
    '*': {'TokenFetchStatus': 'SUCCESS', 'Token': 'approov-token'},
  };

  // the secure string fetch result for each key, where a missing key is UNKNOWN_KEY
  final Map<String, Map<String, Object?>> secureStrings = {};

  // the pins returned by getPins
  Map<String, List<String>> pins = {
    'api.example.com': <String>[],
  };

  // the certificates returned by the host certificate probe, or null for a probe error
  List<Uint8List>? certificates = <Uint8List>[];

  // the requests seen by the local server
  final List<_ServerRequest> requests = <_ServerRequest>[];

  // the token binding value set in the SDK, and the value in force at each token fetch, by URL
  String? bindingValue;
  final Map<String, String?> fetchBindings = {};

  // a configuration that the SDK rejects on initialization, or null if none
  String? rejectedConfig;

  // the time taken by each setDataHashInToken and token fetch call
  Duration sdkDelay = Duration.zero;

  late HttpServer _server;
  late StreamSubscription<HttpRequest> _subscription;

  Future<void> start() async {
    HttpOverrides.global = null;
    _server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    _subscription = _server.listen((request) async {
      final headers = <String, List<String>>{};
      request.headers.forEach((name, values) {
        headers[name.toLowerCase()] = List<String>.from(values);
      });
      requests.add(_ServerRequest(request.uri, headers));
      await request.drain<void>();
      request.response.statusCode = 200;
      request.response.write('ok');
      await request.response.close();
    });
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(fgChannel, _handleFg);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(bgChannel, _handleBg);
  }

  Future<void> stop() async {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(fgChannel, null);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(bgChannel, null);
    await _subscription.cancel();
    await _server.close(force: true);
  }

  // the methods of the platform calls made
  List<String> get methods => calls.map((call) => call.method).toList();

  // the arguments of the platform calls made to a method
  List<Map> argumentsOf(String method) => calls
      .where((call) => call.method == method)
      .map((call) => call.arguments as Map)
      .toList();

  // creates a client that connects every request to the local server
  ApproovHttpClient client() {
    final client = ApproovHttpClient();
    client.connectionFactory = (uri, proxyHost, proxyPort) =>
        Socket.startConnect(_server.address, _server.port);
    return client;
  }

  // sends a request and returns the response status code
  Future<int> send(String url,
      {Map<String, Object> headers = const {},
      String method = 'GET',
      ApproovHttpClient? using}) async {
    final client = using ?? this.client();
    try {
      final request = await client.openUrl(method, Uri.parse(url));
      headers.forEach((name, value) {
        if (value is List<String>) {
          for (final item in value) {
            request.headers.add(name, item);
          }
        } else {
          request.headers.set(name, value);
        }
      });
      final response = await request.close();
      await response.drain<void>();
      return response.statusCode;
    } finally {
      if (using == null) client.close();
    }
  }

  Future<void> _deliver(String transactionID, Map<String, Object?> result) {
    return TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .handlePlatformMessage(
      fgChannel.name,
      fgChannel.codec.encodeMethodCall(MethodCall('response', {
        'TransactionID': transactionID,
        'Token': '',
        'ARC': '',
        'RejectionReasons': '',
        'IsConfigChanged': false,
        'IsForceApplyPins': false,
        'MeasurementConfig': Uint8List(0),
        'LoggableToken': 'loggable',
        'TraceID': null,
        'ConfigEpoch': 0,
        ...result,
      })),
      null,
    );
  }

  Future<dynamic> _handleFg(MethodCall call) async {
    calls.add(call);
    final args = (call.arguments is Map) ? call.arguments as Map : const {};
    switch (call.method) {
      case 'setDataHashInToken':
        bindingValue = args['data'] as String;
        await Future<void>.delayed(sdkDelay);
        return null;
      case 'fetchApproovToken':
        final url = args['url'] as String;
        await Future<void>.delayed(sdkDelay);
        fetchBindings[url] = bindingValue;
        await _deliver('${args['transactionID']}',
            tokenResults[url] ?? tokenResults['*']!);
        return null;
      case 'fetchSecureString':
        final key = args['key'] as String;
        await _deliver('${args['transactionID']}',
            secureStrings[key] ?? {'TokenFetchStatus': 'UNKNOWN_KEY'});
        return null;
      case 'fetchHostCertificates':
        final certs = certificates;
        await TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .handlePlatformMessage(
          fgChannel.name,
          fgChannel.codec.encodeMethodCall(MethodCall('response', {
            'TransactionID': '${args['transactionID']}',
            if (certs != null) 'Certificates': certs,
            if (certs == null) 'Error': 'probe failed',
          })),
          null,
        );
        return null;
      case 'isApproovEnabled':
      case 'isInitialized':
        return true;
      default:
        return null;
    }
  }

  Future<dynamic> _handleBg(MethodCall call) async {
    calls.add(call);
    switch (call.method) {
      case 'initialize':
        if ((call.arguments as Map)['initialConfig'] == rejectedConfig) {
          throw PlatformException(
              code: 'Approov.initialize', message: 'different config');
        }
        return null;
      case 'getPins':
        return pins;
      default:
        return null;
    }
  }
}

// HTTP client overrides whose clients cannot connect anywhere
class _NoNetworkOverrides extends HttpOverrides {
  @override
  HttpClient createHttpClient(SecurityContext? context) {
    final client = super.createHttpClient(context);
    client.connectionFactory = (uri, proxyHost, proxyPort) =>
        Future<ConnectionTask<Socket>>.error(
            const SocketException('no network in this test'));
    return client;
  }
}

// a mutator that only skips pinning, so that its decisions are the standard ones
class _NoPinningMutator extends ApproovServiceMutator {
  @override
  bool handlePinningShouldProcessRequest(ApproovRequestSnapshot request) {
    return false;
  }
}

// a mutator whose hooks throw the given errors
class _ThrowingMutator extends ApproovServiceMutator {
  _ThrowingMutator({this.onShouldProcess, this.onTokenResult});

  final Object? onShouldProcess;
  final Object? onTokenResult;

  @override
  bool handleInterceptorShouldProcessRequest(ApproovRequestSnapshot request) {
    final error = onShouldProcess;
    if (error != null) throw error;
    return super.handleInterceptorShouldProcessRequest(request) as bool;
  }

  @override
  FutureOr<bool> handleInterceptorFetchTokenResult(
      ApproovTokenFetchResult approovResults, String url) {
    final error = onTokenResult;
    if (error != null) throw error;
    return super.handleInterceptorFetchTokenResult(approovResults, url);
  }

  @override
  bool handlePinningShouldProcessRequest(ApproovRequestSnapshot request) {
    return false;
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late _Harness harness;
  late HttpOverrides? previousOverrides;

  setUp(() async {
    ApproovService.resetInitStateForTesting();
    previousOverrides = HttpOverrides.current;
    harness = _Harness();
    await harness.start();
  });

  tearDown(() async {
    await harness.stop();
    HttpOverrides.global = previousOverrides;
    ApproovService.resetInitStateForTesting();
  });

  group('token and status headers', () {
    setUp(() async {
      await ApproovService.initialize('config');
    });

    test('SUCCESS adds the token and the trace ID', () async {
      harness.tokenResults['*'] = {
        'TokenFetchStatus': 'SUCCESS',
        'Token': 'approov-token',
        'TraceID': 'trace-1',
      };
      ApproovService.setTokenHeader('Authorization', 'Bearer ');

      expect(await harness.send('https://api.example.com/path'), 200);

      final request = harness.requests.single;
      expect(request.header('Authorization'), 'Bearer approov-token');
      expect(request.header('Approov-TraceID'), 'trace-1');
    });

    test('NO_APPROOV_SERVICE adds an empty token and the trace ID', () async {
      harness.tokenResults['*'] = {
        'TokenFetchStatus': 'NO_APPROOV_SERVICE',
        'TraceID': 'trace-2',
      };

      expect(await harness.send('https://api.example.com/path'), 200);

      final request = harness.requests.single;
      expect(request.header('Approov-Token'), '');
      expect(request.header('Approov-TraceID'), 'trace-2');
    });

    test('the status replaces an empty token when the flag is on', () async {
      harness.tokenResults['*'] = {'TokenFetchStatus': 'NO_APPROOV_SERVICE'};
      ApproovService.setUseApproovStatusIfNoToken(true);

      expect(await harness.send('https://api.example.com/path'), 200);

      expect(harness.requests.single.header('Approov-Token'),
          'NO_APPROOV_SERVICE');
    });

    test('CLOSE_FAILURE proceeds on a network failure with the flag on',
        () async {
      for (final status in ['NO_NETWORK', 'POOR_NETWORK', 'MITM_DETECTED']) {
        harness.tokenResults['*'] = {'TokenFetchStatus': status};
        ApproovService.setUseApproovStatusIfNoToken(true);

        expect(await harness.send('https://api.example.com/path'), 200,
            reason: status);
        expect(harness.requests.last.header('Approov-Token'), status);
      }
    });

    test('CLOSE_FAILURE aborts a rejected request to an API domain', () async {
      harness.tokenResults['*'] = {'TokenFetchStatus': 'REJECTED'};
      ApproovService.setUseApproovStatusIfNoToken(true);

      final failure = await harness
          .send('https://api.example.com/path')
          .then<Object?>((_) => null, onError: (Object err) => err);

      expect(failure.runtimeType, ApproovException);
      expect(harness.requests, isEmpty);
    });

    test('ALWAYS_PROCEED sends a failure with the prefix and an empty token',
        () async {
      harness.tokenResults['*'] = {'TokenFetchStatus': 'REJECTED'};
      ApproovService.setServiceMutator(ApproovServiceMutator.ALWAYS_PROCEED);
      ApproovService.setTokenHeader('Authorization', 'Bearer ');

      expect(await harness.send('https://api.example.com/path'), 200);

      // the wire drops the trailing space of the prefix
      expect(harness.requests.single.header('Authorization'), 'Bearer');
    });

    test('UNKNOWN_URL and UNPROTECTED_URL get no Approov header', () async {
      for (final status in ['UNKNOWN_URL', 'UNPROTECTED_URL']) {
        harness.tokenResults['*'] = {
          'TokenFetchStatus': status,
          'TraceID': 'trace-3',
        };

        expect(await harness.send('https://api.example.com/path'), 200);

        final request = harness.requests.last;
        expect(request.header('Approov-Token'), isNull, reason: status);
        expect(request.header('Approov-TraceID'), isNull, reason: status);
      }
    });

    test('a failure for a host that is not an API domain is sent unchanged',
        () async {
      harness.tokenResults['*'] = {
        'TokenFetchStatus': 'REJECTED',
        'TraceID': 'trace-4',
      };
      harness.pins = {'api.example.com': <String>[]};

      expect(await harness.send('https://other.example.com/path'), 200);

      final request = harness.requests.single;
      expect(request.header('Approov-Token'), isNull);
      expect(request.header('Approov-TraceID'), isNull);
    });

    test('the API domain check ignores case and one trailing dot', () async {
      harness.tokenResults['*'] = {'TokenFetchStatus': 'REJECTED'};
      harness.pins = {'API.Example.COM.': <String>[], '*': <String>[]};

      final failure = await harness
          .send('https://api.example.com/path')
          .then<Object?>((_) => null, onError: (Object err) => err);

      expect(failure, isA<ApproovException>());
      expect(harness.requests, isEmpty);
    });

    test('the managed trust roots key is not an API domain', () async {
      harness.tokenResults['*'] = {'TokenFetchStatus': 'REJECTED'};
      harness.pins = {'*': <String>[]};

      expect(await harness.send('https://api.example.com/path'), 200);
      expect(harness.requests.single.header('Approov-Token'), isNull);
    });

    test('an app mutator can still abort a request to another host',
        () async {
      harness.tokenResults['*'] = {'TokenFetchStatus': 'REJECTED'};
      harness.pins = {'api.example.com': <String>[]};
      final original = StateError('app abort');
      ApproovService.setServiceMutator(
          _ThrowingMutator(onTokenResult: original));

      final failure = await harness
          .send('https://other.example.com/path')
          .then<Object?>((_) => null, onError: (Object err) => err);

      expect((failure as ApproovException).error, same(original));
      expect(harness.requests, isEmpty);
    });
  });

  group('secure string headers', () {
    setUp(() async {
      await ApproovService.initialize('config');
      ApproovService.addSubstitutionHeader('X-Api-Key', 'Key ');
      harness.secureStrings['placeholder'] = {
        'TokenFetchStatus': 'SUCCESS',
        'SecureString': 'real-secret',
      };
    });

    test('a token-protected API gets the secure string', () async {
      expect(
          await harness.send('https://api.example.com/path',
              headers: {'X-Api-Key': 'Key placeholder'}),
          200);

      final request = harness.requests.single;
      expect(request.header('X-Api-Key'), 'Key real-secret');
      expect(request.header('Approov-Token'), 'approov-token');
    });

    test('a secrets-only API gets the secure string and no token', () async {
      harness.tokenResults['*'] = {'TokenFetchStatus': 'UNPROTECTED_URL'};

      expect(
          await harness.send('https://api.example.com/path',
              headers: {'X-Api-Key': 'Key placeholder'}),
          200);

      final request = harness.requests.single;
      expect(request.header('X-Api-Key'), 'Key real-secret');
      expect(request.header('Approov-Token'), isNull);
    });

    test('a request that is not https keeps the placeholder', () async {
      expect(
          await harness.send('http://api.example.com/path',
              headers: {'X-Api-Key': 'Key placeholder'}),
          200);

      expect(harness.requests.single.header('X-Api-Key'), 'Key placeholder');
      expect(harness.methods, isNot(contains('fetchSecureString')));
    });

    test('a failed token fetch keeps the placeholder', () async {
      harness.tokenResults['*'] = {'TokenFetchStatus': 'NO_APPROOV_SERVICE'};

      expect(
          await harness.send('https://api.example.com/path',
              headers: {'X-Api-Key': 'Key placeholder'}),
          200);

      expect(harness.requests.single.header('X-Api-Key'), 'Key placeholder');
      expect(harness.methods, isNot(contains('fetchSecureString')));
    });

    test('a failed secure string fetch writes its status after the prefix',
        () async {
      for (final mutator in [
        ApproovServiceMutator.CLOSE_FAILURE,
        ApproovServiceMutator.ALWAYS_PROCEED
      ]) {
        ApproovService.setServiceMutator(mutator);
        harness.secureStrings['placeholder'] = {'TokenFetchStatus': 'REJECTED'};

        expect(
            await harness.send('https://api.example.com/path',
                headers: {'X-Api-Key': 'Key placeholder'}),
            200);

        expect(harness.requests.last.header('X-Api-Key'), 'Key REJECTED',
            reason: '$mutator');
      }
    });

    test('a value that is not a secure string key is left as written',
        () async {
      expect(
          await harness.send('https://api.example.com/path',
              headers: {'X-Api-Key': 'Key not-a-key'}),
          200);

      expect(harness.requests.single.header('X-Api-Key'), 'Key not-a-key');
    });
  });

  group('last ARC', () {
    test('getLastARC returns the ARC of the last fetch without a fetch',
        () async {
      await ApproovService.initialize('config');
      harness.tokenResults['*'] = {
        'TokenFetchStatus': 'SUCCESS',
        'Token': 'approov-token',
        'ARC': 'ARC-1',
      };
      expect(await harness.send('https://api.example.com/path'), 200);

      final callsBefore = harness.calls.length;
      expect(await ApproovService.getLastARC(), 'ARC-1');
      expect(harness.calls.length, callsBefore,
          reason: 'getLastARC makes no platform call');

      // a later fetch without an ARC clears it
      harness.tokenResults['*'] = {
        'TokenFetchStatus': 'SUCCESS',
        'Token': 'approov-token',
      };
      expect(await harness.send('https://api.example.com/path'), 200);
      expect(await ApproovService.getLastARC(), '');
    });

    test('a direct fetch records its ARC and initialize clears it', () async {
      await ApproovService.initialize('config');
      harness.secureStrings['key'] = {
        'TokenFetchStatus': 'SUCCESS',
        'SecureString': 'value',
        'ARC': 'ARC-2',
      };
      expect(await ApproovService.fetchSecureString('key', null), 'value');
      expect(await ApproovService.getLastARC(), 'ARC-2');

      await ApproovService.initialize('config');
      expect(await ApproovService.getLastARC(), '');
    });
  });

  group('pinning', () {
    int probes() => harness.methods
        .where((method) => method == 'fetchHostCertificates')
        .length;

    test('a request before initialize is sent without Approov protection',
        () async {
      expect(await harness.send('https://api.example.com/path'), 200);

      expect(harness.requests.single.header('Approov-Token'), isNull);
      expect(harness.calls, isEmpty);
    });

    test('a rejected second initialize leaves requests protected', () async {
      await ApproovService.initialize('config');
      harness.rejectedConfig = 'other-config';
      await expectLater(ApproovService.initialize('other-config'),
          throwsA(isA<ApproovException>()));

      expect(await harness.send('https://api.example.com/path'), 200);
      expect(harness.requests.single.header('Approov-Token'), 'approov-token');
      expect(await ApproovService.isApproovProtectionEnabled(), isTrue);
    });

    test('a request that is not https is neither probed nor pinned', () async {
      await ApproovService.initialize('config');
      harness.certificates = null;

      expect(await harness.send('http://api.example.com/path'), 200);
      expect(probes(), 0);
    });

    test('a host that is not an API domain is neither probed nor pinned',
        () async {
      await ApproovService.initialize('config');
      harness.tokenResults['*'] = {'TokenFetchStatus': 'UNKNOWN_URL'};
      harness.certificates = null;

      expect(await harness.send('https://other.example.com/path'), 200);
      expect(probes(), 0);
    });

    test('an API domain that cannot be probed gets no connection', () async {
      await ApproovService.initialize('config');
      harness.certificates = null;

      // the client that makes no connection is created with the ApproovHttpClient, so it is kept off the
      // network here
      final client = HttpOverrides.runWithHttpOverrides(
          () => harness.client(), _NoNetworkOverrides());
      addTearDown(client.close);
      final failure = await harness
          .send('https://api.example.com/path', using: client)
          .then<Object?>((_) => null, onError: (Object err) => err);

      expect(failure, isA<SocketException>());
      expect(probes(), 1);
      expect(harness.requests, isEmpty);
    });

    test('an API domain is found by its normalized host', () async {
      await ApproovService.initialize('config');
      harness.pins = {'API.Example.com.': <String>[]};

      expect(await harness.send('https://api.example.com/path'), 200);
      expect(probes(), 1);
    });

    test('the probe connects to the origin and its port is in the cache key',
        () async {
      await ApproovService.initialize('config');
      final client = harness.client();
      addTearDown(client.close);

      expect(
          await harness.send('https://api.example.com/a?key=secret',
              using: client),
          200);
      expect(
          await harness.send('https://api.example.com/b', using: client), 200);
      expect(probes(), 1, reason: 'the same port is probed once');
      expect(
          await harness.send('https://api.example.com:8443/c', using: client),
          200);
      expect(probes(), 2, reason: 'another port is probed again');

      final probed = harness
          .argumentsOf('fetchHostCertificates')
          .map((args) => args['url'])
          .toList();
      expect(probed,
          ['https://api.example.com/', 'https://api.example.com:8443/']);
    });
  });

  group('token binding and WebSocket', () {
    test('each request token is bound to its own binding value', () async {
      await ApproovService.initialize('config');
      ApproovService.setServiceMutator(_NoPinningMutator());
      ApproovService.setBindingHeader('Authorization');
      harness.sdkDelay = const Duration(milliseconds: 20);

      final results = await Future.wait([
        harness.send('https://api.example.com/a',
            headers: {'Authorization': 'user-a'}),
        harness.send('https://api.example.com/b',
            headers: {'Authorization': 'user-b'}),
      ]);

      expect(results, [200, 200]);
      expect(harness.fetchBindings['https://api.example.com/a'], 'user-a');
      expect(harness.fetchBindings['https://api.example.com/b'], 'user-b');
    });

    test('a WebSocket upgrade is sent untouched but still pinned', () async {
      await ApproovService.initialize('config');
      ApproovService.addSubstitutionHeader('X-Api-Key', null);
      harness.secureStrings['placeholder'] = {
        'TokenFetchStatus': 'SUCCESS',
        'SecureString': 'real-secret',
      };
      final client = harness.client();
      addTearDown(client.close);

      // the local server answers 200, so the upgrade itself fails after the request is sent
      await WebSocket.connect('wss://api.example.com/ws',
          headers: {'X-Api-Key': 'placeholder'},
          customClient: client).then<Object?>((_) => null,
          onError: (Object err) => err);

      final request = harness.requests.single;
      expect(request.header('Upgrade'), 'websocket');
      expect(request.header('Approov-Token'), isNull);
      expect(request.header('X-Api-Key'), 'placeholder');
      expect(harness.methods, isNot(contains('fetchSecureString')));
      expect(harness.methods, contains('fetchHostCertificates'),
          reason: 'the connection is still pinned');
    });
  });

  group('mutator errors', () {
    test('a non-Approov error from a hook becomes an ApproovException',
        () async {
      await ApproovService.initialize('config');
      final original = StateError('hook failed');
      ApproovService.setServiceMutator(
          _ThrowingMutator(onShouldProcess: original));

      final failure = await harness
          .send('https://api.example.com/path')
          .then<Object?>((_) => null, onError: (Object err) => err);

      expect(failure.runtimeType, ApproovException);
      final exception = failure as ApproovException;
      expect(exception.error, same(original));
      expect(exception.cause,
          contains('handleInterceptorShouldProcessRequest'));
      expect(harness.requests, isEmpty);
    });

    test('an ApproovException from the app hook becomes a plain one',
        () async {
      await ApproovService.initialize('config');
      final original = ApproovNetworkException('app decided');
      ApproovService.setServiceMutator(
          _ThrowingMutator(onTokenResult: original));

      final failure = await harness
          .send('https://api.example.com/path')
          .then<Object?>((_) => null, onError: (Object err) => err);

      expect(failure.runtimeType, ApproovException);
      expect((failure as ApproovException).error, same(original));
      expect(failure.cause, contains('handleInterceptorFetchTokenResult'));
      expect(harness.requests, isEmpty);
    });

    test('a standard decision keeps its type', () async {
      await ApproovService.initialize('config');
      ApproovService.setServiceMutator(_NoPinningMutator());
      harness.tokenResults['*'] = {'TokenFetchStatus': 'NO_NETWORK'};

      final failure = await harness
          .send('https://api.example.com/path?key=secret')
          .then<Object?>((_) => null, onError: (Object err) => err);

      expect(failure, isA<ApproovNetworkException>());
      expect((failure as ApproovException).cause,
          'Approov token fetch for https://api.example.com/path: NO_NETWORK');
      expect(harness.requests, isEmpty);
    });

    test('a non-Approov error while the request is updated aborts it',
        () async {
      await ApproovService.initialize('config');
      ApproovService.setServiceMutator(_NoPinningMutator());
      ApproovService.setBindingHeader('X-Bind');

      // two values of the binding header cannot be read as one
      final failure = await harness.send('https://api.example.com/path',
          headers: {
            'X-Bind': ['one', 'two']
          }).then<Object?>((_) => null, onError: (Object err) => err);

      expect(failure.runtimeType, ApproovException);
      expect((failure as ApproovException).error, isA<HttpException>());
      expect(harness.requests, isEmpty);
    });
  });
}
