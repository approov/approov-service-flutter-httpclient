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
      case 'fetchApproovToken':
        final url = args['url'] as String;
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
      case 'getPins':
        return pins;
      default:
        return null;
    }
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
