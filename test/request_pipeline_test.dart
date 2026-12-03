// Tests of the request path of ApproovHttpClient, using mocked platform channels and a local server. The
// client connects every request to the local server, whatever its URL, so that https URLs on API domains
// can be exercised without TLS.

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:approov_service_flutter_httpclient/approov_service_flutter_httpclient.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart' as httpio;
import 'package:logger/logger.dart';

// a request seen by the local server
class _ServerRequest {
  _ServerRequest(this.method, this.host, this.uri, this.headers);

  final String method;
  final String? host;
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

  // the results of the next token fetches, in order, which come before tokenResults
  final List<Map<String, Object?>> queuedTokenResults = [];

  // the secure string fetch result for each key, where a missing key is UNKNOWN_KEY
  final Map<String, Map<String, Object?>> secureStrings = {};

  // the pins returned by getPins
  Map<String, List<String>> pins = {
    'api.example.com': <String>[],
  };

  // the certificates returned by the host certificate probe, or null for a probe error
  List<Uint8List>? certificates = <Uint8List>[];

  // the hosts whose certificate probe fails
  final Set<String> unprobedHosts = <String>{};

  // the redirects the local server answers, as status and location, by host and path with any query
  final Map<String, (int, String)> redirects = {};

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
      final host = request.headers.host;
      requests.add(_ServerRequest(request.method, host, request.uri, headers));
      await request.drain<void>();
      final redirect =
          redirects['$host${request.uri}'] ?? redirects['$host${request.uri.path}'];
      if (redirect != null) {
        request.response.statusCode = redirect.$1;
        request.response.headers.set(HttpHeaders.locationHeader, redirect.$2);
        request.response.write('moved');
      } else {
        request.response.statusCode = 200;
        request.response.write('ok');
      }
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

  // the port of the local server
  int get port => _server.port;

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
    final response =
        await fetch(url, headers: headers, method: method, using: using);
    return response.statusCode;
  }

  // sends a request, after any configuration of it, and returns the drained response
  Future<HttpClientResponse> fetch(String url,
      {Map<String, Object> headers = const {},
      String method = 'GET',
      ApproovHttpClient? using,
      void Function(HttpClientRequest request)? configure}) async {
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
      if (configure != null) configure(request);
      final response = await request.close();
      await response.drain<void>();
      return response;
    } finally {
      if (using == null) client.close();
    }
  }

  // the URLs a token was fetched for, in order
  List<String> get fetchedURLs => argumentsOf('fetchApproovToken')
      .map((args) => args['url'] as String)
      .toList();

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
        await _deliver(
            '${args['transactionID']}',
            queuedTokenResults.isNotEmpty
                ? queuedTokenResults.removeAt(0)
                : (tokenResults[url] ?? tokenResults['*']!));
        return null;
      case 'fetchSecureString':
        final key = args['key'] as String;
        await _deliver('${args['transactionID']}',
            secureStrings[key] ?? {'TokenFetchStatus': 'UNKNOWN_KEY'});
        return null;
      case 'fetchHostCertificates':
        final probedHost = Uri.parse(args['url'] as String).host;
        final certs = unprobedHosts.contains(probedHost) ? null : certificates;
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
      case 'getAccountMessageSignature':
        return base64Encode(utf8.encode('account-signature'));
      case 'isApproovEnabled':
      case 'isInitialized':
        return true;
      case 'fetchConfig':
        return 'config';
      case 'getConfigEpoch':
        // the epoch of the last token fetch, as the SDK keeps one configuration epoch per process
        return (tokenResults['*']?['ConfigEpoch'] as int?) ?? 0;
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

// a mutator that records each token fetch result it decides on, and on BAD_URL either aborts the request
// or lets it proceed
class _BadUrlDecisionMutator extends ApproovServiceMutator {
  _BadUrlDecisionMutator({required this.abort});

  final bool abort;
  final List<ApproovTokenFetchResult> seen = <ApproovTokenFetchResult>[];

  @override
  FutureOr<bool> handleInterceptorFetchTokenResult(
      ApproovTokenFetchResult approovResults, String url) {
    seen.add(approovResults);
    if (approovResults.tokenFetchStatus == ApproovTokenFetchStatus.BAD_URL) {
      if (abort) throw ApproovException('app abort');
      return true;
    }
    return super.handleInterceptorFetchTokenResult(approovResults, url);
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

// a mutator that records the URL of each request it decides on, and aborts on a token fetch for a URL
// that ends with the given path
class _RecordingMutator extends ApproovServiceMutator {
  _RecordingMutator({this.abortPath});

  final String? abortPath;
  final List<Uri> seen = <Uri>[];

  @override
  bool handleInterceptorShouldProcessRequest(ApproovRequestSnapshot request) {
    seen.add(request.uri);
    return super.handleInterceptorShouldProcessRequest(request) as bool;
  }

  @override
  FutureOr<bool> handleInterceptorFetchTokenResult(
      ApproovTokenFetchResult approovResults, String url) {
    final path = abortPath;
    if ((path != null) && url.endsWith(path)) {
      throw StateError('abort $url');
    }
    return super.handleInterceptorFetchTokenResult(approovResults, url);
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

    test('ALWAYS_PROCEED sends a BAD_URL request as the app wrote it',
        () async {
      ApproovService.setServiceMutator(ApproovServiceMutator.ALWAYS_PROCEED);
      ApproovService.addSubstitutionHeader('X-Api-Key', 'Key ');
      ApproovService.addSubstitutionQueryParam('key');
      ApproovService.enableMessageSigning(defaultFactory: _accountFactory());
      harness.secureStrings['placeholder'] = {
        'TokenFetchStatus': 'SUCCESS',
        'SecureString': 'real-secret',
      };
      harness.tokenResults['*'] = {
        'TokenFetchStatus': 'BAD_URL',
        'TraceID': 'trace-5',
      };
      const url = 'http://api.example.com/path?key=placeholder';
      const headers = {'X-Api-Key': 'Key placeholder', 'X-App': 'value'};

      // the request as the app wrote it, sent by a plain client
      final plain = HttpClient();
      plain.connectionFactory = (uri, proxyHost, proxyPort) =>
          Socket.startConnect(InternetAddress.loopbackIPv4, harness.port);
      final plainRequest = await plain.openUrl('GET', Uri.parse(url));
      headers.forEach(plainRequest.headers.set);
      await (await plainRequest.close()).drain<void>();
      plain.close();
      final expected = harness.requests.removeLast();

      for (final useStatus in [false, true]) {
        ApproovService.setUseApproovStatusIfNoToken(useStatus);

        expect(await harness.send(url, headers: headers), 200,
            reason: 'status flag $useStatus');

        final request = harness.requests.last;
        expect(request.uri, expected.uri, reason: 'status flag $useStatus');
        expect(request.headers, expected.headers,
            reason: 'status flag $useStatus');
      }
      expect(harness.methods, isNot(contains('fetchSecureString')));
      expect(harness.methods, isNot(contains('getAccountMessageSignature')));
    });

    test('a BAD_URL request logs its ARC and warns of each placeholder left',
        () async {
      final logged = <LogEvent>[];
      void listener(OutputEvent event) => logged.add(event.origin);
      Logger.addOutputListener(listener);
      final previousLevel = ApproovService.getLoggingLevel();
      addTearDown(() {
        Logger.removeOutputListener(listener);
        ApproovService.setLoggingLevel(previousLevel);
      });
      ApproovService.setLoggingLevel(ApproovLogLevel.DEBUG);
      ApproovService.setServiceMutator(ApproovServiceMutator.ALWAYS_PROCEED);
      ApproovService.addSubstitutionHeader('X-Api-Key', 'Key ');
      ApproovService.addSubstitutionQueryParam('key');
      harness.secureStrings['key-name'] = {
        'TokenFetchStatus': 'SUCCESS',
        'SecureString': 'real-secret',
      };
      harness.tokenResults['*'] = {
        'TokenFetchStatus': 'BAD_URL',
        'ARC': 'arc-code',
        'RejectionReasons': 'reason-a',
      };
      List<String> messages(Level level) => logged
          .where((event) => event.level == level)
          .map((event) => '${event.message}')
          .toList();

      expect(
          await harness.send('https://api.example.com/path?key=key-name',
              headers: {'X-Api-Key': 'Key key-name'}),
          200);

      final request = harness.requests.single;
      expect(request.uri.queryParameters['key'], 'key-name');
      expect(request.header('X-Api-Key'), 'Key key-name');
      expect(request.header('Approov-Token'), isNull);
      final warnings = messages(Level.warning);
      expect(warnings, hasLength(2));
      expect(warnings.where((line) => line.contains('query parameter key:')),
          hasLength(1));
      expect(warnings.where((line) => line.contains('header X-Api-Key:')),
          hasLength(1));
      expect(
          messages(Level.debug).where((line) =>
              line.contains('BAD_URL') &&
              line.contains('arc-code') &&
              line.contains('reason-a')),
          hasLength(1));
      for (final line in warnings) {
        expect(line, isNot(contains('key-name')));
      }
      for (final event in logged) {
        expect('${event.message}', isNot(contains('real-secret')));
      }

      // a request that is not https still warns of each placeholder left
      harness.tokenResults['*'] = {
        'TokenFetchStatus': 'SUCCESS',
        'Token': 'approov-token',
      };
      logged.clear();

      expect(
          await harness.send('http://api.example.com/path',
              headers: {'X-Api-Key': 'Key key-name'}),
          200);

      expect(harness.requests.last.header('X-Api-Key'), 'Key key-name');
      expect(messages(Level.warning).single, contains('header X-Api-Key:'));
    });

    test('the debug channel log leaves out the user info, query and fragment',
        () async {
      final logged = <String>[];
      void listener(OutputEvent event) => logged.add('${event.origin.message}');
      Logger.addOutputListener(listener);
      final previousLevel = ApproovService.getLoggingLevel();
      addTearDown(() {
        Logger.removeOutputListener(listener);
        ApproovService.setLoggingLevel(previousLevel);
      });
      ApproovService.setLoggingLevel(ApproovLogLevel.DEBUG);

      expect(
          await harness.send(
              'https://user:pass@api.example.com/path?email=a%40b.example#frag'),
          200);

      final channelLines =
          logged.where((line) => line.contains('fetchApproovToken args=')).toList();
      expect(channelLines, isNotEmpty);
      expect(channelLines.first, contains('https://api.example.com/path'));
      for (final line in logged) {
        expect(line, isNot(contains('user:pass')));
        expect(line, isNot(contains('email=')));
        expect(line, isNot(contains('frag')));
      }
    });

    test('CLOSE_FAILURE fails a BAD_URL request to an API domain', () async {
      harness.tokenResults['*'] = {'TokenFetchStatus': 'BAD_URL'};

      final failure = await harness
          .send('http://api.example.com/path')
          .then<Object?>((_) => null, onError: (Object err) => err);

      expect(failure.runtimeType, ApproovException);
      expect((failure as ApproovException).cause, contains('BAD_URL'));
      expect(harness.requests, isEmpty);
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

    test('a request made while initialize leaves bypass mode waits for it',
        () async {
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(_Harness.fgChannel, (call) async {
        if (call.method == 'isApproovEnabled') return false;
        return harness._handleFg(call);
      });
      await ApproovService.initialize('');
      expect(await ApproovService.isApproovProtectionEnabled(), isFalse);

      final client = harness.client();
      final initialization = ApproovService.initialize('config');
      final status =
          await harness.send('https://api.example.com/path', using: client);
      await initialization;
      client.close();

      expect(status, 200);
      expect(harness.requests.single.header('Approov-Token'), 'approov-token');
    });

    test('forced pins do not block a host that is not an API domain',
        () async {
      await ApproovService.initialize('config');
      harness.tokenResults['*'] = {
        'TokenFetchStatus': 'NO_NETWORK',
        'IsForceApplyPins': true,
      };

      expect(await harness.send('https://other.example.org/path'), 200);
      expect(harness.requests.single.header('Approov-Token'), isNull);
    });

    test('forced pins still block an API domain', () async {
      await ApproovService.initialize('config');
      harness.tokenResults['*'] = {
        'TokenFetchStatus': 'NO_NETWORK',
        'IsForceApplyPins': true,
      };

      await expectLater(
          harness.send('https://api.example.com/path'), throwsA(anything));
      expect(harness.requests, isEmpty);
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

    test('a request that is not https gets no Approov header, even on SUCCESS',
        () async {
      await ApproovService.initialize('config');
      ApproovService.addSubstitutionHeader('X-Api-Key', null);
      harness.tokenResults['*'] = {
        'TokenFetchStatus': 'SUCCESS',
        'Token': 'approov-token',
        'TraceID': 'trace-1',
      };
      harness.secureStrings['placeholder'] = {
        'TokenFetchStatus': 'SUCCESS',
        'SecureString': 'real-secret',
      };

      expect(
          await harness.send('http://api.example.com/path',
              headers: {'X-Api-Key': 'placeholder'}),
          200);
      final request = harness.requests.single;
      expect(request.header('Approov-Token'), isNull);
      expect(request.header('Approov-TraceID'), isNull);
      expect(request.header('X-Api-Key'), 'placeholder');
      expect(harness.methods, isNot(contains('fetchSecureString')));
    });

    // makes a connection to api.example.com while it is not an Approov API domain, and sets the next token
    // fetch to bring a configuration that adds the host; the requests carry a header placeholder, the
    // SDK gives a trace ID and message signing is on
    Future<ApproovHttpClient> makeStaleConnection(
        ApproovServiceMutator? mutator) async {
      await ApproovService.initialize('config');
      ApproovService.setServiceMutator(mutator);
      addTearDown(() => ApproovService.setServiceMutator(null));
      ApproovService.addSubstitutionHeader('X-Api-Key', 'Key ');
      ApproovService.enableMessageSigning(defaultFactory: _accountFactory());
      harness.secureStrings['key-name'] = {
        'TokenFetchStatus': 'SUCCESS',
        'SecureString': 'real-secret',
      };
      // the SDK keeps the same configuration epoch until its configuration changes
      harness.pins = {};
      harness.tokenResults['*'] = {
        'TokenFetchStatus': 'NO_NETWORK',
        'ConfigEpoch': 1,
      };
      final client = harness.client();
      addTearDown(client.close);
      expect(await harness.send('https://api.example.com/a', using: client), 200);
      expect(probes(), 0);

      // the next token fetch brings a configuration that adds the host, after the connection of the
      // request was made without pins
      harness.pins = {'api.example.com': <String>[]};
      harness.tokenResults['*'] = {
        'TokenFetchStatus': 'SUCCESS',
        'Token': 'approov-token',
        'TraceID': 'trace-6',
        'IsConfigChanged': true,
        'ConfigEpoch': 2,
      };
      return client;
    }

    const staleHeaders = {'X-Api-Key': 'Key key-name', 'X-App': 'value'};

    // sends a request on the stale connection and returns any failure
    Future<Object?> sendOnStaleConnection(ApproovHttpClient client) {
      return harness
          .send('https://api.example.com/b', headers: staleHeaders, using: client)
          .then<Object?>((_) => null, onError: (Object err) => err);
    }

    // expects the last request to be as the app wrote it, with nothing that the package adds
    void expectSentAsWritten() {
      final request = harness.requests.last;
      expect(request.uri.path, '/b');
      expect(request.header('X-Api-Key'), 'Key key-name');
      expect(request.header('X-App'), 'value');
      expect(request.header('Approov-Token'), isNull);
      expect(request.header('Approov-TraceID'), isNull);
      expect(request.header('Signature'), isNull);
      expect(request.header('Signature-Input'), isNull);
      expect(harness.methods, isNot(contains('fetchSecureString')));
      expect(harness.methods, isNot(contains('getAccountMessageSignature')));
    }

    // expects a retry to get a new connection, which is set up for the pins
    Future<void> expectPinnedRetry(ApproovHttpClient client) async {
      expect(
          await harness.send('https://api.example.com/c',
              headers: staleHeaders, using: client),
          200);
      expect(probes(), 1);
      final request = harness.requests.last;
      expect(request.header('Approov-Token'), 'approov-token');
      expect(request.header('X-Api-Key'), 'Key real-secret');
      expect(request.header('Signature'), isNotNull);
    }

    test('a request on a connection made before its host had pins is not sent',
        () async {
      final client = await makeStaleConnection(null);

      final failure = await sendOnStaleConnection(client);

      expect(failure, isA<ApproovNetworkException>());
      expect(harness.requests.length, 1, reason: 'the request is not sent');
      await expectPinnedRetry(client);
    });

    test('ALWAYS_PROCEED sends a request on a connection made before its host '
        'had pins as the app wrote it', () async {
      final client = await makeStaleConnection(
          ApproovServiceMutator.ALWAYS_PROCEED);
      final warnings = <String>[];
      void listener(OutputEvent event) {
        if (event.origin.level == Level.warning) {
          warnings.add('${event.origin.message}');
        }
      }

      Logger.addOutputListener(listener);
      final failure = await sendOnStaleConnection(client);
      Logger.removeOutputListener(listener);

      expect(failure, isNull);
      expect(harness.requests.length, 2);
      expectSentAsWritten();
      expect(warnings, hasLength(2));
      expect(
          warnings.where((line) =>
              line.contains('api.example.com') && line.contains('pins')),
          hasLength(1));
      expect(warnings.where((line) => line.contains('header X-Api-Key:')),
          hasLength(1));
      for (final line in warnings) {
        expect(line, isNot(contains('key-name')));
        expect(line, isNot(contains('real-secret')));
      }
      await expectPinnedRetry(client);
    });

    test('a custom mutator decides a request on a connection made before its '
        'host had pins as BAD_URL', () async {
      for (final abort in [false, true]) {
        final mutator = _BadUrlDecisionMutator(abort: abort);
        final client = await makeStaleConnection(mutator);
        harness.requests.clear();
        mutator.seen.clear();

        final failure = await sendOnStaleConnection(client);

        final asked = mutator.seen
            .map((result) => result.tokenFetchStatus.name)
            .toList();
        expect(asked, ['SUCCESS', 'BAD_URL'], reason: 'abort $abort');
        expect(mutator.seen.last.token, '', reason: 'abort $abort');
        if (abort) {
          expect(failure.runtimeType, ApproovException);
          expect(((failure as ApproovException).error as ApproovException).cause,
              'app abort');
          expect(harness.requests, isEmpty, reason: 'the request is not sent');
        } else {
          expect(failure, isNull);
          expect(harness.requests.length, 1);
          expectSentAsWritten();
        }
        ApproovService.resetInitStateForTesting();
        harness.calls.clear();
      }
    });

    test('a substituted query is never sent on a connection made before its '
        'host had pins', () async {
      for (final mutator in [
        ApproovServiceMutator.CLOSE_FAILURE,
        ApproovServiceMutator.ALWAYS_PROCEED,
        _BadUrlDecisionMutator(abort: false),
      ]) {
        final client = await makeStaleConnection(mutator);
        ApproovService.addSubstitutionQueryParam('key');
        harness.requests.clear();
        // the fetch that classifies the query comes before the configuration change
        harness.queuedTokenResults.add({
          'TokenFetchStatus': 'SUCCESS',
          'Token': 'approov-token',
          'ConfigEpoch': 1,
        });

        final failure = await harness
            .send('https://api.example.com/q?key=key-name', using: client)
            .then<Object?>((_) => null, onError: (Object err) => err);

        expect(harness.methods, contains('fetchSecureString'),
            reason: 'the query is substituted before the request is opened');
        expect(failure, isA<ApproovNetworkException>(), reason: '$mutator');
        expect(harness.requests, isEmpty, reason: '$mutator');
        ApproovService.resetInitStateForTesting();
        harness.calls.clear();
      }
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

    test('the pinning setup fetch uses the URL the app wrote, not the secret',
        () async {
      await ApproovService.initialize('config');
      ApproovService.addSubstitutionQueryParam('key');
      harness.secureStrings['placeholder'] = {
        'TokenFetchStatus': 'SUCCESS',
        'SecureString': 'real-secret',
      };

      expect(await harness.send('https://api.example.com/path?key=placeholder'),
          200);

      expect(harness.requests.single.uri.query, 'key=real-secret');
      expect(probes(), 1);
      expect(harness.fetchedURLs, isNotEmpty);
      expect(harness.fetchedURLs, everyElement(isNot(contains('real-secret'))));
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

    test('a WebSocket upgrade is protected like any request, on a pinned connection',
        () async {
      await ApproovService.initialize('config');
      ApproovService.addSubstitutionHeader('X-Api-Key', null);
      ApproovService.addSubstitutionQueryParam('key');
      harness.secureStrings['placeholder'] = {
        'TokenFetchStatus': 'SUCCESS',
        'SecureString': 'real-secret',
      };
      final client = harness.client();
      addTearDown(client.close);

      // the local server answers 200, so the upgrade itself fails after the request is sent
      await WebSocket.connect('wss://api.example.com/ws?key=placeholder',
          headers: {'X-Api-Key': 'placeholder'},
          customClient: client).then<Object?>((_) => null,
          onError: (Object err) => err);

      final request = harness.requests.single;
      expect(request.header('Upgrade'), 'websocket');
      expect(request.header('Approov-Token'), 'approov-token');
      expect(request.header('X-Api-Key'), 'real-secret');
      expect(request.uri.query, 'key=real-secret');
      expect(harness.methods, contains('fetchHostCertificates'),
          reason: 'the connection is pinned');
      expect(harness.argumentsOf('fetchHostCertificates').single['url'],
          'https://api.example.com/',
          reason: 'a wss URL with no port is probed on port 443');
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
      ApproovService.addSubstitutionHeader('X-Api-Key', null);
      // a secure string that is not a valid header value cannot be set
      harness.secureStrings['placeholder'] = {
        'TokenFetchStatus': 'SUCCESS',
        'SecureString': 'bad\nvalue',
      };

      final failure = await harness.send('https://api.example.com/path',
          headers: {
            'X-Api-Key': 'placeholder'
          }).then<Object?>((_) => null, onError: (Object err) => err);

      expect(failure.runtimeType, ApproovException);
      expect((failure as ApproovException).error, isNotNull);
      expect(harness.requests, isEmpty);
    });

    test('the last value of a binding header binds the token', () async {
      await ApproovService.initialize('config');
      ApproovService.setBindingHeader('X-Bind');

      expect(
          await harness.send('https://api.example.com/path', headers: {
            'X-Bind': ['one', 'two']
          }),
          200);
      expect(harness.fetchBindings.values.single, 'two');
    });
  });

  group('redirects', () {
    setUp(() async {
      await ApproovService.initialize('config');
    });

    test('each hop fetches its own token for its target URL', () async {
      harness.tokenResults['https://api.example.com/start'] = {
        'TokenFetchStatus': 'SUCCESS',
        'Token': 'token-1',
        'TraceID': 'trace-1',
      };
      harness.tokenResults['https://api.example.com/end'] = {
        'TokenFetchStatus': 'SUCCESS',
        'Token': 'token-2',
        'TraceID': 'trace-2',
      };
      ApproovService.enableMessageSigning(defaultFactory: _accountFactory());
      harness.redirects['api.example.com/start'] =
          (302, 'https://api.example.com/end');

      final response = await harness.fetch('https://api.example.com/start');

      expect(response.statusCode, 200);
      expect(harness.fetchedURLs, contains('https://api.example.com/end'));
      final hop = harness.requests[1];
      expect(hop.uri.path, '/end');
      expect(hop.headers['approov-token'], ['token-2']);
      expect(hop.headers['approov-traceid'], ['trace-2']);
      expect(hop.headers['signature'], hasLength(1));
      expect(hop.headers['signature-input'], hasLength(1));
    });

    test('a hop to a host not added to Approov gets no Approov header',
        () async {
      harness.tokenResults['https://other.example.com/end'] = {
        'TokenFetchStatus': 'UNKNOWN_URL',
      };
      ApproovService.enableMessageSigning(defaultFactory: _accountFactory());
      harness.redirects['api.example.com/start'] =
          (307, 'https://other.example.com/end');

      expect(await harness.send('https://api.example.com/start'), 200);

      final first = harness.requests[0];
      expect(first.header('Approov-Token'), 'approov-token');
      expect(first.header('Signature'), isNotNull);
      final hop = harness.requests[1];
      expect(hop.host, 'other.example.com');
      expect(hop.header('Approov-Token'), isNull);
      expect(hop.header('Approov-TraceID'), isNull);
      expect(hop.header('Signature'), isNull);
      expect(hop.header('Signature-Input'), isNull);
    });

    test('credentials are kept on the same host and dropped on another',
        () async {
      harness.tokenResults['https://other.example.com/end'] = {
        'TokenFetchStatus': 'UNKNOWN_URL',
      };
      harness.redirects['api.example.com/dir/start'] = (301, 'next');
      harness.redirects['api.example.com/dir/next'] =
          (302, 'https://other.example.com/end');

      final response = await harness.fetch('https://api.example.com/dir/start',
          headers: {
            'Authorization': 'Bearer user',
            'Cookie': 'session=1',
            'X-Custom': 'kept',
          });

      expect(response.statusCode, 200);
      expect(harness.requests, hasLength(3));
      final sameHost = harness.requests[1];
      expect(sameHost.uri.path, '/dir/next');
      expect(sameHost.header('Authorization'), 'Bearer user');
      expect(sameHost.header('Cookie'), 'session=1');
      final otherHost = harness.requests[2];
      expect(otherHost.header('Authorization'), isNull);
      expect(otherHost.header('Cookie'), isNull);
      expect(otherHost.header('X-Custom'), 'kept');

      // the hops followed are listed with the location the server wrote
      final redirects = response.redirects
          .map((info) => [info.statusCode, info.method, '${info.location}'])
          .toList();
      expect(redirects, [
        [301, 'GET', 'next'],
        [302, 'GET', 'https://other.example.com/end'],
      ]);
    });

    test('a secure string header is substituted again for a protected target',
        () async {
      ApproovService.addSubstitutionHeader('X-Api-Key', 'Key ');
      harness.secureStrings['placeholder'] = {
        'TokenFetchStatus': 'SUCCESS',
        'SecureString': 'real-secret',
      };
      harness.redirects['api.example.com/start'] = (302, '/end');

      expect(
          await harness.send('https://api.example.com/start',
              headers: {'X-Api-Key': 'Key placeholder'}),
          200);

      expect(harness.requests[0].header('X-Api-Key'), 'Key real-secret');
      expect(harness.requests[1].header('X-Api-Key'), 'Key real-secret');
      expect(harness.methods.where((method) => method == 'fetchSecureString'),
          hasLength(2));
    });

    test('a secure string header placeholder is restored for an unknown target',
        () async {
      ApproovService.addSubstitutionHeader('X-Api-Key', 'Key ');
      harness.secureStrings['placeholder'] = {
        'TokenFetchStatus': 'SUCCESS',
        'SecureString': 'real-secret',
      };
      harness.tokenResults['https://other.example.com/end'] = {
        'TokenFetchStatus': 'UNKNOWN_URL',
      };
      harness.redirects['api.example.com/start'] =
          (302, 'https://other.example.com/end');

      expect(
          await harness.send('https://api.example.com/start',
              headers: {'X-Api-Key': 'Key placeholder'}),
          200);

      expect(harness.requests[0].header('X-Api-Key'), 'Key real-secret');
      expect(harness.requests[1].header('X-Api-Key'), 'Key placeholder');
    });

    test('a 303 to a POST is followed with a GET and no body', () async {
      harness.redirects['api.example.com/start'] = (303, '/end');

      final response = await harness.fetch('https://api.example.com/start',
          method: 'POST', configure: (request) => request.write('body'));

      expect(response.statusCode, 200);
      expect(harness.requests[0].method, 'POST');
      expect(harness.requests[1].method, 'GET');
      expect(harness.requests[1].header('Content-Length'), isNull);
      expect(response.redirects.single.method, 'GET');
    });

    test('a 302 to a POST is returned unchanged', () async {
      harness.redirects['api.example.com/start'] = (302, '/end');

      expect(
          await harness.send('https://api.example.com/start', method: 'POST'),
          302);
      expect(harness.requests, hasLength(1));
    });

    test('maxRedirects limits the hops followed', () async {
      harness.redirects['api.example.com/start'] = (302, '/a');
      harness.redirects['api.example.com/a'] = (302, '/b');

      final failure = await harness
          .fetch('https://api.example.com/start',
              configure: (request) => request.maxRedirects = 1)
          .then<Object?>((_) => null, onError: (Object err) => err);

      expect(failure, isA<RedirectException>());
      final exception = failure as RedirectException;
      expect(exception.message, 'Redirect limit exceeded');
      expect(exception.redirects, hasLength(1));
      expect(harness.requests, hasLength(2));
    });

    test('a redirect is returned unchanged when followRedirects is false',
        () async {
      harness.redirects['api.example.com/start'] = (302, '/end');

      final response = await harness.fetch('https://api.example.com/start',
          configure: (request) => request.followRedirects = false);

      expect(response.statusCode, 302);
      expect(response.headers.value(HttpHeaders.locationHeader), '/end');
      expect(response.isRedirect, isTrue);
      expect(response.redirects, isEmpty);
      expect(harness.requests, hasLength(1));
    });

    test('a relative location is resolved against the URL the app wrote',
        () async {
      ApproovService.addSubstitutionQueryParam('key');
      harness.secureStrings['placeholder'] = {
        'TokenFetchStatus': 'SUCCESS',
        'SecureString': 'real-secret',
      };
      harness.redirects['api.example.com/start?key=real-secret'] =
          (302, '#done');

      expect(await harness.send('https://api.example.com/start?key=placeholder'),
          200);

      expect(harness.requests[0].uri.query, 'key=real-secret');
      expect(harness.requests[1].uri.query, 'key=placeholder');
    });

    test('a query parameter of the target is not substituted', () async {
      ApproovService.addSubstitutionQueryParam('key');
      harness.secureStrings['placeholder'] = {
        'TokenFetchStatus': 'SUCCESS',
        'SecureString': 'real-secret',
      };
      harness.redirects['api.example.com/start'] =
          (302, 'https://api.example.com/end?key=placeholder');

      expect(await harness.send('https://api.example.com/start'), 200);

      expect(harness.requests[1].uri.query, 'key=placeholder');
      expect(harness.methods, isNot(contains('fetchSecureString')));
    });

    test('a target that cannot be pinned fails the request', () async {
      harness.pins = {
        'api.example.com': <String>[],
        'api2.example.com': <String>[],
      };
      harness.unprobedHosts.add('api2.example.com');
      harness.redirects['api.example.com/start'] =
          (302, 'https://api2.example.com/end');

      // the client that makes no connection is created with the ApproovHttpClient, so it is kept off the
      // network here
      final client = HttpOverrides.runWithHttpOverrides(
          () => harness.client(), _NoNetworkOverrides());
      addTearDown(client.close);
      final failure = await harness
          .send('https://api.example.com/start', using: client)
          .then<Object?>((_) => null, onError: (Object err) => err);

      expect(failure, isA<SocketException>());
      expect(harness.requests, hasLength(1));
      expect(harness.argumentsOf('fetchHostCertificates').map((args) => args['url']),
          contains('https://api2.example.com/'));
    });

    test('a hop uses the service mutator the request was opened with',
        () async {
      final opened = _RecordingMutator();
      final later = _RecordingMutator();
      ApproovService.setServiceMutator(opened);
      harness.redirects['api.example.com/start'] = (302, '/end');

      expect(
          (await harness.fetch('https://api.example.com/start',
                  configure: (_) => ApproovService.setServiceMutator(later)))
              .statusCode,
          200);

      expect(opened.seen.map((uri) => uri.path), ['/start', '/end']);
      expect(later.seen, isEmpty);
    });

    test('a failure while a hop is processed fails the request', () async {
      ApproovService.setServiceMutator(_RecordingMutator(abortPath: '/end'));
      harness.redirects['api.example.com/start'] = (302, '/end');

      final failure = await harness
          .send('https://api.example.com/start')
          .then<Object?>((_) => null, onError: (Object err) => err);

      expect(failure, isA<ApproovException>());
      expect((failure as ApproovException).error, isA<StateError>());
      expect(harness.requests, hasLength(1));
    });

    test('ApproovClient follows a redirect with a token for the target',
        () async {
      // https, so that the request is protected: ApproovClient is IOClient(ApproovHttpClient()), and
      // the harness client sends its https requests to the local server
      final base = 'https://127.0.0.1:${harness.port}';
      harness.tokenResults['$base/start'] = {
        'TokenFetchStatus': 'SUCCESS',
        'Token': 'token-1',
      };
      harness.tokenResults['$base/end'] = {
        'TokenFetchStatus': 'SUCCESS',
        'Token': 'token-2',
      };
      harness.redirects['127.0.0.1/start'] = (302, '/end');
      final client = httpio.IOClient(harness.client());
      addTearDown(client.close);

      final response = await client.get(Uri.parse('$base/start'));

      expect(response.statusCode, 200);
      expect(harness.requests[0].headers['approov-token'], ['token-1']);
      expect(harness.requests[1].headers['approov-token'], ['token-2']);
      expect(harness.fetchedURLs, contains('$base/end'));
    });

    test('ApproovClient returns a redirect when followRedirects is false',
        () async {
      final base = 'http://127.0.0.1:${harness.port}';
      harness.redirects['127.0.0.1/start'] = (302, '/end');
      final client = ApproovClient();
      addTearDown(client.close);

      final request = http.Request('GET', Uri.parse('$base/start'))
        ..followRedirects = false;
      final response = await client.send(request);
      await response.stream.drain<void>();

      expect(response.statusCode, 302);
      expect(harness.requests, hasLength(1));
    });
  });
}

// a factory that signs the method with the account key
SignatureParametersFactory _accountFactory() {
  return SignatureParametersFactory()
      .setBaseParameters(SignatureParameters()..addComponentIdentifier('@method'))
      .setUseAccountMessageSigning();
}
