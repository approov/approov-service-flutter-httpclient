import 'dart:convert';
import 'dart:io';

import 'package:approov_service_flutter_httpclient/approov_service_flutter_httpclient.dart';
import 'package:approov_service_flutter_httpclient/src/structured_fields.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:logger/logger.dart';

import 'support/loopback_client.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const MethodChannel fgChannel =
      MethodChannel('approov_service_flutter_httpclient_fg');
  const MethodChannel bgChannel =
      MethodChannel('approov_service_flutter_httpclient_bg');

  // the methods called on the foreground channel, in order
  late List<String> calls;

  // the handler for any foreground method that the default handler does not answer
  late Future<dynamic> Function(MethodCall call) nativeMethods;

  // the token returned by every token fetch
  late String fetchedToken;

  // the log events captured during the test
  late List<LogEvent> logs;

  void logListener(LogEvent event) => logs.add(event);

  setUp(() {
    ApproovService.resetInitStateForTesting();
    ApproovService.resetMissingSignatureLogsForTesting();
    calls = <String>[];
    logs = <LogEvent>[];
    fetchedToken = 'approov-token';
    nativeMethods = (MethodCall call) async => null;
    Logger.addLogListener(logListener);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(fgChannel, (MethodCall call) async {
      calls.add(call.method);
      if (call.method == 'fetchApproovToken') {
        final args = call.arguments as Map;
        await TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .handlePlatformMessage(
          fgChannel.name,
          fgChannel.codec.encodeMethodCall(MethodCall('response', {
            'TransactionID': args['transactionID'],
            'TokenFetchStatus': 'SUCCESS',
            'Token': fetchedToken,
            'ARC': '',
            'RejectionReasons': '',
            'IsConfigChanged': false,
            'IsForceApplyPins': false,
            'MeasurementConfig': Uint8List(0),
            'LoggableToken': 'loggable-token',
            'TraceID': 'trace-id',
            'ConfigEpoch': 0,
          })),
          null,
        );
        return null;
      }
      return nativeMethods(call);
    });
    // the pins name no API domain, so that a loopback server is neither probed nor pinned
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(bgChannel, (MethodCall call) async =>
            (call.method == 'getPins') ? <String, dynamic>{} : null);
  });

  tearDown(() {
    Logger.removeLogListener(logListener);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(fgChannel, null);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(bgChannel, null);
  });

  // gets the messages logged at the given level that contain the given text
  List<String> logged(Level level, String text) => logs
      .where((event) => event.level == level)
      .map((event) => event.message.toString())
      .where((message) => message.contains(text))
      .toList();

  // sends a GET request through ApproovClient to a loopback server and returns the headers the server
  // received
  Future<Map<String, List<String>>> send({String host = '127.0.0.1'}) async {
    final observed = <String, List<String>>{};
    final server = await HttpServer.bind(host, 0);
    final subscription = server.listen((request) async {
      request.headers.forEach((name, values) => observed[name] = values);
      request.response.statusCode = 200;
      await request.response.close();
    });
    addTearDown(() async {
      await subscription.cancel();
      await server.close(force: true);
    });
    final previousOverrides = HttpOverrides.current;
    HttpOverrides.global = null;
    addTearDown(() => HttpOverrides.global = previousOverrides);
    final client = loopbackClient(server);
    addTearDown(client.close);
    final response =
        await client.get(Uri.parse('https://$host:${server.port}/signed'));
    expect(response.statusCode, 200);
    return observed;
  }

  // initializes the service layer with pinning switched off, so that loopback requests can be sent
  Future<void> initialize() async {
    await ApproovService.initialize('test-config');
    ApproovService.setServiceMutator(_NoPinningMutator());
  }

  group('getServerAdjustedCurrentTimeMS', () {
    test('throws before initialize, as fetchToken does', () async {
      final failure = await ApproovService.getServerAdjustedCurrentTimeMS()
          .then<Object?>((_) => null, onError: (Object err) => err);
      expect(failure.runtimeType, ApproovException);
      expect((failure as ApproovException).cause,
          'ApproovService has not been initialized');
      expect(calls, isNot(contains('getServerAdjustedCurrentTimeMS')));
    });

    test('throws in bypass mode, as fetchToken does', () async {
      await ApproovService.initialize('');
      final failure = await ApproovService.getServerAdjustedCurrentTimeMS()
          .then<Object?>((_) => null, onError: (Object err) => err);
      expect(failure.runtimeType, ApproovException);
      expect((failure as ApproovException).cause, 'Approov is not enabled');
      expect(calls, isNot(contains('getServerAdjustedCurrentTimeMS')));
    });

    test('returns the time from the SDK', () async {
      nativeMethods = (MethodCall call) async =>
          (call.method == 'getServerAdjustedCurrentTimeMS')
              ? 1700000000123
              : null;
      await ApproovService.initialize('test-config');
      expect(
          await ApproovService.getServerAdjustedCurrentTimeMS(), 1700000000123);
      expect(calls, contains('getServerAdjustedCurrentTimeMS'));
    });

    final failures = <String, Future<dynamic> Function()>{
      'null': () async => null,
      'zero': () async => 0,
      'negative': () async => -5,
      'PlatformException': () async =>
          throw PlatformException(code: 'Approov.time', message: 'failed'),
      'MissingPluginException': () async =>
          throw MissingPluginException('getServerAdjustedCurrentTimeMS'),
    };
    failures.forEach((name, result) {
      test('falls back to the device time with a warning once for $name',
          () async {
        nativeMethods = (MethodCall call) async =>
            (call.method == 'getServerAdjustedCurrentTimeMS')
                ? await result()
                : null;
        await ApproovService.initialize('test-config');
        final before = DateTime.now().millisecondsSinceEpoch;
        final first = await ApproovService.getServerAdjustedCurrentTimeMS();
        final second = await ApproovService.getServerAdjustedCurrentTimeMS();
        expect(first, greaterThanOrEqualTo(before));
        expect(second, greaterThanOrEqualTo(first));
        expect(logged(Level.warning, 'getServerAdjustedCurrentTimeMS'),
            hasLength(1));
      });
    });
  });

  group('install signature DER decoding', () {
    // r and s values whose first byte has the high bit clear or set
    final low = List<int>.generate(32, (i) => i + 1);
    final lowS = List<int>.generate(32, (i) => i + 0x21);
    final high = List<int>.generate(32, (i) => 0x80 + i);
    final highS = List<int>.generate(32, (i) => 0xc0 + i);

    // gets the install signature that the service layer produces from the given DER encoding
    Future<String> decode(List<int> der) async {
      nativeMethods = (MethodCall call) async =>
          (call.method == 'getInstallMessageSignature')
              ? base64Encode(der)
              : null;
      await ApproovService.initialize('test-config');
      return ApproovService.getInstallMessageSignature('message');
    }

    final canonical = <String, List<List<int>>>{
      'r and s of 32 bytes': [
        [0x30, 0x44, 0x02, 0x20, ...low, 0x02, 0x20, ...lowS],
        [...low, ...lowS]
      ],
      'r and s of 33 bytes with a leading zero': [
        [0x30, 0x46, 0x02, 0x21, 0x00, ...high, 0x02, 0x21, 0x00, ...highS],
        [...high, ...highS]
      ],
      'a short r': [
        [0x30, 0x43, 0x02, 0x1f, ...low.sublist(1), 0x02, 0x20, ...lowS],
        [0x00, ...low.sublist(1), ...lowS]
      ],
    };
    canonical.forEach((name, vector) {
      test('accepts the canonical encoding of $name', () async {
        expect(await decode(vector[0]), base64Encode(vector[1]));
      });
    });

    final longFormLength = [0x30, 0x81, 0x44, 0x02, 0x20, ...low, 0x02, 0x20];
    final nonMinimalLength = [0x30, 0x45, 0x02, 0x81, 0x20, ...low, 0x02, 0x20];
    final trailingOutside = [0x30, 0x44, 0x02, 0x20, ...low, 0x02, 0x20];
    final trailingInside = [0x30, 0x45, 0x02, 0x20, ...low, 0x02, 0x20];
    final leadingZero = [0x30, 0x45, 0x02, 0x21, 0x00, ...low, 0x02, 0x20];
    final negative = [0x30, 0x44, 0x02, 0x20, ...high, 0x02, 0x20];
    final zeroLength = [0x30, 0x24, 0x02, 0x00, 0x02, 0x20];
    final longer = [0x30, 0x47, 0x02, 0x22, 0x00, 0x01, ...high, 0x02, 0x21];
    final largerValue = [0x30, 0x45, 0x02, 0x21, 0x01, ...low, 0x02, 0x20];
    final malformed = <String, List<int>>{
      'a long-form sequence length': [...longFormLength, ...lowS],
      'a non-minimal integer length': [...nonMinimalLength, ...lowS],
      'trailing bytes after the sequence': [...trailingOutside, ...lowS, 0x00],
      'trailing bytes inside the sequence': [...trailingInside, ...lowS, 0x00],
      'a non-minimal leading zero': [...leadingZero, ...lowS],
      'a negative integer': [...negative, ...lowS],
      'a zero-length integer': [...zeroLength, ...lowS],
      'an integer of 34 bytes': [...longer, 0x00, ...highS],
      'an integer value of 33 bytes': [...largerValue, ...lowS],
    };
    malformed.forEach((name, der) {
      test('rejects $name', () async {
        await expectLater(decode(der), throwsA(isA<ApproovException>()));
      });
    });
  });

  group('signed components', () {
    // gets the value of a derived component for a URI
    String? component(String uri, String name) {
      return _context(Uri.parse(uri)).getComponentValue(SfItem.string(name));
    }

    test('@target-uri leaves out the fragment', () {
      expect(component('https://api.example.com/a?b=1#part', '@target-uri'),
          'https://api.example.com/a?b=1');
    });

    test('@target-uri leaves out an explicit default port', () {
      expect(component('https://api.example.com:443/a', '@target-uri'),
          'https://api.example.com/a');
      expect(component('http://api.example.com:80/a', '@target-uri'),
          'http://api.example.com/a');
      expect(component('https://api.example.com:8443/a', '@target-uri'),
          'https://api.example.com:8443/a');
    });

    test('@authority brackets an IPv6 address', () {
      expect(component('https://[::1]:8443/a', '@authority'), '[::1]:8443');
      expect(
          component('https://[2001:db8::1]/a', '@authority'), '[2001:db8::1]');
      expect(component('https://api.example.com:443/a', '@authority'),
          'api.example.com');
    });

    test('@query includes the leading question mark', () {
      expect(
          component('https://api.example.com/a?b=1&c=2', '@query'), '?b=1&c=2');
      expect(component('https://api.example.com/a', '@query'), '?');
    });

    test('host factories are matched without regard to case', () {
      final factory = _accountFactory();
      final signing = ApproovMessageSigning()
        ..putHostFactory('API.Example.COM', factory);
      final uri = Uri.parse('https://api.example.com/a');
      expect(signing.buildParametersFor(uri, _context(uri)), isNotNull);
    });
  });

  group('algorithms', () {
    test('a bare factory signs with the account signature only', () {
      expect(SignatureParametersFactory().getAlgs(), ['hmac-sha256']);
    });

    test('the default factory signs with the install signature only', () {
      expect(SignatureParametersFactory.generateDefaultFactory().getAlgs(),
          ['ecdsa-p256-sha256']);
    });

    test('the algorithm setters select the signatures', () {
      final factory = SignatureParametersFactory();
      expect(factory.setUseInstallMessageSigning().getAlgs(),
          ['ecdsa-p256-sha256']);
      expect(factory.setUseAccountMessageSigning().getAlgs(), ['hmac-sha256']);
      expect(factory.setUseInstallAndAccountMessageSigning().getAlgs(),
          ['ecdsa-p256-sha256', 'hmac-sha256']);
    });

    test('a factory with both signatures leaves the algorithm unset', () {
      final params = _accountFactory()
          .setUseInstallAndAccountMessageSigning()
          .build(_context(Uri.parse('https://api.example.com/a')));
      expect(params.algorithmIdentifier, isNull);
    });
  });

  group('install and account signatures', () {
    // the raw install signature and its canonical DER encoding
    final installRaw = List<int>.generate(64, (i) => i + 1);
    final installDer = [
      0x30, 0x44, 0x02, 0x20, ...installRaw.sublist(0, 32), //
      0x02, 0x20, ...installRaw.sublist(32),
    ];
    final accountRaw = utf8.encode('account-signature');

    // the signature bases passed to the SDK, by method
    late Map<String, String> bases;

    // answers the signing methods, failing those named
    void answerSigning({Set<String> failing = const {}}) {
      bases = <String, String>{};
      nativeMethods = (MethodCall call) async {
        if (call.method.endsWith('MessageSignature')) {
          bases[call.method] = (call.arguments as Map)['message'] as String;
          if (failing.contains(call.method)) {
            throw PlatformException(code: 'Approov.sign', message: 'no key');
          }
        }
        switch (call.method) {
          case 'getInstallMessageSignature':
            return base64Encode(installDer);
          case 'getAccountMessageSignature':
            return base64Encode(accountRaw);
        }
        return null;
      };
    }

    test('both signatures are members of the same headers', () async {
      answerSigning();
      await initialize();
      ApproovService.enableMessageSigning(
          defaultFactory:
              _accountFactory().setUseInstallAndAccountMessageSigning());
      final headers = await send();
      expect(headers['signature'], [
        'install=:${base64Encode(installRaw)}:, '
            'account=:${base64Encode(accountRaw)}:'
      ]);
      expect(headers['signature-input'], [
        'install=("@method");alg="ecdsa-p256-sha256", '
            'account=("@method");alg="hmac-sha256"'
      ]);
      expect(bases['getInstallMessageSignature'],
          endsWith('("@method");alg="ecdsa-p256-sha256"'));
      expect(bases['getAccountMessageSignature'],
          endsWith('("@method");alg="hmac-sha256"'));
    });

    test('a missing install signature leaves out only its member', () async {
      answerSigning(failing: {'getInstallMessageSignature'});
      await initialize();
      ApproovService.enableMessageSigning(
          defaultFactory:
              _accountFactory().setUseInstallAndAccountMessageSigning());
      final headers = await send();
      expect(headers['signature'], ['account=:${base64Encode(accountRaw)}:']);
      expect(headers['signature-input'],
          ['account=("@method");alg="hmac-sha256"']);
    });

    test('a missing account signature leaves out only its member', () async {
      answerSigning(failing: {'getAccountMessageSignature'});
      await initialize();
      ApproovService.enableMessageSigning(
          defaultFactory:
              _accountFactory().setUseInstallAndAccountMessageSigning());
      final headers = await send();
      expect(headers['signature'], ['install=:${base64Encode(installRaw)}:']);
    });

    test('a malformed install signature leaves out only its member', () async {
      answerSigning();
      final signing = nativeMethods;
      nativeMethods = (MethodCall call) async =>
          (call.method == 'getInstallMessageSignature')
              ? base64Encode([...installDer, 0x00])
              : await signing(call);
      await initialize();
      ApproovService.enableMessageSigning(
          defaultFactory:
              _accountFactory().setUseInstallAndAccountMessageSigning());
      final headers = await send();
      expect(headers['signature'], ['account=:${base64Encode(accountRaw)}:']);
    });

    test('the request is sent unsigned if no signature is produced', () async {
      answerSigning(failing: {
        'getInstallMessageSignature',
        'getAccountMessageSignature'
      });
      await initialize();
      ApproovService.enableMessageSigning(
          defaultFactory:
              _accountFactory().setUseInstallAndAccountMessageSigning());
      final headers = await send();
      expect(headers['signature'], isNull);
      expect(headers['signature-input'], isNull);
      expect(headers['approov-token'], ['approov-token']);
    });

    test('parameters with no algorithm use the factory algorithms', () async {
      answerSigning();
      await initialize();
      ApproovService.enableMessageSigning(
          defaultFactory: _NoAlgFactory(const ['ecdsa-p256-sha256']));
      final headers = await send();
      expect(headers['signature'], ['install=:${base64Encode(installRaw)}:']);
    });

    test('an empty algorithm list sends the request unsigned', () async {
      answerSigning();
      await initialize();
      ApproovService.enableMessageSigning(
          defaultFactory: _NoAlgFactory(const []));
      final headers = await send();
      expect(headers['signature'], isNull);
      expect(bases, isEmpty);
    });

    test('an unsupported factory algorithm aborts the request', () async {
      answerSigning();
      await initialize();
      ApproovService.enableMessageSigning(
          defaultFactory: _NoAlgFactory(const ['rsa-pss-sha512']));
      await expectLater(send(), throwsA(isA<ApproovException>()));
    });

    test('an algorithm set in the base parameters is kept', () async {
      answerSigning();
      await initialize();
      ApproovService.enableMessageSigning(
          defaultFactory: SignatureParametersFactory.generateDefaultFactory(
              overrideBase: SignatureParameters()
                ..addComponentIdentifier('@method')
                ..setAlg('rsa-pss-sha512')));
      await expectLater(
          send(),
          throwsA(isA<ApproovException>().having((e) => e.error, 'error',
              isA<UnsupportedSignatureAlgorithmException>())));
    });

    test('a signer mutator fails an unsupported algorithm with the original error', () async {
      answerSigning();
      await initialize();
      ApproovService.setServiceMutator(ApproovDefaultMessageSigning()
          .setDefaultFactory(SignatureParametersFactory.generateDefaultFactory(
              overrideBase: SignatureParameters()
                ..addComponentIdentifier('@method')
                ..setAlg('rsa-pss-sha512'))));
      await expectLater(
          send(),
          throwsA(isA<ApproovException>().having((e) => e.error, 'error',
              isA<UnsupportedSignatureAlgorithmException>())));
    });

    test('the debug digest has a member per signature', () async {
      answerSigning();
      await initialize();
      ApproovService.enableMessageSigning(
          defaultFactory: _accountFactory()
              .setUseInstallAndAccountMessageSigning()
              .setDebugMode(true));
      final headers = await send();
      final install = sha256
          .convert(utf8.encode(bases['getInstallMessageSignature']!))
          .bytes;
      final account = sha256
          .convert(utf8.encode(bases['getAccountMessageSignature']!))
          .bytes;
      expect(headers['signature-base-digest'], [
        'install=:${base64Encode(install)}:, '
            'account=:${base64Encode(account)}:'
      ]);
    });

    test('the trace ID header is signed only if the factory adds it', () async {
      answerSigning();
      await initialize();
      ApproovService.enableMessageSigning(
          defaultFactory: _accountFactory().setAddApproovTraceIDHeader(true));
      var headers = await send();
      expect(headers['signature-input'],
          ['account=("@method" "approov-traceid");alg="hmac-sha256"']);

      ApproovService.enableMessageSigning(defaultFactory: _accountFactory());
      headers = await send();
      expect(headers['signature-input'],
          ['account=("@method");alg="hmac-sha256"']);
    });

    test('the default factory does not sign the trace ID header', () async {
      answerSigning();
      await initialize();
      ApproovService.enableMessageSigning();
      final headers = await send();
      expect(headers['signature-input']!.single,
          isNot(contains('approov-traceid')));
      expect(headers['signature-input']!.single, contains('"approov-token"'));
    });
  });

  group('missing signature logs', () {
    // answers the signing methods, failing those named
    void answerSigning(Set<String> failing) {
      nativeMethods = (MethodCall call) async {
        if (failing.contains(call.method)) {
          throw PlatformException(code: 'Approov.sign', message: 'no key');
        }
        if (call.method == 'getAccountMessageSignature') {
          return base64Encode(utf8.encode('account-signature'));
        }
        return null;
      };
    }

    // signs two requests with the install and account signatures
    Future<void> sendTwice() async {
      await initialize();
      ApproovService.setLoggingLevel(ApproovLogLevel.TRACE);
      addTearDown(
          () => ApproovService.setLoggingLevel(ApproovLogLevel.WARNING));
      ApproovService.enableMessageSigning(
          defaultFactory:
              _accountFactory().setUseInstallAndAccountMessageSigning());
      await send();
      await send();
    }

    test('a missing signature is a warning once per process', () async {
      answerSigning({'getInstallMessageSignature'});
      await sendTwice();
      const line = 'Message signing: install signature unavailable: '
          'PlatformException(Approov.sign, no key, null, null), signed without it';
      expect(logged(Level.warning, line), hasLength(1));
      expect(logged(Level.debug, line), hasLength(1));
      expect(logged(Level.error, 'Message signing'), isEmpty);
    });

    test('an unsigned request is an error once per process', () async {
      answerSigning(
          {'getInstallMessageSignature', 'getAccountMessageSignature'});
      await sendTwice();
      const line =
          'Message signing: no signature produced, proceeding unsigned: '
          'install signature unavailable: ';
      expect(logged(Level.error, line), hasLength(1));
      expect(logged(Level.debug, line), hasLength(1));
      expect(logged(Level.warning, 'Message signing'), isEmpty);
    });

    test('the reset hook makes the next log visible again', () async {
      answerSigning({'getInstallMessageSignature'});
      await sendTwice();
      ApproovService.resetMissingSignatureLogsForTesting();
      await send();
      expect(logged(Level.warning, 'install signature'), hasLength(2));
    });
  });

  group('signing order', () {
    test('the signature covers changes of the processed-request hook',
        () async {
      nativeMethods = (MethodCall call) async =>
          (call.method == 'getAccountMessageSignature')
              ? base64Encode(utf8.encode('account-signature'))
              : null;
      await ApproovService.initialize('test-config');
      ApproovService.setServiceMutator(_AddHeaderMutator());
      ApproovService.enableMessageSigning(
          defaultFactory: _accountFactory().addOptionalHeaders(['X-Added']));
      final headers = await send();
      expect(headers['x-added'], ['added']);
      expect(headers['signature-input'],
          ['account=("@method" "x-added");alg="hmac-sha256"']);
    });
  });

  group('ApproovDefaultMessageSigning', () {
    // answers both signing methods
    void answerSigning() {
      nativeMethods = (MethodCall call) async {
        switch (call.method) {
          case 'getInstallMessageSignature':
            final r = List<int>.filled(32, 1);
            final s = List<int>.filled(32, 2);
            return base64Encode(
                [0x30, 0x44, 0x02, 0x20, ...r, 0x02, 0x20, ...s]);
          case 'getAccountMessageSignature':
            return base64Encode(utf8.encode('account-signature'));
        }
        return null;
      };
    }

    test('makes the default decisions without a decisions mutator', () async {
      final signer = ApproovDefaultMessageSigning();
      expect(
          await signer.handleInterceptorFetchTokenResult(
              _fetchResult(ApproovTokenFetchStatus.UNKNOWN_URL), 'url'),
          isFalse);
      expect(
          () => signer.handleInterceptorFetchTokenResult(
              _fetchResult(ApproovTokenFetchStatus.MITM_DETECTED), 'url'),
          throwsA(isA<ApproovNetworkException>()));
    });

    test('forwards every decision hook to the decisions mutator', () async {
      final decisions = _RecordingMutator();
      final signer = ApproovDefaultMessageSigning(decisions);
      final result = _fetchResult(ApproovTokenFetchStatus.SUCCESS);
      final snapshot = ApproovRequestSnapshot(
          requestMethod: 'GET',
          uri: Uri.parse('https://api.example.com/a'),
          headers: const {},
          isURLExcluded: false);
      await signer.handlePrecheckResult(result);
      await signer.handleFetchTokenResult(result);
      await signer.handleFetchSecureStringResult(result, 'fetch', 'key');
      await signer.handleFetchCustomJWTResult(result);
      expect(await signer.handleInterceptorShouldProcessRequest(snapshot),
          isFalse);
      expect(await signer.handleInterceptorFetchTokenResult(result, 'url'),
          isFalse);
      expect(
          await signer.handleInterceptorHeaderSubstitutionResult(
              result, 'header'),
          isFalse);
      expect(
          await signer.handleInterceptorQueryParamSubstitutionResult(
              result, 'key'),
          isFalse);
      await signer.handleInterceptorProcessedRequest(
          null, ApproovRequestMutations());
      expect(await signer.handlePinningShouldProcessRequest(snapshot), isFalse);
      expect(decisions.hooks, [
        'handlePrecheckResult',
        'handleFetchTokenResult',
        'handleFetchSecureStringResult',
        'handleFetchCustomJWTResult',
        'handleInterceptorShouldProcessRequest',
        'handleInterceptorFetchTokenResult',
        'handleInterceptorHeaderSubstitutionResult',
        'handleInterceptorQueryParamSubstitutionResult',
        'handleInterceptorProcessedRequest',
        'handlePinningShouldProcessRequest',
      ]);
    });

    test('combined signs with both signatures and no trace ID header',
        () async {
      answerSigning();
      await ApproovService.initialize('test-config');
      ApproovService.setServiceMutator(
          ApproovDefaultMessageSigning.combined(_NoPinningMutator()));
      final headers = await send();
      expect(headers['signature']!.single, startsWith('install=:'));
      expect(headers['signature']!.single, contains(', account=:'));
      final input = headers['signature-input']!.single;
      expect(input, contains('"@method" "@target-uri" "approov-token"'));
      expect(input, isNot(contains('approov-traceid')));
      expect(input, contains(';alg="ecdsa-p256-sha256", account=('));
      expect(input, endsWith(';alg="hmac-sha256"'));
    });

    test('signs after the processed-request hook of the decisions', () async {
      answerSigning();
      await ApproovService.initialize('test-config');
      ApproovService.setServiceMutator(
          ApproovDefaultMessageSigning(_AddHeaderMutator()).setDefaultFactory(
              _accountFactory().addOptionalHeaders(['X-Added'])));
      final headers = await send();
      expect(headers['signature-input'],
          ['account=("@method" "x-added");alg="hmac-sha256"']);
    });

    test('signs nothing without a factory', () async {
      answerSigning();
      await ApproovService.initialize('test-config');
      ApproovService.setServiceMutator(
          ApproovDefaultMessageSigning(_NoPinningMutator()));
      final headers = await send();
      expect(headers['signature'], isNull);
      expect(headers['approov-token'], ['approov-token']);
    });

    test('a null default factory signs nothing', () async {
      answerSigning();
      await ApproovService.initialize('test-config');
      ApproovService.setServiceMutator(
          ApproovDefaultMessageSigning(_NoPinningMutator())
              .setDefaultFactory(_accountFactory())
              .setDefaultFactory(null));
      final headers = await send();
      expect(headers['signature'], isNull);
    });

    test('a host factory is matched without regard to case', () async {
      answerSigning();
      await ApproovService.initialize('test-config');
      final pathFactory = _accountFactory().setBaseParameters(
          SignatureParameters()..addComponentIdentifier('@path'));
      ApproovService.setServiceMutator(
          ApproovDefaultMessageSigning(_NoPinningMutator())
              .setDefaultFactory(_accountFactory())
              .putHostFactory('LOCALHOST', pathFactory));
      final headers = await send(host: 'localhost');
      expect(
          headers['signature-input'], ['account=("@path");alg="hmac-sha256"']);
    });

    test('a null host factory removes it', () async {
      answerSigning();
      await ApproovService.initialize('test-config');
      final pathFactory = _accountFactory().setBaseParameters(
          SignatureParameters()..addComponentIdentifier('@path'));
      ApproovService.setServiceMutator(
          ApproovDefaultMessageSigning(_NoPinningMutator())
              .setDefaultFactory(_accountFactory())
              .putHostFactory('localhost', pathFactory)
              .putHostFactory('Localhost', null));
      final headers = await send(host: 'localhost');
      expect(headers['signature-input'],
          ['account=("@method");alg="hmac-sha256"']);
    });

    test('signs nothing for a token fetch without a token', () async {
      answerSigning();
      fetchedToken = '';
      await ApproovService.initialize('test-config');
      ApproovService.setServiceMutator(
          ApproovDefaultMessageSigning(_NoPinningMutator())
              .setDefaultFactory(_accountFactory()));
      final headers = await send();
      expect(headers['signature'], isNull);
      expect(calls, isNot(contains('getAccountMessageSignature')));
    });

    test('an unsupported algorithm aborts the request', () async {
      answerSigning();
      await ApproovService.initialize('test-config');
      ApproovService.setServiceMutator(
          ApproovDefaultMessageSigning(_NoPinningMutator())
              .setDefaultFactory(_NoAlgFactory(const ['rsa-pss-sha512'])));
      await expectLater(send(), throwsA(isA<ApproovException>()));
    });

    test('the signer wins over enableMessageSigning, with a warning once',
        () async {
      answerSigning();
      await ApproovService.initialize('test-config');
      ApproovService.setServiceMutator(
          ApproovDefaultMessageSigning(_NoPinningMutator())
              .setDefaultFactory(_accountFactory()));
      ApproovService.enableMessageSigning(
          defaultFactory: _accountFactory().setUseInstallMessageSigning());
      final first = await send();
      final second = await send();
      const expected = ['account=("@method");alg="hmac-sha256"'];
      expect(first['signature-input'], expected);
      expect(second['signature-input'], expected);
      expect(calls.where((call) => call.endsWith('MessageSignature')),
          ['getAccountMessageSignature', 'getAccountMessageSignature']);
      expect(logged(Level.warning, 'enableMessageSigning'), hasLength(1));
    });
  });

  group('signing time', () {
    test('created and expires are taken from the server adjusted time',
        () async {
      nativeMethods = (MethodCall call) async {
        switch (call.method) {
          case 'getServerAdjustedCurrentTimeMS':
            return 1700000000999;
          case 'getAccountMessageSignature':
            return base64Encode(utf8.encode('account-signature'));
        }
        return null;
      };
      await initialize();
      ApproovService.enableMessageSigning(
          defaultFactory:
              _accountFactory().setAddCreated(true).setExpiresLifetime(15));
      final headers = await send();
      expect(headers['signature-input']!.single,
          contains(';created=1700000000;expires=1700000015'));
    });

    test('no native time call is made when neither parameter is added',
        () async {
      nativeMethods = (MethodCall call) async =>
          (call.method == 'getAccountMessageSignature')
              ? base64Encode(utf8.encode('account-signature'))
              : null;
      await initialize();
      ApproovService.enableMessageSigning(defaultFactory: _accountFactory());
      final headers = await send();
      expect(headers['signature'], isNotNull);
      expect(calls, isNot(contains('getServerAdjustedCurrentTimeMS')));
    });
  });
}

// gets a factory that signs @method with the account signature only
SignatureParametersFactory _accountFactory() {
  return SignatureParametersFactory()
      .setBaseParameters(
          SignatureParameters()..addComponentIdentifier('@method'))
      .setUseAccountMessageSigning();
}

// gets a signing context for a GET request to the URI with no headers
ApproovSigningContext _context(Uri uri) {
  return ApproovSigningContext(
    requestMethod: 'GET',
    uri: uri,
    headers: <String, List<String>>{},
    bodyBytes: null,
    tokenHeaderName: null,
  );
}

// _NoAlgFactory builds parameters with no algorithm and reports the given algorithms
class _NoAlgFactory extends SignatureParametersFactory {
  _NoAlgFactory(this.algs);

  // the algorithms reported by the factory
  final List<String> algs;

  @override
  List<String> getAlgs() => algs;

  @override
  SignatureParameters build(ApproovSigningContext context) {
    return SignatureParameters()..addComponentIdentifier('@method');
  }
}

// _AddHeaderMutator adds a header in the processed-request hook, without pinning
class _AddHeaderMutator extends _NoPinningMutator {
  @override
  void handleInterceptorProcessedRequest(
      dynamic request, ApproovRequestMutations changes) {
    (request as HttpClientRequest).headers.set('X-Added', 'added');
  }
}

// gets a fetch result with the given status
ApproovTokenFetchResult _fetchResult(ApproovTokenFetchStatus status) {
  return ApproovTokenFetchResult(
    tokenFetchStatus: status,
    token: '',
    secureString: null,
    arc: '',
    rejectionReasons: '',
    isConfigChanged: false,
    isForceApplyPins: false,
    measurementConfig: Uint8List(0),
    loggableToken: '',
    traceID: '',
    requestURL: 'https://api.example.com',
    useApproovStatusIfNoToken: false,
  );
}

// _RecordingMutator records each hook called, and answers false to every decision
class _RecordingMutator extends ApproovServiceMutator {
  // the hooks called, in order
  final hooks = <String>[];

  @override
  void handlePrecheckResult(ApproovTokenFetchResult approovResults) =>
      hooks.add('handlePrecheckResult');

  @override
  void handleFetchTokenResult(ApproovTokenFetchResult approovResults) =>
      hooks.add('handleFetchTokenResult');

  @override
  void handleFetchSecureStringResult(ApproovTokenFetchResult approovResults,
          String operation, String key) =>
      hooks.add('handleFetchSecureStringResult');

  @override
  void handleFetchCustomJWTResult(ApproovTokenFetchResult approovResults) =>
      hooks.add('handleFetchCustomJWTResult');

  @override
  bool handleInterceptorShouldProcessRequest(ApproovRequestSnapshot request) {
    hooks.add('handleInterceptorShouldProcessRequest');
    return false;
  }

  @override
  bool handleInterceptorFetchTokenResult(
      ApproovTokenFetchResult approovResults, String url) {
    hooks.add('handleInterceptorFetchTokenResult');
    return false;
  }

  @override
  bool handleInterceptorHeaderSubstitutionResult(
      ApproovTokenFetchResult approovResults, String header) {
    hooks.add('handleInterceptorHeaderSubstitutionResult');
    return false;
  }

  @override
  bool handleInterceptorQueryParamSubstitutionResult(
      ApproovTokenFetchResult approovResults, String queryKey) {
    hooks.add('handleInterceptorQueryParamSubstitutionResult');
    return false;
  }

  @override
  void handleInterceptorProcessedRequest(
          dynamic request, ApproovRequestMutations changes) =>
      hooks.add('handleInterceptorProcessedRequest');

  @override
  bool handlePinningShouldProcessRequest(ApproovRequestSnapshot request) {
    hooks.add('handlePinningShouldProcessRequest');
    return false;
  }
}

// _NoPinningMutator makes the default decisions without pinning, so that loopback requests can be sent
class _NoPinningMutator extends ApproovServiceMutator {
  @override
  bool handlePinningShouldProcessRequest(ApproovRequestSnapshot request) {
    return false;
  }
}
