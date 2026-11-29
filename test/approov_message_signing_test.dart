import 'dart:convert';
import 'dart:io';

import 'package:approov_service_flutter_httpclient/approov_service_flutter_httpclient.dart';
import 'package:approov_service_flutter_httpclient/src/structured_fields.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:logger/logger.dart';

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
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(bgChannel, (MethodCall call) async => null);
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
  Future<Map<String, List<String>>> send({String path = '/signed'}) async {
    final observed = <String, List<String>>{};
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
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
    final client = ApproovClient();
    addTearDown(client.close);
    final response =
        await client.get(Uri.parse('http://127.0.0.1:${server.port}$path'));
    expect(response.statusCode, 200);
    return observed;
  }

  // initializes the service layer with pinning switched off, so that loopback requests can be sent
  Future<void> initialize() async {
    await ApproovService.initialize('test-config');
    ApproovService.setServiceMutator(_NoPinningMutator());
  }

  group('getServerAdjustedCurrentTimeMS', () {
    test('returns the device time without a native call before initialize',
        () async {
      final before = DateTime.now().millisecondsSinceEpoch;
      final time = await ApproovService.getServerAdjustedCurrentTimeMS();
      expect(time, greaterThanOrEqualTo(before));
      expect(time, lessThanOrEqualTo(DateTime.now().millisecondsSinceEpoch));
      expect(calls, isNot(contains('getServerAdjustedCurrentTimeMS')));
    });

    test('returns the device time without a native call in bypass mode',
        () async {
      await ApproovService.initialize('');
      final before = DateTime.now().millisecondsSinceEpoch;
      final time = await ApproovService.getServerAdjustedCurrentTimeMS();
      expect(time, greaterThanOrEqualTo(before));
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

// _NoPinningMutator makes the default decisions without pinning, so that loopback requests can be sent
class _NoPinningMutator extends ApproovServiceMutator {
  @override
  bool handlePinningShouldProcessRequest(ApproovRequestSnapshot request) {
    return false;
  }
}
