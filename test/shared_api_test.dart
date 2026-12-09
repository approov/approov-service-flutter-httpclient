// Tests of the method names shared by the Approov service layers, and of the logging levels.

import 'package:approov_service_flutter_httpclient/approov_service_flutter_httpclient.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:logger/logger.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const MethodChannel fgChannel =
      MethodChannel('approov_service_flutter_httpclient_fg');
  const MethodChannel bgChannel =
      MethodChannel('approov_service_flutter_httpclient_bg');
  late Future<dynamic> Function(MethodCall call) fgHandler;
  final calls = <MethodCall>[];

  setUp(() {
    ApproovService.resetInitStateForTesting();
    calls.clear();
    fgHandler = (MethodCall call) async => null;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(fgChannel, (call) {
      calls.add(call);
      return fgHandler(call);
    });
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(bgChannel, (call) async {
      calls.add(call);
      return null;
    });
  });

  tearDown(() {
    ApproovService.setLoggingLevel(ApproovLogLevel.WARNING);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(fgChannel, null);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(bgChannel, null);
  });

  test('token and trace ID header names', () {
    expect(ApproovService.getTokenHeader(), 'Approov-Token');
    expect(ApproovService.getTokenPrefix(), '');
    expect(ApproovService.getTraceIDHeader(), 'Approov-TraceID');

    ApproovService.setTokenHeader('Authorization', 'Bearer ');
    ApproovService.setTraceIDHeader('X-Trace');
    expect(ApproovService.getTokenHeader(), 'Authorization');
    expect(ApproovService.getTokenPrefix(), 'Bearer ');
    expect(ApproovService.getTraceIDHeader(), 'X-Trace');

    ApproovService.setTokenHeader('X-Token', null);
    ApproovService.setTraceIDHeader(null);
    expect(ApproovService.getTokenPrefix(), '');
    expect(ApproovService.getTraceIDHeader(), isNull);
  });

  test('deprecated header names delegate to the shared names', () {
    // ignore: deprecated_member_use_from_same_package
    ApproovService.setApproovHeader('X-Old', 'Old ');
    // ignore: deprecated_member_use_from_same_package
    ApproovService.setApproovTraceIDHeader('X-Old-Trace');
    expect(ApproovService.getTokenHeader(), 'X-Old');
    expect(ApproovService.getTokenPrefix(), 'Old ');
    expect(ApproovService.getTraceIDHeader(), 'X-Old-Trace');
    // ignore: deprecated_member_use_from_same_package
    expect(ApproovService.getApproovTraceIDHeader(), 'X-Old-Trace');
  });

  test('service and protection state follow isInitialized and isApproovEnabled',
      () async {
    var initialized = false;
    var enabled = false;
    fgHandler = (MethodCall call) async {
      if (call.method == 'isInitialized') return initialized;
      if (call.method == 'isApproovEnabled') return enabled;
      return null;
    };
    expect(await ApproovService.isApproovServiceEnabled(), isFalse);
    expect(await ApproovService.isApproovProtectionEnabled(), isFalse);

    initialized = true;
    expect(await ApproovService.isApproovServiceEnabled(), isTrue);
    expect(await ApproovService.isApproovProtectionEnabled(), isFalse);

    enabled = true;
    expect(await ApproovService.isApproovProtectionEnabled(), isTrue);
  });

  test('setInstallAttributes passes the attributes to the SDK', () async {
    await ApproovService.initialize('config');
    calls.clear();

    final logged = <String>[];
    void listener(OutputEvent event) => logged.add('${event.origin.message}');
    Logger.addOutputListener(listener);
    addTearDown(() => Logger.removeOutputListener(listener));
    ApproovService.setLoggingLevel(ApproovLogLevel.DEBUG);
    const attrs = 'eyJhbGciOiJFUzI1NiJ9.eyJhdHRyIjoidmFsdWUifQ.c2lnbmF0dXJl';

    await ApproovService.setInstallAttributes(attrs);

    expect(calls.single.method, 'setInstallAttrsInToken');
    expect((calls.single.arguments as Map)['attrs'], attrs);
    expect(logged.where((line) => line.contains('setInstallAttrsInToken args=')),
        isNotEmpty);
    for (final line in logged) {
      expect(line, isNot(contains('eyJ')));
    }
  });

  test('setInstallAttributes fails before initialize and in bypass mode',
      () async {
    await expectLater(ApproovService.setInstallAttributes('signed-jwt'),
        throwsA(isA<ApproovException>()));

    await ApproovService.initialize('');
    calls.clear();
    await expectLater(ApproovService.setInstallAttributes('signed-jwt'),
        throwsA(isA<ApproovException>()));
    expect(calls.where((call) => call.method == 'setInstallAttrsInToken'),
        isEmpty);
  });

  test('setInstallAttributes wraps an SDK error', () async {
    await ApproovService.initialize('config');
    fgHandler = (MethodCall call) async {
      if (call.method == 'setInstallAttrsInToken') {
        throw PlatformException(code: 'Approov.setInstallAttrsInToken');
      }
      return null;
    };

    final failure = await ApproovService.setInstallAttributes('bad')
        .then<Object?>((_) => null, onError: (Object err) => err);

    expect(failure, isA<ApproovException>());
    expect((failure as ApproovException).error, isA<PlatformException>());
  });

  test('getMessageSignature uses the account message signature', () async {
    await ApproovService.initialize('config');
    fgHandler = (MethodCall call) async {
      if (call.method == 'getAccountMessageSignature') return 'account-sig';
      return null;
    };
    calls.clear();

    // ignore: deprecated_member_use_from_same_package
    expect(await ApproovService.getMessageSignature('message'), 'account-sig');
    expect(calls.single.method, 'getAccountMessageSignature');
  });

  test('logging levels filter the output', () async {
    final logged = <Level>[];
    void listener(OutputEvent event) => logged.add(event.origin.level);
    Logger.addOutputListener(listener);
    addTearDown(() => Logger.removeOutputListener(listener));

    final expectations = <ApproovLogLevel, List<Level>>{
      ApproovLogLevel.OFF: [],
      ApproovLogLevel.ERROR: [Level.error],
      ApproovLogLevel.WARNING: [Level.warning, Level.error],
      ApproovLogLevel.INFO: [Level.info, Level.warning, Level.error],
      ApproovLogLevel.DEBUG: [
        Level.debug,
        Level.info,
        Level.warning,
        Level.error
      ],
      // ignore: deprecated_member_use_from_same_package
      ApproovLogLevel.TRACE: [
        Level.debug,
        Level.info,
        Level.warning,
        Level.error
      ],
    };
    for (final entry in expectations.entries) {
      ApproovService.setLoggingLevel(entry.key);
      expect(ApproovService.getLoggingLevel(), entry.key);
      logged.clear();
      Log.d('debug line');
      Log.i('info line');
      Log.w('warning line');
      Log.e('error line');
      expect(logged, entry.value, reason: '${entry.key}');
    }
  });

  test('a token fetch exception names the URL without secrets', () {
    final mutator = ApproovServiceMutator.CLOSE_FAILURE;
    final result = ApproovTokenFetchResult(
      tokenFetchStatus: ApproovTokenFetchStatus.REJECTED,
      token: '',
      secureString: null,
      arc: '',
      rejectionReasons: '',
      isConfigChanged: false,
      isForceApplyPins: false,
      measurementConfig: Uint8List(0),
      loggableToken: '',
      traceID: '',
      requestURL: null,
      useApproovStatusIfNoToken: false,
    );

    expect(
        () => mutator.handleInterceptorFetchTokenResult(
            result, 'https://user:secret@api.example.com:8443/p?key=v#frag'),
        throwsA(predicate((e) =>
            (e as ApproovException).cause ==
            'Approov token fetch for https://api.example.com:8443/p: REJECTED')));
    expect(
        () => mutator.handleInterceptorFetchTokenResult(result, 'not a url'),
        throwsA(predicate((e) =>
            (e as ApproovException).cause ==
            'Approov token fetch for (URL not shown): REJECTED')));
  });
}
