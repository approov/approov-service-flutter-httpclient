import 'dart:async';
import 'dart:typed_data';

import 'package:approov_service_flutter_httpclient/approov_service_flutter_httpclient.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  tearDown(() {
    ApproovService.setServiceMutator(null);
    ApproovService.setLoggingLevel(ApproovLogLevel.WARNING);
    ApproovService.setUseApproovStatusIfNoToken(false);
  });

  test('setServiceMutator updates the active mutator', () {
    final custom = _RecordingMutator();
    ApproovService.setServiceMutator(custom);
    expect(ApproovService.getServiceMutator(), same(custom));

    ApproovService.setServiceMutator(null);
    expect(ApproovService.getServiceMutator(), isNot(same(custom)));
  });

  test('default mutator throws rejection for precheck rejected', () {
    final mutator = ApproovServiceMutator.DEFAULT;
    expect(
      () => mutator
          .handlePrecheckResult(_result(ApproovTokenFetchStatus.REJECTED)),
      throwsA(isA<ApproovRejectionException>()),
    );
  });

  test('default mutator allows fetchToken success and no approov service', () {
    final mutator = ApproovServiceMutator.DEFAULT;
    expect(
      () => mutator
          .handleFetchTokenResult(_result(ApproovTokenFetchStatus.SUCCESS)),
      returnsNormally,
    );
    expect(
      () => mutator.handleFetchTokenResult(
          _result(ApproovTokenFetchStatus.NO_APPROOV_SERVICE)),
      returnsNormally,
    );
  });

  test('CLOSE_FAILURE is the default mutator and DEFAULT is the same object',
      () {
    expect(ApproovServiceMutator.DEFAULT,
        same(ApproovServiceMutator.CLOSE_FAILURE));
    expect(ApproovService.getServiceMutator(),
        same(ApproovServiceMutator.CLOSE_FAILURE));
    ApproovService.setServiceMutator(ApproovServiceMutator.ALWAYS_PROCEED);
    ApproovService.setServiceMutator(null);
    expect(ApproovService.getServiceMutator(),
        same(ApproovServiceMutator.CLOSE_FAILURE));
  });

  test('standard mutators name themselves', () {
    expect(ApproovServiceMutator.CLOSE_FAILURE.toString(),
        'ApproovServiceMutator.CLOSE_FAILURE');
    expect(ApproovServiceMutator.ALWAYS_PROCEED.toString(),
        'ApproovServiceMutator.ALWAYS_PROCEED');
  });

  test('CLOSE_FAILURE token hook decides every status', () {
    final mutator = ApproovServiceMutator.CLOSE_FAILURE;
    const url = 'https://api.example.com/path?key=secret#frag';
    for (final status in ApproovTokenFetchStatus.values) {
      for (final useStatus in [false, true]) {
        final result = _result(status, useApproovStatusIfNoToken: useStatus);
        switch (status) {
          case ApproovTokenFetchStatus.SUCCESS:
          case ApproovTokenFetchStatus.NO_APPROOV_SERVICE:
            expect(mutator.handleInterceptorFetchTokenResult(result, url),
                isTrue,
                reason: '$status proceeds');
            break;
          case ApproovTokenFetchStatus.UNKNOWN_URL:
          case ApproovTokenFetchStatus.UNPROTECTED_URL:
            expect(mutator.handleInterceptorFetchTokenResult(result, url),
                isFalse,
                reason: '$status gets no Approov header');
            break;
          case ApproovTokenFetchStatus.NO_NETWORK:
          case ApproovTokenFetchStatus.POOR_NETWORK:
          case ApproovTokenFetchStatus.MITM_DETECTED:
            if (useStatus) {
              expect(mutator.handleInterceptorFetchTokenResult(result, url),
                  isTrue,
                  reason: '$status proceeds when the status is sent');
            } else {
              expect(() => mutator.handleInterceptorFetchTokenResult(result, url),
                  throwsA(isA<ApproovNetworkException>()));
            }
            break;
          default:
            expect(
                () => mutator.handleInterceptorFetchTokenResult(result, url),
                throwsA(predicate((e) =>
                    (e.runtimeType == ApproovException) &&
                    ((e as ApproovException).cause ==
                        'Approov token fetch for https://api.example.com/path: ${status.name}'))),
                reason: '$status throws with a loggable URL');
        }
      }
    }
  });

  test('ALWAYS_PROCEED token hook proceeds on every failure', () {
    final mutator = ApproovServiceMutator.ALWAYS_PROCEED;
    for (final status in ApproovTokenFetchStatus.values) {
      final expected = (status != ApproovTokenFetchStatus.UNKNOWN_URL) &&
          (status != ApproovTokenFetchStatus.UNPROTECTED_URL);
      expect(
          mutator.handleInterceptorFetchTokenResult(
              _result(status), 'https://api.example.com/'),
          expected,
          reason: '$status');
    }
  });

  test('standard substitution hooks never throw', () {
    for (final mutator in [
      ApproovServiceMutator.CLOSE_FAILURE,
      ApproovServiceMutator.ALWAYS_PROCEED
    ]) {
      for (final status in ApproovTokenFetchStatus.values) {
        final expected = status == ApproovTokenFetchStatus.SUCCESS;
        expect(
            mutator.handleInterceptorHeaderSubstitutionResult(
                _result(status), 'X-Api-Key'),
            expected,
            reason: '$mutator header $status');
        expect(
            mutator.handleInterceptorQueryParamSubstitutionResult(
                _result(status), 'api_key'),
            expected,
            reason: '$mutator query $status');
      }
    }
  });

  test('ALWAYS_PROCEED direct method hooks still throw', () {
    final mutator = ApproovServiceMutator.ALWAYS_PROCEED;
    expect(
        () => mutator
            .handlePrecheckResult(_result(ApproovTokenFetchStatus.REJECTED)),
        throwsA(isA<ApproovRejectionException>()));
    expect(
        () => mutator
            .handleFetchTokenResult(_result(ApproovTokenFetchStatus.NO_NETWORK)),
        throwsA(isA<ApproovNetworkException>()));
    expect(
        () => mutator.handleFetchSecureStringResult(
            _result(ApproovTokenFetchStatus.REJECTED), 'lookup', 'key'),
        throwsA(isA<ApproovRejectionException>()));
    expect(
        () => mutator.handleFetchCustomJWTResult(
            _result(ApproovTokenFetchStatus.INTERNAL_ERROR)),
        throwsA(isA<ApproovException>()));
    expect(mutator.handlePinningShouldProcessRequest(_snapshot()), isTrue,
        reason: 'pinning still applies');
  });

  test('ApproovException carries an optional original error', () {
    final original = StateError('boom');
    final plain = ApproovException('message');
    expect(plain.cause, 'message');
    expect(plain.error, isNull);
    expect(ApproovException('message', error: original).error, same(original));
    expect(ApproovNetworkException('net', error: original).error,
        same(original));
    final rejection =
        ApproovRejectionException('rejected', 'ARC', 'reasons', error: original);
    expect(rejection.error, same(original));
    expect(rejection.arc, 'ARC');
  });

  test('mutator methods can be async', () async {
    final mutator = _RecordingMutator();
    await mutator
        .handleFetchTokenResult(_result(ApproovTokenFetchStatus.SUCCESS));
    expect(mutator.called, isTrue);
  });

  test('setLoggingLevel updates active level', () {
    ApproovService.setLoggingLevel(ApproovLogLevel.TRACE);
    expect(ApproovService.getLoggingLevel(), ApproovLogLevel.TRACE);

    ApproovService.setLoggingLevel(ApproovLogLevel.ERROR);
    expect(ApproovService.getLoggingLevel(), ApproovLogLevel.ERROR);

    ApproovService.setLoggingLevel(ApproovLogLevel.OFF);
    expect(ApproovService.getLoggingLevel(), ApproovLogLevel.OFF);
  });

  test('setUseApproovStatusIfNoToken updates active value', () {
    expect(ApproovService.getUseApproovStatusIfNoToken(), isFalse);
    ApproovService.setUseApproovStatusIfNoToken(true);
    expect(ApproovService.getUseApproovStatusIfNoToken(), isTrue);
    ApproovService.setUseApproovStatusIfNoToken(false);
    expect(ApproovService.getUseApproovStatusIfNoToken(), isFalse);
  });
}

ApproovRequestSnapshot _snapshot() {
  return ApproovRequestSnapshot(
    requestMethod: 'GET',
    uri: Uri.parse('https://api.example.com/'),
    headers: const {},
    isURLExcluded: false,
  );
}

class _RecordingMutator extends ApproovServiceMutator {
  bool called = false;

  @override
  FutureOr<void> handleFetchTokenResult(
      ApproovTokenFetchResult approovResults) async {
    await Future<void>.delayed(const Duration(milliseconds: 1));
    called = true;
  }
}

ApproovTokenFetchResult _result(
  ApproovTokenFetchStatus status, {
  bool useApproovStatusIfNoToken = false,
}) {
  return ApproovTokenFetchResult(
    tokenFetchStatus: status,
    token: '',
    secureString: null,
    arc: 'arc',
    rejectionReasons: 'reasons',
    isConfigChanged: false,
    isForceApplyPins: false,
    measurementConfig: Uint8List(0),
    loggableToken: '',
    traceID: '',
    requestURL: 'https://api.example.com',
    useApproovStatusIfNoToken: useApproovStatusIfNoToken,
  );

}
