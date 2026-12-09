// Tests of the default logging level. Each test file runs in its own isolate, so no test in this file
// may call setLoggingLevel before the default is checked.

import 'package:approov_service_flutter_httpclient/approov_service_flutter_httpclient.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:logger/logger.dart';

void main() {
  test('the default logging level is INFO', () {
    final logged = <Level>[];
    void listener(OutputEvent event) => logged.add(event.origin.level);
    Logger.addOutputListener(listener);
    addTearDown(() => Logger.removeOutputListener(listener));

    expect(ApproovService.getLoggingLevel(), ApproovLogLevel.INFO);
    Log.d('debug line');
    Log.i('info line');
    expect(logged, [Level.info]);
  });
}
