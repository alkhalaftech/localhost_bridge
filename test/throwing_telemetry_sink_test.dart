// مصرف telemetry يكسر عقد «لا يرمي أبداً» لا يترك طلباً بلا رد،
// ولا يُفشل start، ولا يطلق أخطاء zone غير ملتقطة - السطر يُسقط ويُعدّ
// في BridgeCounters.telemetrySinkFailures. وقياس يرمي (قبل الجسم، أو
// بعده، أو بمستقبل فاشل) ينفّذ الجسم مرة واحدة ويعيد نتيجته.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:localhost_bridge/localhost_bridge.dart';
import 'package:test/test.dart';

enum _MeasureFault { none, throwBefore, throwAfter, failedFuture }

class _BrokenSink extends BridgeTelemetry {
  _BrokenSink({this.measureFault = _MeasureFault.none});

  final _MeasureFault measureFault;
  bool armed = false;
  int lines = 0;

  void _maybeThrow(String level) {
    lines++;
    if (armed) throw StateError('sink down ($level)');
  }

  @override
  void info(
    String message, {
    BridgeCategory category = BridgeCategory.network,
    Map<String, Object?>? context,
  }) => _maybeThrow('info');

  @override
  void warn(
    String message, {
    BridgeCategory category = BridgeCategory.network,
    Map<String, Object?>? context,
  }) => _maybeThrow('warn');

  @override
  void error(
    String message, {
    Object? error,
    StackTrace? stackTrace,
    BridgeCategory category = BridgeCategory.network,
    Map<String, Object?>? context,
  }) => _maybeThrow('error');

  @override
  Future<T> measure<T>(
    String label,
    Future<T> Function() body, {
    Map<String, Object?>? context,
  }) async {
    if (!armed) return body();
    switch (measureFault) {
      case _MeasureFault.none:
        return body();
      case _MeasureFault.throwBefore:
        throw StateError('measure down before the body');
      case _MeasureFault.throwAfter:
        await body();
        throw StateError('measure down after the body');
      case _MeasureFault.failedFuture:
        return Future<T>.error(StateError('measure future failed'));
    }
  }
}

// قياس يرمي متزامناً قبل أي شيء - ليس async
class _SyncThrowingMeasure extends _BrokenSink {
  @override
  Future<T> measure<T>(
    String label,
    Future<T> Function() body, {
    Map<String, Object?>? context,
  }) {
    if (armed) throw StateError('measure down synchronously');
    return body();
  }
}

Future<(int, String)> _post(
  int port,
  String path, {
  Map<String, String> headers = const {},
}) async {
  final client = HttpClient();
  try {
    final req = await client.open('POST', '127.0.0.1', port, path);
    req.headers.set('Origin', 'https://portal.example');
    req.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
    headers.forEach(req.headers.set);
    req.add(utf8.encode('["CMD"]'));
    final res = await req.close().timeout(const Duration(seconds: 10));
    final body = await res
        .transform(utf8.decoder)
        .join()
        .timeout(const Duration(seconds: 10));
    return (res.statusCode, body);
  } finally {
    client.close(force: true);
  }
}

LocalIntakeServer _server(
  _BrokenSink sink, {
  Future<CommandOutcome> Function(TrustedCommand)? onCommand,
}) => LocalIntakeServer(
  telemetry: sink,
  onCommand: onCommand ?? (cmd) async => const CommandOutcome(ok: true),
  protection: IntakeProtection(telemetry: sink)
    ..update(
      policy: const OriginPolicy(
        allowAllHardened: true,
        requireFetchMetadata: false,
        perOriginPerMinute: 1000,
      ),
    ),
);

void main() {
  test(
    'a sink throwing on every line: each request still gets its '
    'reply, nothing escapes to the zone, and the throws are counted',
    () async {
      final zoneErrors = <Object>[];
      await runZonedGuarded(() async {
        final sink = _BrokenSink();
        var crashNext = false;
        final srv = _server(
          sink,
          onCommand: (cmd) async {
            if (crashNext) {
              crashNext = false;
              throw StateError('handler boom');
            }
            return const CommandOutcome(ok: true);
          },
        );
        final port = await srv.start(preferredPort: 0);
        sink.armed = true;
        final root = await _post(port, '/');
        // مسار غير جذري يطلق warn (مراقب المسار)، ومعرّف ارتباط معطوب
        // يطلق warn، ومعالج يرمي يطلق error في شبكة الأمان
        final nonRoot = await _post(port, '/elsewhere');
        final badCid = await _post(
          port,
          '/',
          headers: {'X-Correlation-Id': 'bad id with spaces'},
        );
        crashNext = true;
        final crash = await _post(port, '/');
        final rootAgain = await _post(port, '/');
        // ignore: avoid_print
        print(
          'THROWING-SINK root=${root.$1} nonRoot=${nonRoot.$1} '
          'badCid=${badCid.$1} crash=${crash.$1} rootAgain=${rootAgain.$1} '
          'sinkFailures=${srv.counters.telemetrySinkFailures} '
          'activeSeats=${srv.counters.activeSeats}',
        );
        expect(root.$1, 200);
        expect(nonRoot.$1, isNot(0));
        expect(badCid.$1, 200);
        expect(crash.$1, 500, reason: 'the safety net still answers');
        expect(rootAgain.$1, 200);
        expect(srv.counters.telemetrySinkFailures, greaterThanOrEqualTo(3));
        expect(srv.counters.activeSeats, 0);
        await srv.stop();
      }, (e, _) => zoneErrors.add(e));
      expect(zoneErrors, isEmpty, reason: 'no uncaught zone error');
    },
  );

  test(
    'a sink that throws from the start: start still binds and serves',
    () async {
      final sink = _BrokenSink()..armed = true;
      final srv = _server(sink);
      final port = await srv.start(preferredPort: 0);
      addTearDown(srv.stop);
      expect(port, greaterThan(0));
      final r = await _post(port, '/');
      expect(r.$1, 200);
      expect(srv.counters.telemetrySinkFailures, greaterThanOrEqualTo(1));
    },
  );

  for (final fault in [
    _MeasureFault.throwBefore,
    _MeasureFault.throwAfter,
    _MeasureFault.failedFuture,
  ]) {
    test('measure fault ${fault.name}: the handler runs exactly once and '
        'the request gets its reply', () async {
      final sink = _BrokenSink(measureFault: fault);
      var handled = 0;
      final srv = _server(
        sink,
        onCommand: (cmd) async {
          handled++;
          return const CommandOutcome(ok: true);
        },
      );
      final port = await srv.start(preferredPort: 0);
      addTearDown(srv.stop);
      sink.armed = true;
      final r = await _post(port, '/');
      expect(r.$1, 200);
      expect(handled, 1);
      expect(srv.counters.telemetrySinkFailures, greaterThanOrEqualTo(1));
    });
  }

  test('a measure that throws synchronously: start binds and requests '
      'are served', () async {
    final sink = _SyncThrowingMeasure()..armed = true;
    final srv = _server(sink);
    final port = await srv.start(preferredPort: 0);
    addTearDown(srv.stop);
    final r = await _post(port, '/');
    expect(r.$1, 200);
  });
}
