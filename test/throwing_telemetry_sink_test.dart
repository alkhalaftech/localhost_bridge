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
      // المنطقة المحرَّسة تلتقط أخطاء الخادم الهاربة حصراً، والتأكيدات
      // خارجها: خطأ يُرمى في جسم المنطقة يحسم مستقبلها داخل منطقة الخطأ
      // نفسها فلا يعبر إلى await الخارجي أبداً، والانتظار عليها علق
      // الاختبار إلى مهلته بدل أن يحمرّ. وقراءة العدّادات بعد الفراغ لا
      // بعد عودة ردّ العميل: إغلاق الردّ على الخادم قد يسبقه وصول الردّ
      // إلى العميل، وتحرير المقعد وعدّ رمية المصرف يتبعان حسم القياس —
      // والفراغ ينتظر الحسم فتُقرأ العدّادات محسومة لا سباقاً معهما
      final done = Completer<void>();
      LocalIntakeServer? srv;
      var rootStatus = 0;
      var nonRootStatus = 0;
      var badCidStatus = 0;
      var crashStatus = 0;
      var rootAgainStatus = 0;
      runZonedGuarded(() async {
        try {
          final sink = _BrokenSink();
          var crashNext = false;
          final server = _server(
            sink,
            onCommand: (cmd) async {
              if (crashNext) {
                crashNext = false;
                throw StateError('handler boom');
              }
              return const CommandOutcome(ok: true);
            },
          );
          srv = server;
          final port = await server.start(preferredPort: 0);
          sink.armed = true;
          rootStatus = (await _post(port, '/')).$1;
          // مسار غير جذري يطلق warn (مراقب المسار)، ومعرّف ارتباط معطوب
          // يطلق warn، ومعالج يرمي يطلق error في شبكة الأمان
          nonRootStatus = (await _post(port, '/elsewhere')).$1;
          badCidStatus = (await _post(
            port,
            '/',
            headers: {'X-Correlation-Id': 'bad id with spaces'},
          )).$1;
          crashNext = true;
          crashStatus = (await _post(port, '/')).$1;
          rootAgainStatus = (await _post(port, '/')).$1;
          // ignore: avoid_print
          print(
            'THROWING-SINK root=$rootStatus nonRoot=$nonRootStatus '
            'badCid=$badCidStatus crash=$crashStatus '
            'rootAgain=$rootAgainStatus '
            'sinkFailures=${server.counters.telemetrySinkFailures} '
            'activeSeats=${server.counters.activeSeats}',
          );
        } finally {
          await srv?.stop();
          done.complete();
        }
      }, (e, _) => zoneErrors.add(e));
      await done.future;
      final server = srv!;
      expect(rootStatus, 200);
      expect(nonRootStatus, isNot(0));
      expect(badCidStatus, 200);
      expect(crashStatus, 500, reason: 'the safety net still answers');
      expect(rootAgainStatus, 200);
      expect(server.counters.telemetrySinkFailures, greaterThanOrEqualTo(3));
      expect(server.counters.activeSeats, 0);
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
      // عدّ رمية المصرف بعد جسم القياس يحسم بحسم إغلاق الردّ على الخادم،
      // وقد يسبق وصول الردّ إلى العميل هذا الإغلاق فتُقرأ العدّادات صفراً
      // سباقاً معها — والفراغ ينتظر حسم القياس فتُقرأ العدّادات بعده
      await srv.stop();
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
