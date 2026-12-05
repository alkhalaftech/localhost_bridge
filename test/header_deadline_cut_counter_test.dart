// شاهد عدّاد قطع موعد الترويسات وشاهد تقاعد الساعة مع نهاية
// الاتصال في المحوّل الآمن:
// * اتصال يتوقف داخل ترويساته يُقطع عند الموعد ويُعدّ مرةً واحدة في
//   BridgeCounters.headerDeadlineCuts مع سطر تحذير مكبوح - على البابين.
// * اتصالٌ ينتهي قبل الموعد وساعته مسلّحة (النظير أغلق، أو النظير قطع،
//   أو أوقف المضيف الخادم) لا يُعدّ قطعاً أبداً: ساعة الفاحص تتقاعد مع
//   الاتصال، فلو بقيت حية لانطلقت عند الموعد على مقبس ميت وعُدّت قطعاً
//   كاذباً - وهذا بالضبط ما تُحدثه إزالة retire من أيٍّ من مسارات
//   المحوّل الثلاثة.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:localhost_bridge/localhost_bridge.dart';
import 'package:test/test.dart';

import 'support/tls_cert.dart';

const _t64 = 'c1d4e7f0a3b6c9d2e5f8a1b4c7d0e3f6a9b2c5d8e1f4a7b0c3d6e9f2a5b8c1d4';
const _deadline = Duration(milliseconds: 800);

class _Lines extends BridgeTelemetry {
  final List<String> warns = [];
  @override
  void info(
    String message, {
    BridgeCategory category = BridgeCategory.network,
    Map<String, Object?>? context,
  }) {}
  @override
  void warn(
    String message, {
    BridgeCategory category = BridgeCategory.network,
    Map<String, Object?>? context,
  }) => warns.add(message);
  @override
  void error(
    String message, {
    Object? error,
    StackTrace? stackTrace,
    BridgeCategory category = BridgeCategory.network,
    Map<String, Object?>? context,
  }) {}
  @override
  Future<T> measure<T>(
    String label,
    Future<T> Function() body, {
    Map<String, Object?>? context,
  }) => body();
}

var _seq = 0;

Future<(LocalIntakeServer, _Lines)> _start({required bool tls}) async {
  final lines = _Lines();
  final srv = LocalIntakeServer(
    telemetry: lines,
    correlationIdGenerator: () => 'cut-count-${_seq++}',
    onCommand: (_) async => const CommandOutcome(ok: true),
    protection: IntakeProtection(telemetry: const SilentTelemetry())
      ..update(
        policy: const OriginPolicy(allowed: ['https://portal.example']),
        token: _t64,
      ),
    config: BridgeConfig(
      headerTimeout: _deadline,
      securityContext: tls ? tlsContext() : null,
    ),
  );
  await srv.start(preferredPort: 0);
  return (srv, lines);
}

Future<Socket> _connect(int port, bool tls) async {
  final s = tls
      ? await SecureSocket.connect(
          '127.0.0.1',
          port,
          onBadCertificate: (cert) => true,
        )
      : await Socket.connect(InternetAddress.loopbackIPv4, port);
  unawaited(s.done.catchError((Object _) => s));
  s.setOption(SocketOption.tcpNoDelay, true);
  return s;
}

/// Completes when the server ends the connection (or after [max]).
Future<bool> _closedWithin(Socket s, Duration max) {
  final c = Completer<bool>();
  s.listen(
    (_) {},
    onDone: () => c.isCompleted ? null : c.complete(true),
    onError: (Object _) => c.isCompleted ? null : c.complete(true),
  );
  return c.future.timeout(max, onTimeout: () => false);
}

final List<int> _partial = utf8.encode(
  'POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nOri',
);

void main() {
  for (final tls in [false, true]) {
    final door = tls ? 'secure' : 'plain';

    test('a connection stalled inside its headers is cut at the deadline and '
        'counted once, with one throttled line, on the $door door', () async {
      final (srv, lines) = await _start(tls: tls);
      addTearDown(srv.stop);
      expect(srv.counters.headerDeadlineCuts, 0);
      final s = await _connect(srv.port, tls);
      s.add(_partial);
      await s.flush();
      final closed = await _closedWithin(s, _deadline * 4);
      // تسوية: العدّ يقع في نداء القطع نفسه قبل وصول الإغلاق للعميل
      await Future<void>.delayed(const Duration(milliseconds: 50));
      // ignore: avoid_print
      print(
        'HEADER-CUT-COUNT door=$door closed=$closed '
        'count=${srv.counters.headerDeadlineCuts} warns=${lines.warns.length}',
      );
      expect(closed, isTrue, reason: 'the stalled connection is cut');
      expect(srv.counters.headerDeadlineCuts, 1);
      expect(
        lines.warns.where((l) => l.startsWith('intake header deadline')),
        hasLength(1),
      );
      s.destroy();
    });

    final endings = <String, Future<void> Function(Socket, LocalIntakeServer)>{
      'the peer closes its side': (s, _) async {
        await s.close();
      },
      'the peer resets the connection': (s, _) async {
        s.destroy();
      },
      'the host stops the server': (_, srv) async {
        await srv.stop();
      },
    };
    for (final MapEntry(key: how, value: end) in endings.entries) {
      test('a connection that ends before its deadline because $how is never '
          'counted as a header cut on the $door door', () async {
        final (srv, lines) = await _start(tls: tls);
        addTearDown(srv.stop);
        final s = await _connect(srv.port, tls);
        s.add(_partial);
        await s.flush();
        // الساعة مسلّحة الآن (ترويسات ناقصة)؛ ينتهي الاتصال قبل الموعد
        await Future<void>.delayed(_deadline ~/ 4);
        await end(s, srv);
        // انتظار يتجاوز الموعد بهامش: ساعة لم تتقاعد تنطلق هنا وتُعدّ
        await Future<void>.delayed(_deadline * 2);
        // ignore: avoid_print
        print(
          'HEADER-CUT-NONE door=$door how="$how" '
          'count=${srv.counters.headerDeadlineCuts}',
        );
        expect(
          srv.counters.headerDeadlineCuts,
          0,
          reason:
              'the header clock retires with its connection - a clock left '
              'running fires on a dead socket and counts a cut that never '
              'happened ($how)',
        );
        expect(
          lines.warns.where((l) => l.startsWith('intake header deadline')),
          isEmpty,
        );
        s.destroy();
      });
    }
  }
}
