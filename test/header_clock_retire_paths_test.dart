// شاهد تقاعد ساعة الترويسات مع كل مسار ينهي الاتصال، كلٌّ وحده: خادم
// HttpServer يسلك المسارات الثلاثة معاً فيستر كلٌّ غياب الآخر.
// هنا يُستهلك المقبس
// المسلَّم مباشرة بلا HttpServer، فيسلك كل اختبار مساراً واحداً:
// * انصراف المستهلك (إلغاء الاشتراك) على الباب الآمن،
// * إغلاق النظير (readClosed / نهاية الدفق)،
// * هدم المستهلك للمقبس (destroy)،
// والساعة مسلّحة في كلٍّ (ترويسات ناقصة). بعد ضعفي الموعد يجب ألا
// يُبلَّغ عن أي قطع: ساعة لم تتقاعد تنطلق على اتصال منتهٍ وتعدّ قطعاً لم
// يحدث - وعلى الباب الآمن تغلق مقبساً تركه مستهلكه.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:localhost_bridge/src/header_watchdog_feed.dart';
import 'package:localhost_bridge/src/tls_handshake_feed.dart';
import 'package:test/test.dart';

import 'support/tls_cert.dart';

const _deadline = Duration(milliseconds: 600);
final List<int> _partial = utf8.encode('POST / HTTP/1.1\r\nHost: x\r\nOri');

class _Door {
  _Door(this.port, this.delivered, this.close);
  final int port;
  final Stream<Socket> delivered;
  final Future<void> Function() close;
  int cuts = 0;
}

Future<_Door> _tlsDoor() async {
  final raw = await RawServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  late final _Door door;
  final feed = TlsHandshakeFeed(
    raw: raw,
    context: tlsContext(),
    handshakeTimeout: const Duration(seconds: 5),
    headerTimeout: _deadline,
    openConnectionCap: 0,
    inFlightHandshakeCap: TlsHandshakeFeed.internalHandshakeCap,
    openConnectionTotal: () => 0,
    inFlightHandshakesTotal: () => 0,
    onCut: () {},
    onDelivered: () {},
    onOverHandshakeCap: (int _, int _) {},
    onOverConnectionCap: (int _, int _) {},
    onHeaderCut: () => door.cuts++,
  );
  door = _Door(raw.port, feed, () async {
    await feed.close();
  });
  return door;
}

Future<_Door> _plainDoor() async {
  final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  late final _Door door;
  final feed = HeaderWatchdogFeed(
    door: server,
    deadline: _deadline,
    onCut: () => door.cuts++,
  );
  door = _Door(server.port, feed, () async {
    await feed.close();
  });
  return door;
}

Future<Socket> _client(int port, bool tls) async {
  final s = tls
      ? await SecureSocket.connect(
          '127.0.0.1',
          port,
          onBadCertificate: (cert) => true,
        )
      : await Socket.connect(InternetAddress.loopbackIPv4, port);
  unawaited(s.done.catchError((Object _) => s));
  s.listen((_) {}, onError: (Object _) {});
  return s;
}

void main() {
  // الموعد نفسه لا ضعفه (كل شاهد آخر ينتظر ضعف الموعد أو أكثر،
  // فلا يرى قطعاً متأخراً): القطع يصل الطرف بين 0.9 و1.5 من
  // الموعد محسوباً من القبول
  for (final tls in [false, true]) {
    test('${tls ? 'TLS adapter' : 'plain wrapper'}: the cut lands at the '
        'deadline, not later', () async {
      final door = tls ? await _tlsDoor() : await _plainDoor();
      addTearDown(door.close);
      door.delivered.listen((s) => s.listen((_) {}, onError: (Object _) {}));
      final sw = Stopwatch()..start();
      final c = await _client(door.port, tls);
      c.add(_partial);
      await c.flush();
      while (door.cuts == 0 && sw.elapsed < _deadline * 4) {
        await Future<void>.delayed(const Duration(milliseconds: 5));
      }
      final ms = sw.elapsedMilliseconds;
      // ignore: avoid_print
      print(
        'CUT-TIMING tls=$tls deadline=${_deadline.inMilliseconds} '
        'observed=${ms}ms',
      );
      expect(ms, greaterThanOrEqualTo(_deadline.inMilliseconds * 9 ~/ 10));
      expect(ms, lessThan(_deadline.inMilliseconds * 3 ~/ 2));
      expect(door.cuts, 1);
      c.destroy();
    });
  }

  for (final tls in [false, true]) {
    final name = tls ? 'TLS adapter' : 'plain wrapper';
    Future<_Door> open() => tls ? _tlsDoor() : _plainDoor();

    test('$name: a stalled connection is reported cut exactly once '
        '(the witness itself)', () async {
      final door = await open();
      addTearDown(door.close);
      final delivered = Completer<Socket>();
      door.delivered.listen(delivered.complete);
      final c = await _client(door.port, tls);
      final s = await delivered.future;
      s.listen((_) {}, onError: (Object _) {});
      c.add(_partial);
      await c.flush();
      await Future<void>.delayed(_deadline * 2);
      expect(door.cuts, 1);
      c.destroy();
    });

    test('$name: the clock retires when the consumer cancels its '
        'subscription', () async {
      final door = await open();
      addTearDown(door.close);
      final delivered = Completer<Socket>();
      door.delivered.listen(delivered.complete);
      final c = await _client(door.port, tls);
      final s = await delivered.future;
      final got = Completer<void>();
      final sub = s.listen((_) {
        if (!got.isCompleted) got.complete();
      }, onError: (Object _) {});
      c.add(_partial);
      await c.flush();
      await got.future.timeout(const Duration(seconds: 5));
      await sub.cancel();
      await Future<void>.delayed(_deadline * 2);
      // ignore: avoid_print
      print('CLOCK-RETIRE path=cancel door=$name cuts=${door.cuts}');
      expect(door.cuts, 0, reason: 'no cut on a socket its consumer left');
      c.destroy();
      s.destroy();
    });

    test('$name: the clock retires when the peer closes', () async {
      final door = await open();
      addTearDown(door.close);
      final delivered = Completer<Socket>();
      door.delivered.listen(delivered.complete);
      final c = await _client(door.port, tls);
      final s = await delivered.future;
      final got = Completer<void>();
      s.listen((_) {
        if (!got.isCompleted) got.complete();
      }, onError: (Object _) {});
      c.add(_partial);
      await c.flush();
      await got.future.timeout(const Duration(seconds: 5));
      await c.close();
      await Future<void>.delayed(_deadline * 2);
      // ignore: avoid_print
      print('CLOCK-RETIRE path=peer-close door=$name cuts=${door.cuts}');
      expect(door.cuts, 0, reason: 'no cut on a connection its peer closed');
      s.destroy();
    });

    test('$name: the clock retires when the consumer destroys the '
        'socket', () async {
      final door = await open();
      addTearDown(door.close);
      final delivered = Completer<Socket>();
      door.delivered.listen(delivered.complete);
      final c = await _client(door.port, tls);
      final s = await delivered.future;
      final got = Completer<void>();
      s.listen((_) {
        if (!got.isCompleted) got.complete();
      }, onError: (Object _) {});
      c.add(_partial);
      await c.flush();
      await got.future.timeout(const Duration(seconds: 5));
      s.destroy();
      await Future<void>.delayed(_deadline * 2);
      // ignore: avoid_print
      print('CLOCK-RETIRE path=destroy door=$name cuts=${door.cuts}');
      expect(door.cuts, 0, reason: 'no cut on a socket already destroyed');
      c.destroy();
    });

    // المستهلك الموقوف (HttpServer يوقف المقبس ما دام جسمٌ لم يُقرأ):
    // حدث الإتمام لا يُسلَّم لمشترك موقوف، فلا إلغاء يستر غياب التقاعد
    // في مساري إغلاق النظير والهدم - كلٌّ يُشهد وحده هنا
    for (final path in ['peer-close', 'destroy']) {
      test('$name: the clock retires on $path while the consumer is '
          'paused', () async {
        final door = await open();
        addTearDown(door.close);
        final delivered = Completer<Socket>();
        door.delivered.listen(delivered.complete);
        final c = await _client(door.port, tls);
        final s = await delivered.future;
        final got = Completer<void>();
        final sub = s.listen((_) {
          if (!got.isCompleted) got.complete();
        }, onError: (Object _) {});
        c.add(_partial);
        await c.flush();
        await got.future.timeout(const Duration(seconds: 5));
        sub.pause();
        if (path == 'peer-close') {
          await c.close();
        } else {
          s.destroy();
        }
        await Future<void>.delayed(_deadline * 2);
        // ignore: avoid_print
        print('CLOCK-RETIRE path=$path-paused door=$name cuts=${door.cuts}');
        if (path == 'peer-close') {
          // الإيقاف يعطّل أحداث القراءة، والترويسات ناقصة. على 3.12 فما
          // فوق لا يُرى إغلاق النظير فيقطع الموعد مرة واحدة (وهو صحيح:
          // الموعد يحدّ الاتصال الموقوف أيضاً)؛ وعلى 3.8 يصل readClosed
          // رغم الإيقاف فتتقاعد الساعة بلا قطع (logs/g2). الثابت في
          // الحالين: لا يُعدّ القطع مرتين
          expect(door.cuts, lessThanOrEqualTo(1), reason: 'cut at most once');
        } else {
          expect(door.cuts, 0, reason: 'no cut after destroy (paused)');
        }
        await sub.cancel();
        c.destroy();
        s.destroy();
      });
    }

    // مستهلك لم يشترك بعد: إغلاق الدفق لا يبلغ أحداً فلا إلغاء يستر غياب
    // التقاعد في مسار إغلاق النظير - هذا شاهده المنفرد
    test('$name: the clock retires on peer close before the consumer '
        'listens', () async {
      final door = await open();
      addTearDown(door.close);
      final delivered = Completer<Socket>();
      door.delivered.listen(delivered.complete);
      final c = await _client(door.port, tls);
      final s = await delivered.future;
      c.add(_partial);
      await c.flush();
      await c.close();
      await Future<void>.delayed(_deadline * 2);
      // ignore: avoid_print
      print(
        'CLOCK-RETIRE path=peer-close-unlistened door=$name '
        'cuts=${door.cuts}',
      );
      expect(door.cuts, 0, reason: 'no cut on a connection its peer closed');
      s.destroy();
    });
  }
}
