// شاهدان على الخادم الحقيقي بالبابين العادي والآمن: سطر
// Content-Length مبطّن بمسافات فوق 256 بايتاً (يقبله dart:io بعد طرح
// المسافات) -
// * الأول: جسمه يُقطّر أبطأ من موعد الترويسات (والمضيف رفع bodyTimeout كما
//   توصي SECURITY.md للرفع البطيء) - يكتمل الرد 200 ولا يُقطع الطلب
//   الشرعي في منتصف جسمه.
// * الثاني: جسمه سريع، ثم يسكت العميل أكثر من ضعفي موعد الترويسات على
//   الاتصال المُبقى - الاتصال يبقى تحت مهلة الخمول ويخدم طلباً ثانياً.
// على الشيفرة السابقة: يُقطع الأول بلا رد بعد الموعد من أول بايت جسم،
// ويُقطع الثاني عند الموعد بعد الرد الأول.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data' show BytesBuilder;

import 'package:localhost_bridge/localhost_bridge.dart';
import 'package:test/test.dart';

import 'support/tls_cert.dart';

const _t64 = 'b7e2c94a1f3d5068e9a2c4b1d7f8e3056a9c2e5f8b1d7a04c6e9f2d5a8b3c1e7';
const _body = '{"data":["PRINT 1"]}';
const _headerDeadline = Duration(seconds: 1);

var _seq = 0;

Future<LocalIntakeServer> _start({required bool tls}) async {
  final srv = LocalIntakeServer(
    telemetry: const SilentTelemetry(),
    correlationIdGenerator: () => 'long-line-${_seq++}',
    onCommand: (_) async => const CommandOutcome(ok: true),
    protection: IntakeProtection(telemetry: const SilentTelemetry())
      ..update(
        policy: const OriginPolicy(allowed: ['https://portal.example']),
        token: _t64,
      ),
    config: BridgeConfig(
      headerTimeout: _headerDeadline,
      bodyTimeout: const Duration(seconds: 12),
      securityContext: tls ? tlsContext() : null,
    ),
  );
  await srv.start(preferredPort: 0);
  return srv;
}

String _head(String host, {required bool padded}) =>
    'POST / HTTP/1.1\r\n'
    'Host: $host\r\n'
    'Origin: https://portal.example\r\n'
    'Content-Type: application/json\r\n'
    'X-Bridge-Token: $_t64\r\n'
    'Content-Length:${padded ? ' ' * 150 : ' '}${_body.length}'
    '${padded ? ' ' * 150 : ''}\r\n'
    '\r\n';

/// Reads successive replies from one connection.
class _Replies {
  _Replies(Socket s) {
    s.listen(
      (chunk) {
        _buf.add(chunk);
        _pump();
      },
      onDone: () {
        _closed = true;
        _pump();
      },
      onError: (Object _) {
        _closed = true;
        _pump();
      },
    );
  }

  final BytesBuilder _buf = BytesBuilder(copy: true);
  bool _closed = false;
  Completer<String>? _want;

  bool get closed => _closed;

  Future<String> next() {
    _want = Completer<String>();
    _pump();
    return _want!.future.timeout(const Duration(seconds: 15));
  }

  void _pump() {
    final want = _want;
    if (want == null || want.isCompleted) return;
    final text = latin1.decode(_buf.toBytes(), allowInvalid: true);
    final sep = text.indexOf('\r\n\r\n');
    if (sep >= 0) {
      final head = text.substring(0, sep);
      final cl = RegExp(
        r'content-length:\s*(\d+)',
        caseSensitive: false,
      ).firstMatch(head);
      int? end;
      if (cl != null) {
        final e = sep + 4 + int.parse(cl.group(1)!);
        if (text.length >= e) end = e;
      } else {
        final z = text.indexOf('0\r\n\r\n', sep + 4);
        if (z >= 0) end = z + 5;
      }
      if (end != null) {
        final reply = text.substring(0, end);
        final rest = _buf.toBytes().sublist(end);
        _buf.clear();
        _buf.add(rest);
        want.complete(reply);
        return;
      }
    }
    if (_closed) {
      want.completeError(
        StateError('the connection closed before the reply completed'),
      );
    }
  }
}

int? _status(String reply) =>
    int.tryParse(reply.split('\r\n').first.split(' ')[1]);

Future<Socket> _connect(LocalIntakeServer srv, bool tls) async {
  final s = tls
      ? await SecureSocket.connect(
          '127.0.0.1',
          srv.port,
          onBadCertificate: (cert) => true,
        )
      : await Socket.connect(InternetAddress.loopbackIPv4, srv.port);
  unawaited(s.done.catchError((Object _) => s));
  s.setOption(SocketOption.tcpNoDelay, true);
  return s;
}

void main() {
  for (final tls in [false, true]) {
    final door = tls ? 'secure' : 'plain';

    test(
      'a padded Content-Length line over 256 bytes with a body dripped '
      'slower than the header deadline is served 200 on the $door door',
      () async {
        final srv = await _start(tls: tls);
        addTearDown(srv.stop);
        final s = await _connect(srv, tls);
        final replies = _Replies(s);
        final head = _head('127.0.0.1:${srv.port}', padded: true);
        expect(
          head
              .split('\r\n')
              .firstWhere((l) => l.startsWith('Content-Length'))
              .length,
          greaterThan(256),
        );
        s.add(utf8.encode(head));
        await s.flush();
        final sw = Stopwatch()..start();
        // قطرة كل 150 ms: 20 بايتاً = 3 ث، أي ثلاثة أضعاف موعد الترويسات
        for (final b in utf8.encode(_body)) {
          await Future<void>.delayed(const Duration(milliseconds: 150));
          // الاتصال المقطوع ينهي التقطير: الفشل يُقرأ من الرد لا من مهلة
          if (replies.closed) break;
          try {
            s.add([b]);
            await s.flush().timeout(const Duration(seconds: 2));
          } catch (_) {
            break;
          }
        }
        final reply = await replies.next();
        // ignore: avoid_print
        print(
          'LONG-LINE-SLOW-BODY door=$door status=${_status(reply)} '
          'drip_ms=${sw.elapsedMilliseconds}',
        );
        expect(
          _status(reply),
          200,
          reason:
              'the scanner must frame the padded Content-Length the way '
              'dart:io does - the dripped body is body, not the next '
              "request's headers, so no header deadline runs over it",
        );
        s.destroy();
      },
      timeout: const Timeout(Duration(seconds: 40)),
    );

    test('after a 200 on a padded Content-Length line the kept-alive '
        'connection outlives twice the header deadline and serves a second '
        'request on the $door door', () async {
      final srv = await _start(tls: tls);
      addTearDown(srv.stop);
      final s = await _connect(srv, tls);
      final replies = _Replies(s);
      final host = '127.0.0.1:${srv.port}';
      s.add(utf8.encode('${_head(host, padded: true)}$_body'));
      expect(_status(await replies.next()), 200);
      await Future<void>.delayed(_headerDeadline * 2.5);
      s.add(utf8.encode('${_head(host, padded: false)}$_body'));
      final second = await replies.next();
      // ignore: avoid_print
      print('LONG-LINE-KEPT-ALIVE door=$door second=${_status(second)}');
      expect(
        _status(second),
        200,
        reason:
            'a silent kept-alive connection carries no header clock - it '
            'stays under the idle timeout and is never cut at the header '
            'deadline for silence',
      );
      s.destroy();
    }, timeout: const Timeout(Duration(seconds: 40)));
  }
}
