// قواعد الجسم المقطّع كما يقرؤها dart:io (http_parser: CHUNK_SIZE وما
// يليها)، والفاحص يتبعها بايتاً ببايت: سطر حجم فارغ يُقرأ صفراً، وCR لا
// يليه إلا LF، وبعد قطعة الصفر CR* ثم LF - ولا ترويسات ختامية. كل حالة
// تُشهد مرتين: جدولاً على الفاحص (دفعة واحدة وبايتاً ببايت)، ثم حياً
// على محلل SDK الجاري نفسه مع طلب حارس بعدها على الاتصال ذاته.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:localhost_bridge/src/header_watchdog_feed.dart';
import 'package:test/test.dart';

// 'end': الطلب ينتهي عند آخر بايت، والحارس بعده يُخدم.
// 'error': dart:io يفشل الطلب ويغلق الاتصال؛ الفاحص ينهي الدورة.
const _bodies = <(String, String, String)>[
  ('plain CRLF chunks', '5\r\nhello\r\n0\r\n\r\n', 'end'),
  ('LF-only chunks', '5\nhello\n0\n\n', 'end'),
  ('empty size line reads as zero (CRLF)', '\r\n\r\n', 'end'),
  ('empty size line reads as zero (LF)', '\n\n', 'end'),
  ('empty size with an extension', ';x=y\r\n\r\n', 'end'),
  ('extension on a data chunk', '5;a=b\r\nhello\r\n0\r\n\r\n', 'end'),
  (
    'hex size in both cases',
    'A\r\n0123456789\r\na\r\n0123456789\r\n0\r\n\r\n',
    'end',
  ),
  ('leading zeros in the size', '00000005\r\nhello\r\n0\r\n\r\n', 'end'),
  ('repeated CR after the zero chunk', '0\r\n\r\r\r\n', 'end'),
  ('CR CR LF after the size', '5\r\r\nhello\r\n0\r\n\r\n', 'error'),
  ('CR then a digit in the size', '5\r5\nhello\r\n0\r\n\r\n', 'error'),
  ('CR CR LF after the data', '5\r\nhello\r\r\n0\r\n\r\n', 'error'),
  ('CR inside an extension', '5;a\rb\r\nhello\r\n0\r\n\r\n', 'error'),
  ('a space after the size', '5 \r\nhello\r\n0\r\n\r\n', 'error'),
  ('a trailer after the zero chunk', '0\r\nX-T: y\r\n\r\n', 'error'),
  ('a size past 0x7FFFFFFF', '80000000\r\n', 'error'),
];

String _state(HeaderTracker t) => t.retired
    ? 'retired'
    : t.betweenRequests
    ? 'between'
    : t.clockArmed
    ? 'armed'
    : 'body';

void _feed(HeaderTracker t, String s, bool byteWise) {
  final bytes = latin1.encode(s);
  if (!byteWise) return t.track(Uint8List.fromList(bytes));
  for (final b in bytes) {
    t.track(Uint8List.fromList([b]));
  }
}

const _head =
    'POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n';

void main() {
  for (final (id, body, want) in _bodies) {
    for (final d in FramingDialect.values) {
      for (final byteWise in [false, true]) {
        test('$id - $d${byteWise ? ' (byte by byte)' : ''}', () {
          final t = HeaderTracker(
            deadline: const Duration(hours: 1),
            onCut: () {},
            dialect: d,
          );
          _feed(t, _head, byteWise);
          expect(_state(t), 'body', reason: '$id: the chunked body follows');
          _feed(t, body, byteWise);
          expect(
            _state(t),
            'between',
            reason: want == 'end'
                ? '$id: the cycle ends exactly at the last byte'
                : '$id: dart:io refuses here and closes - the cycle ends',
          );
          if (want == 'end') {
            // ولا يُختم الطلب قبل آخر بايت
            final t2 = HeaderTracker(
              deadline: const Duration(hours: 1),
              onCut: () {},
              dialect: d,
            );
            _feed(t2, _head, byteWise);
            _feed(t2, body.substring(0, body.length - 1), byteWise);
            expect(_state(t2), 'body', reason: '$id: one byte short');
            t2.retire();
          }
          t.retire();
        });
      }
    }
  }

  test('live: the running SDK parser agrees with every verdict', () async {
    final paths = <String>[];
    final srv = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => srv.close(force: true));
    srv.listen((req) async {
      try {
        await req.drain<void>();
      } catch (_) {}
      paths.add('${req.method} ${req.uri.path}');
      try {
        req.response.write('ok');
        await req.response.close();
      } catch (_) {}
    });
    final rows = <String>[];
    var i = 0;
    for (final (id, body, want) in _bodies) {
      i++;
      paths.clear();
      final s = await Socket.connect(InternetAddress.loopbackIPv4, srv.port);
      final closed = Completer<void>();
      s.listen(
        (_) {},
        onDone: () => closed.isCompleted ? null : closed.complete(),
        onError: (Object _) => closed.isCompleted ? null : closed.complete(),
      );
      final sentinel = 'GET /sentinel$i HTTP/1.1\r\nHost: h\r\n\r\n';
      s.add(latin1.encode('$_head$body$sentinel'));
      await s.flush().catchError((Object _) => s);
      final sw = Stopwatch()..start();
      while (sw.elapsedMilliseconds < 1500 &&
          !paths.contains('GET /sentinel$i') &&
          !closed.isCompleted) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      s.destroy();
      final sdk = paths.contains('GET /sentinel$i')
          ? 'end'
          : closed.isCompleted
          ? 'error'
          : 'waiting';
      rows.add('$id: want=$want sdk=$sdk');
    }
    for (final r in rows) {
      // ignore: avoid_print
      print('CHUNK-PARITY ${Platform.version.split(' ').first} $r');
    }
    expect(
      rows.where((r) {
        final m = RegExp(r'want=(\w+) sdk=(\w+)').firstMatch(r)!;
        return m[1] != m[2];
      }),
      isEmpty,
    );
  });
}
