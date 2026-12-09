// شاهد تطابق التأطير بين فاحص الترويسات ومحلل dart:io:
// لكل شكل طلبٍ قراره المتوقع في كل جيل من
// أجيال المحلل الثلاثة (FramingDialect) مستخرجاً من مصدر SDK، ثم شاهد
// تفاضلي حيّ يقارن الفاحص بمحلل SDK الجاري نفسه على مجموعة ثابتة
// وعشوائية مبذورة من الأشكال.
//
// القرار يُقرأ من حالة الفاحص بعد تغذيته:
// * cl:N  - بعد الترويسات الساعة منزوعة (طور جسم)، وبعد N بايتاً بين
//           طلبين.
// * chunked - بعد الترويسات الساعة منزوعة، وبعد جسم مقطّع كامل بين
//           طلبين.
// * none  - بين طلبين فور مُنهي الترويسات (طلب بلا جسم، أو طلبٌ يرفضه
//           dart:io ويغلق اتصاله).
// * upgrade - الفاحص متقاعد.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:localhost_bridge/src/header_watchdog_feed.dart';
import 'package:test/test.dart';

const _e = FramingDialect.exactValue;
const _a = FramingDialect.anyToken;
const _l = FramingDialect.lastToken;

final String _sp300 = ' ' * 300;
final String _tab300 = '\t' * 300;
const String _chunkedBody = '5\r\nhello\r\n0\r\n\r\n';

class _Case {
  const _Case(this.id, this.headers, this.expect);
  final String id;
  final String headers; // أسطر الترويسة موصولة بـCRLF دون سطر النهاية
  final Map<FramingDialect, String> expect;
}

Map<FramingDialect, String> _all(String v) => {_e: v, _a: v, _l: v};

final List<_Case> _cases = [
  // سطر Content-Length مبطّن فوق 256 بايتاً
  _Case(
    'CL padded with 300 spaces each side',
    'Content-Length:${_sp300}5$_sp300',
    _all('cl:5'),
  ),
  _Case('CL tab-padded', 'Content-Length:${_tab300}5$_tab300', _all('cl:5')),
  _Case(
    'CL with 300 leading zeros',
    'Content-Length: ${'0' * 300}5',
    _all('cl:5'),
  ),
  _Case(
    'TE padded chunked',
    'Transfer-Encoding:${_sp300}chunked$_sp300',
    _all('chunked'),
  ),
  _Case(
    'TE long coding list ending in chunked',
    'Transfer-Encoding: ${List.filled(60, 'gzip').join(', ')}, chunked',
    {_e: 'none', _a: 'chunked', _l: 'chunked'},
  ),
  _Case(
    'Connection padded keep-alive, Upgrade',
    'Connection: keep-alive, Upgrade$_sp300',
    _all('upgrade'),
  ),
  _Case(
    'padded non-framing line before a short CL',
    'Content-Type: text/plain$_sp300\r\nContent-Length: 5',
    _all('cl:5'),
  ),
  // Transfer-Encoding مطويّ (obs-fold)
  _Case('TE folded onto the next line', 'Transfer-Encoding:\r\n chunked', {
    _e: 'none',
    _a: 'chunked',
    _l: 'chunked',
  }),
  _Case('TE folded after a comma', 'Transfer-Encoding: gzip,\r\n\tchunked', {
    _e: 'none',
    _a: 'chunked',
    _l: 'chunked',
  }),
  // Content-Length مكرر - مساوٍ أو مخالف: dart:io يرفض الطلب ويغلق
  _Case(
    'CL twice, equal',
    'Content-Length: 5\r\nContent-Length: 5',
    _all('none'),
  ),
  _Case(
    'CL twice, different',
    'Content-Length: 5\r\nContent-Length: 9',
    _all('none'),
  ),
  // سطرا TE: chunked ثم gzip
  _Case(
    'TE chunked then TE gzip',
    'Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip',
    {_e: 'chunked', _a: 'chunked', _l: 'none'},
  ),
  // Content-Length مع TE غير chunked
  _Case('CL then TE gzip', 'Content-Length: 5\r\nTransfer-Encoding: gzip', {
    _e: 'cl:5',
    _a: 'cl:5',
    _l: 'none',
  }),
  _Case(
    'CL then TE identity',
    'Content-Length: 5\r\nTransfer-Encoding: identity ',
    {_e: 'cl:5', _a: 'cl:5', _l: 'none'},
  ),
  _Case(
    'TE gzip then CL (not added by the older parsers)',
    'Transfer-Encoding: gzip\r\nContent-Length: 5',
    _all('none'),
  ),
  // حدود المجزئات
  _Case('TE gzip, chunked', 'Transfer-Encoding: gzip, chunked', {
    _e: 'none',
    _a: 'chunked',
    _l: 'chunked',
  }),
  _Case('TE chunked, gzip', 'Transfer-Encoding: chunked, gzip', {
    _e: 'none',
    _a: 'chunked',
    _l: 'none',
  }),
  _Case(
    'TE chunked then an empty TE line',
    'Transfer-Encoding: chunked\r\nTransfer-Encoding:',
    _all('chunked'),
  ),
  _Case('TE chunked with two trailing commas', 'Transfer-Encoding: chunked,,', {
    _e: 'none',
    _a: 'chunked',
    _l: 'none',
  }),
  _Case(
    'TE Chunked in capitals',
    'Transfer-Encoding: CHUNKED',
    _all('chunked'),
  ),
  _Case(
    'Connection upgrade with a space before the comma',
    'Connection: upgrade , keep-alive',
    {_e: 'none', _a: 'none', _l: 'upgrade'},
  ),
  _Case('Connection folded upgrade', 'Connection:\r\n upgrade', {
    _e: 'upgrade',
    _a: 'upgrade',
    _l: 'none',
  }),
  _Case(
    'CL folded into two digit groups (refused by dart:io)',
    'Content-Length: 5\r\n 0',
    _all('none'),
  ),
  _Case('CL with a sign (refused)', 'Content-Length: +5', _all('none')),
  _Case(
    'CL of 16 significant digits (too large on 3.13+)',
    'Content-Length: 1000000000000000',
    {_e: 'cl:1000000000000000', _a: 'cl:1000000000000000', _l: 'none'},
  ),
  _Case(
    'look-alike names are not tracked',
    'Content-Lengthx: 5\r\nTransfer-Encodings: chunked\r\nTE: chunked',
    _all('none'),
  ),
];

class _Verdict {
  _Verdict(this.afterHeaders, this.afterBody);
  final String afterHeaders;
  final String afterBody;
}

String _state(HeaderTracker t) => t.retired
    ? 'retired'
    : t.betweenRequests
    ? 'between'
    : t.clockArmed
    ? 'armed'
    : 'body';

void _feed(HeaderTracker t, List<int> bytes, bool byteWise) {
  if (!byteWise) {
    t.track(Uint8List.fromList(bytes));
    return;
  }
  for (final b in bytes) {
    t.track(Uint8List.fromList([b]));
  }
}

_Verdict _run(String headers, String body, FramingDialect d, bool byteWise) {
  final t = HeaderTracker(
    deadline: const Duration(hours: 1),
    onCut: () {},
    dialect: d,
  );
  _feed(
    t,
    latin1.encode('POST / HTTP/1.1\r\nHost: h\r\n$headers\r\n\r\n'),
    byteWise,
  );
  final afterHeaders = _state(t);
  _feed(t, latin1.encode(body), byteWise);
  final afterBody = _state(t);
  t.retire();
  return _Verdict(afterHeaders, afterBody);
}

void _expectFraming(_Case c, FramingDialect d, bool byteWise) {
  final want = c.expect[d]!;
  if (want == 'upgrade') {
    final v = _run(c.headers, '', d, byteWise);
    expect(v.afterHeaders, 'retired', reason: '${c.id} on $d: upgrade');
    return;
  }
  if (want == 'none') {
    final v = _run(c.headers, '', d, byteWise);
    expect(
      v.afterHeaders,
      'between',
      reason: '${c.id} on $d: the request carries no body for this parser',
    );
    return;
  }
  final declared = want == 'chunked' ? 0 : int.parse(want.substring(3));
  if (declared > 1 << 20) {
    // جسم معلن ضخم: يكفي أن الساعة منزوعة بعد الترويسات وبعد مئة بايت
    final v = _run(c.headers, 'x' * 100, d, byteWise);
    expect(v.afterHeaders, 'body', reason: '${c.id} on $d: body follows');
    expect(v.afterBody, 'body', reason: '${c.id} on $d: body continues');
    return;
  }
  final body = want == 'chunked' ? _chunkedBody : 'x' * declared;
  final v = _run(c.headers, body, d, byteWise);
  expect(
    v.afterHeaders,
    'body',
    reason:
        '${c.id} on $d: the body ($want) follows - no header clock may '
        'run over it, or a slow legitimate body is cut mid-request',
  );
  expect(
    v.afterBody,
    'between',
    reason: '${c.id} on $d: the cycle ends exactly at the body end ($want)',
  );
}

String _sentinel(int i) => 'GET /sentinel$i HTTP/1.1\r\nHost: h\r\n\r\n';

/// What the running SDK's own parser does with [request] followed by a
/// sentinel request on one connection: 'served' when the sentinel was
/// served (framing ended exactly at the end of [request]), 'waiting' when
/// the first request was served and the connection is still reading,
/// 'closed' when the parser refused or closed.
Future<String> _sdkFraming(
  HttpServer srv,
  List<String> paths,
  List<int> request,
  int index,
) async {
  paths.clear();
  final s = await Socket.connect(InternetAddress.loopbackIPv4, srv.port);
  final closed = Completer<void>();
  s.listen(
    (_) {},
    onDone: () => closed.isCompleted ? null : closed.complete(),
    onError: (Object _) => closed.isCompleted ? null : closed.complete(),
  );
  s.add(request);
  s.add(latin1.encode(_sentinel(index)));
  await s.flush().catchError((Object _) => s);
  final sw = Stopwatch()..start();
  while (sw.elapsedMilliseconds < 400 &&
      !paths.contains('GET /sentinel$index') &&
      !closed.isCompleted) {
    await Future<void>.delayed(const Duration(milliseconds: 10));
  }
  s.destroy();
  if (paths.contains('GET /sentinel$index')) return 'served';
  if (closed.isCompleted) return 'closed';
  return paths.isEmpty ? 'closed' : 'waiting';
}

/// A deterministic corpus of request shapes around the framing headers.
List<List<int>> _corpus(int seed, int count) {
  final r = Random(seed);
  String pad() => r.nextInt(4) == 0
      ? List.generate(
          250 + r.nextInt(100),
          (_) => r.nextBool() ? ' ' : '\t',
        ).join()
      : ' ' * r.nextInt(3);
  const te = [
    'chunked',
    'Chunked',
    'gzip',
    'gzip, chunked',
    'chunked, gzip',
    'chunked,',
    'chunked,,',
    'identity',
    '',
    'ab   chunked',
    'chunked\x0b',
    '\xa0chunked',
    ',chunked',
    'chun ked',
    'gzip ,chunked',
  ];
  const co = [
    'keep-alive',
    'upgrade',
    'keep-alive, Upgrade',
    'upgrade , x',
    ' upgrade',
    'up grade',
  ];
  final out = <List<int>>[];
  for (var i = 0; i < count; i++) {
    final lines = <String>[];
    int? cl;
    final chunkedBody = r.nextBool();
    for (var k = 0, n = 1 + r.nextInt(3); k < n; k++) {
      switch (r.nextInt(8)) {
        case 0 || 1 || 2:
          cl = r.nextInt(3) == 0 ? 0 : 5 + r.nextInt(10);
          final zeros = r.nextInt(5) == 0 ? '0' * r.nextInt(300) : '';
          lines.add(
            r.nextInt(6) == 0
                ? 'Content-Length:${pad()}\r\n $zeros$cl${pad()}'
                : 'Content-Length:${pad()}$zeros$cl${pad()}',
          );
        case 3 || 4 || 5:
          final v = te[r.nextInt(te.length)];
          lines.add(
            r.nextInt(5) == 0
                ? 'Transfer-Encoding:${pad()}\r\n\t$v${pad()}'
                : 'Transfer-Encoding:${pad()}$v${pad()}',
          );
        case 6:
          lines.add('Connection:${pad()}${co[r.nextInt(co.length)]}${pad()}');
        default:
          lines.add('Cookie: ${'c' * r.nextInt(400)}');
      }
    }
    final body = chunkedBody ? _chunkedBody : 'x' * (cl ?? 0);
    out.add(
      latin1.encode(
        'POST /c$i HTTP/1.1\r\nHost: h\r\n${lines.join('\r\n')}\r\n\r\n$body',
      ),
    );
  }
  return out;
}

void main() {
  group('per-dialect framing verdicts', () {
    for (final c in _cases) {
      for (final d in FramingDialect.values) {
        for (final byteWise in [false, true]) {
          test('${c.id} - $d${byteWise ? ' (byte by byte)' : ''}', () {
            _expectFraming(c, d, byteWise);
          });
        }
      }
    }
  });

  test('the dialect follows the SDK generation', () {
    expect(framingDialectFor('3.8.0 (stable)'), _e);
    expect(framingDialectFor('3.11.4 (stable)'), _e);
    expect(framingDialectFor('3.12.0 (stable)'), _a);
    expect(framingDialectFor('3.13.0 (stable)'), _l);
    expect(framingDialectFor('3.14.1 (stable) (Tue Nov 17 2026)'), _l);
    expect(framingDialectFor('4.0.0-1.0.dev'), _l);
    expect(framingDialectFor('garbage'), _l);
  });

  test('the scanner reserves no line buffer for a 16 KiB padded CL line', () {
    final t = HeaderTracker(deadline: const Duration(hours: 1), onCut: () {});
    t.track(
      Uint8List.fromList(
        latin1.encode('POST / HTTP/1.1\r\nContent-Length:${' ' * 16384}'),
      ),
    );
    expect(t.candidateReservedBytes, 0);
    t.retire();
  });

  test('live differential: the scanner ends every request where the running '
      'SDK parser does (${hostFramingDialect.name})', () async {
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
    final shapes = <List<int>>[
      for (final c in _cases)
        latin1.encode(
          'POST /f HTTP/1.1\r\nHost: h\r\n${c.headers}\r\n\r\n'
          '${switch (c.expect[hostFramingDialect]!) {
            'chunked' => _chunkedBody,
            final s when s.startsWith('cl:') && s.length < 8 => 'x' * int.parse(s.substring(3)),
            _ => '',
          }}',
        ),
      ..._corpus(20261128, 160),
    ];
    final tally = <String, int>{};
    final mismatches = <String>[];
    for (var i = 0; i < shapes.length; i++) {
      final shape = shapes[i];
      final sdk = await _sdkFraming(srv, paths, shape, i);
      final t = HeaderTracker(deadline: const Duration(hours: 1), onCut: () {});
      t.track(Uint8List.fromList(shape));
      final afterShape = _state(t);
      t.track(Uint8List.fromList(latin1.encode(_sentinel(i))));
      final afterSentinel = _state(t);
      t.retire();
      final key = '$sdk/$afterShape';
      tally[key] = (tally[key] ?? 0) + 1;
      final ok = switch (sdk) {
        // الإطار انتهى عند نهاية الشكل: الفاحص بين طلبين بعده وبعد الحارس
        // (أو متقاعد إن كان ترقية - dart:io يغلق بعد ردّ الترقية)
        'served' => afterShape == 'between' && afterSentinel == 'between',
        // المحلل ما زال يقرأ جسماً: لا ساعة ترويسات فوقه
        'waiting' => afterSentinel == 'body' || afterSentinel == 'retired',
        _ => true,
      };
      if (!ok) {
        mismatches.add(
          'sdk=$sdk scanner=$afterShape/$afterSentinel '
          '${jsonEncode(latin1.decode(shape))}',
        );
      }
    }
    // ignore: avoid_print
    print(
      'FRAMING-PARITY dialect=${hostFramingDialect.name} shapes=${shapes.length} tally=$tally mismatches=${mismatches.length}',
    );
    for (final m in mismatches.take(10)) {
      // ignore: avoid_print
      print('FRAMING-MISMATCH $m');
    }
    expect(mismatches, isEmpty);
  }, timeout: const Timeout(Duration(minutes: 3)));
}
