// شاهد ربط الجسم بالتوقيع: الإثبات لا يثبت طلباً بلا بايتاته —
// التوقيع على تجزئة الجسم يعبر، وبايتات أخرى تُرفض بلا أثر، وتوقيع
// أمر القناة المقترن فرادى يحرسه ذاكرة الإعادة نفسها. البناة بدوال
// الهضم نفسها كما يبنيها كود الصفحة: الطابع من ساعة الجدار (نافذة
// الانحراف تُقاس عليها)، والمفتاح بايتات التوكن الخام مفكوكة من الhex.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:localhost_bridge/localhost_bridge.dart';
import 'package:localhost_bridge/src/digest.dart'
    show hexEncode, hmacSha256, sha256;

const _t64 = 'a3f1c52e94b7d068f5e2a9c4b1d7e8036f9a2c5e8b1d7f04a6c9e2d5f8b3a1c7';
const _origin = 'https://portal.example';

// سبب تخطي شهود القناة على SDK لا تعرف dart:io سقف نقلها: القناة
// ترفض التسلح عند البناء بلا سقف ذاكرة، فمشاهد القناة وحدها تتخطى
// بمسمّى صادق وكل شهود الباب والتركيب والتلقيمة تجري كاملة
final String? _channelSkip = LocalIntakeServer.wsTransportCeilingSupported
    ? null
    : 'the channel refuses to arm without a transport ceiling below '
          'Dart 3.13 - the channel witnesses ride the channel';

String _bodySha(String body) => hexEncode(sha256(utf8.encode(body)));

// يُقترن أصلاً مؤهلاً ويعيد الثنائية الصادرة — الحصة المدرجة خيار
// لأن شاهد الأثر يحتاج حصة حقيقية تُعدّ ما استُهلك منها فعلاً،
// والساعة المحقونة خيار لشاهد دوران نافذة الحصة
Future<(IntakeProtection, String, String)> _paired({
  int listedQuota = 0,
  int Function()? nowMs,
}) async {
  final protection =
      IntakeProtection(telemetry: const SilentTelemetry(), nowMs: nowMs)
        ..update(
          policy: OriginPolicy(
            allowed: [_origin],
            requireOriginWithToken: true,
            listedPerOriginPerMinute: listedQuota,
          ),
          token: _t64,
        )
        ..enablePairing(onPairingRequest: (request) => true);
  final offer = protection.startPairing();
  final out = await protection.pair(origin: _origin, code: offer.code);
  if (out.rejection != null || out.token == null || out.pairingId == null) {
    throw StateError('witness setup failed: ${out.rejection?.code}');
  }
  return (protection, out.token!, out.pairingId!);
}

// ترويسة التوقيع بنفس طريقة الصفحة حرفا — والcanonical بسطر الجسم
// الأخير: ما يوقَّع هو ما يُحكَم عليه
String _sign({
  required String token,
  required String pairingId,
  String method = 'POST',
  String path = '/',
  String correlationId = '',
  String body = '',
}) {
  final stamp = DateTime.now().millisecondsSinceEpoch;
  final canonical =
      'v1\n$pairingId\n$stamp\n${method.toUpperCase()}\n$path\n'
      '$correlationId\n${_bodySha(body)}';
  final keyBytes = [
    for (var i = 0; i + 1 < token.length; i += 2)
      int.parse(token.substring(i, i + 2), radix: 16),
  ];
  final signature = hexEncode(hmacSha256(keyBytes, utf8.encode(canonical)));
  return '$pairingId.$stamp.$signature';
}

// إرسال سلكي بجسم حاضر وإثبات حاضر — الباب يقرأ البايتات ويحكم
Future<(int, String)> _post(
  int port, {
  required String body,
  String? proof,
  String? correlationId,
}) async {
  final client = HttpClient();
  try {
    final req = await client.open('POST', '127.0.0.1', port, '/');
    req.headers.set('Origin', _origin);
    if (proof != null) req.headers.set('X-Bridge-Pairing', proof);
    if (correlationId != null) {
      req.headers.set('X-Correlation-Id', correlationId);
    }
    req.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
    req.add(utf8.encode(body));
    final res = await req.close().timeout(const Duration(seconds: 5));
    final text = await res.transform(utf8.decoder).join();
    return (res.statusCode, text);
  } finally {
    client.close(force: true);
  }
}

// قارئ ردود القناة الطويل الأجل: اشتراك واحد يخزن ما وصل قبل
// انتظاره فيلي كل رد بترتيبه عبر نداءات متتابعة، وكل انتظار محدود
// بحدّ صادق لا تعليق
class _Replies {
  final _buf = <String>[];
  final _wakers = <Completer<String>>[];
  bool _closed = false;

  _Replies(WebSocket ws) {
    ws.listen(
      (m) {
        final frame = m as String;
        if (_wakers.isNotEmpty) {
          _wakers.removeAt(0).complete(frame);
        } else {
          _buf.add(frame);
        }
      },
      onDone: () {
        _closed = true;
        for (final w in _wakers) {
          w.completeError(StateError('the channel closed before a reply'));
        }
        _wakers.clear();
      },
      onError: (Object e) {
        for (final w in _wakers) {
          w.completeError(e);
        }
        _wakers.clear();
      },
    );
  }

  Future<String> next({Duration limit = const Duration(seconds: 5)}) {
    if (_buf.isNotEmpty) return Future<String>.value(_buf.removeAt(0));
    if (_closed) {
      return Future<String>.error(
        StateError('the channel closed before a reply'),
      );
    }
    final w = Completer<String>();
    _wakers.add(w);
    return w.future.timeout(limit);
  }
}

// قناة مقترنة مفتوحة: الاعتماد بإثبات فراغ الجسم
Future<(WebSocket, _Replies)> _openPairedChannel(
  int port,
  String token,
  String pairingId, {
  String authCid = 'bind-auth-1',
}) async {
  final ws = await WebSocket.connect(
    'ws://127.0.0.1:$port/ws',
    headers: {'Origin': _origin},
  ).timeout(const Duration(seconds: 5));
  // اعتماد القناة: رسالة بلا جسم أمر فسطر جسمها تجزئة الفراغ
  ws.add(
    jsonEncode({
      'pairing': _sign(
        token: token,
        pairingId: pairingId,
        method: 'WS',
        path: '/ws',
        correlationId: authCid,
      ),
      'correlationId': authCid,
    }),
  );
  return (ws, _Replies(ws));
}

Future<String> _nextReply(_Replies queue) =>
    queue.next().timeout(const Duration(seconds: 5));

LocalIntakeServer _bridge(IntakeProtection pr) => LocalIntakeServer(
  telemetry: const SilentTelemetry(),
  protection: pr,
  onCommand: (_) async => const CommandOutcome(ok: true),
  // القناة لا تُسلَّح حيث سقف النقل غير متاح: التسلح يرفض عند البناء
  // فالتجهيز بالافتراضي بلا مسار قناة يبقي شهود الباب حية على الأرضية
  config: LocalIntakeServer.wsTransportCeilingSupported
      ? const BridgeConfig(wsPath: '/ws')
      : const BridgeConfig(),
);

void main() {
  test('the same proof with a body differing by one byte is refused', () async {
    final (pr, token, pairingId) = await _paired();
    final srv = _bridge(pr);
    final port = await srv.start(preferredPort: 0);
    addTearDown(srv.stop);
    // الشهادة توقّع '["CMX"]' والجسم المرسل يخالفه بايتاً واحداً —
    // الباب يجزئ ما وصل فعلاً فيرفض التوقيع بلا أي أثر
    final proof = _sign(
      token: token,
      pairingId: pairingId,
      correlationId: 'bind-byte-1',
      body: '["CMX"]',
    );
    final (status, text) = await _post(
      port,
      body: '["CMD"]',
      proof: proof,
      correlationId: 'bind-byte-1',
    );
    expect(status, 403, reason: 'one differing byte breaks the signature');
    expect(text, contains('"error":"token_required"'));
  });

  test('the original body is accepted', () async {
    final (pr, token, pairingId) = await _paired();
    final srv = _bridge(pr);
    final port = await srv.start(preferredPort: 0);
    addTearDown(srv.stop);
    final proof = _sign(
      token: token,
      pairingId: pairingId,
      correlationId: 'bind-orig-1',
      body: '["CMD"]',
    );
    final (status, text) = await _post(
      port,
      body: '["CMD"]',
      proof: proof,
      correlationId: 'bind-orig-1',
    );
    expect(status, 200, reason: 'the proof signed the exact body sent');
    expect(text, contains('"ok":true'));
  });

  test('a body-bound proof verifies on the mounted door', () async {
    final (pr, token, pairingId) = await _paired();
    final bridge = LocalIntakeServer(
      telemetry: const SilentTelemetry(),
      protection: pr,
      onCommand: (_) async => const CommandOutcome(ok: true),
    );
    // باب المضيف: خادم dart:io عادي يمرر طلباته للتركيب — الحماية
    // واحدة لا نسخة ثانية، والجسم يقرأ ويحكَم توقيعه فيها كذلك
    final host = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final hostPort = host.port;
    host.listen((request) async {
      await bridge.handleHostRequest(request, hostPort: hostPort);
    });
    addTearDown(host.close);
    final proof = _sign(
      token: token,
      pairingId: pairingId,
      correlationId: 'bind-mount-1',
      body: '["CMD"]',
    );
    final client = HttpClient();
    try {
      final req = await client.open('POST', '127.0.0.1', hostPort, '/');
      req.headers.set('Origin', _origin);
      req.headers.set('X-Bridge-Pairing', proof);
      req.headers.set('X-Correlation-Id', 'bind-mount-1');
      req.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
      req.add(utf8.encode('["CMD"]'));
      final res = await req.close().timeout(const Duration(seconds: 5));
      final text = await res.transform(utf8.decoder).join();
      expect(
        res.statusCode,
        200,
        reason:
            'the mounted door reads the body and judges the signature '
            'against its bytes like the private door',
      );
      expect(text, contains('"ok":true'));
    } finally {
      client.close(force: true);
    }
  });

  test('a body-bound proof verifies on the host feed', () async {
    final (pr, token, pairingId) = await _paired();
    final srv = _bridge(pr);
    final body = '["FEED-CMD"]';
    final proof = _sign(
      token: token,
      pairingId: pairingId,
      correlationId: 'bind-feed-1',
      body: body,
    );
    final good = await srv.acceptHostFeed(
      body: body,
      origin: _origin,
      originTrust: OriginTrustLevel.browserHeader,
      pairingProof: proof,
      correlationId: 'bind-feed-1',
    );
    expect(good.rejection, isNull, reason: 'the feed judges the real body');
    expect(good.command, isNotNull);
    // والمضاد بالشكل نفسه: بايتات مخالفة بايتاً واحداً تُرفض على
    // التلقيمة كذلك — الجسم الحاضر هو الحكم
    final swappedProof = _sign(
      token: token,
      pairingId: pairingId,
      correlationId: 'bind-feed-2',
      body: '["FEED-CMX"]',
    );
    final bad = await srv.acceptHostFeed(
      body: body,
      origin: _origin,
      originTrust: OriginTrustLevel.browserHeader,
      pairingProof: swappedProof,
      correlationId: 'bind-feed-2',
    );
    expect(bad.command, isNull);
    expect(bad.rejection?.code, 'token_required');
  });

  test('a forged body signature leaves no trace: no replay stamp and no '
      'quota seat', () async {
    final (pr, token, pairingId) = await _paired(listedQuota: 1);
    final srv = LocalIntakeServer(
      telemetry: const SilentTelemetry(),
      protection: pr,
      onCommand: (_) async => const CommandOutcome(ok: true),
    );
    final port = await srv.start(preferredPort: 0);
    addTearDown(srv.stop);
    // المزيّف: توقيع على بايتات أخرى يُرسل بجسم الحاضر
    final forged = _sign(
      token: token,
      pairingId: pairingId,
      correlationId: 'bind-forged-1',
      body: '["OTHER"]',
    );
    final (forgedStatus, forgedText) = await _post(
      port,
      body: '["CMD"]',
      proof: forged,
      correlationId: 'bind-forged-1',
    );
    expect(forgedStatus, 403);
    expect(forgedText, contains('"error":"token_required"'));
    // لا طابع إعادة: الإثبات الأسير يمر من تحت بوابة الإعادة (لم
    // يُسوَّ فلم يُسجَّل) فيقرأ token_required ثانية لا إعادة
    final (againStatus, againText) = await _post(
      port,
      body: '["CMD"]',
      proof: forged,
      correlationId: 'bind-forged-1',
    );
    expect(againStatus, 403);
    expect(
      againText,
      contains('"error":"token_required"'),
      reason:
          'the forged proof never settled, so its replay key was never '
          'recorded - it refuses as a signature failure again, not as '
          'a replay',
    );
    expect(againText, isNot(contains('pair_signature_replay')));
    // لا حصة: المقعد الوحيد ما زال حرا للصادق الأول — ثم ينفد به وحده
    final good = _sign(
      token: token,
      pairingId: pairingId,
      correlationId: 'bind-good-1',
      body: '["CMD"]',
    );
    final (goodStatus, goodText) = await _post(
      port,
      body: '["CMD"]',
      proof: good,
      correlationId: 'bind-good-1',
    );
    expect(
      goodStatus,
      200,
      reason:
          'the forged attempts stamped no quota seat - the single listed '
          'seat was still free for the honest proof',
    );
    expect(goodText, contains('"ok":true'));
    final second = _sign(
      token: token,
      pairingId: pairingId,
      correlationId: 'bind-good-2',
      body: '["CMD"]',
    );
    final (secondStatus, secondText) = await _post(
      port,
      body: '["CMD"]',
      proof: second,
      correlationId: 'bind-good-2',
    );
    // الرمز القائم للحصة المدرجة من السجل: 429 مع بقايا النافذة لا 403
    expect(secondStatus, 429);
    expect(
      secondText,
      contains('"error":"origin_rate_limited"'),
      reason:
          'the seat the honest proof took is the only one - the budget '
          'is real, so the absence of traces above is proven',
    );
  });

  test('a channel command signed over other bytes is refused and the '
      'channel stays open', () async {
    final (pr, token, pairingId) = await _paired();
    final srv = _bridge(pr);
    final port = await srv.start(preferredPort: 0);
    addTearDown(srv.stop);
    final (ws, queue) = await _openPairedChannel(port, token, pairingId);
    addTearDown(ws.close);
    // توقيع على بايتات أخرى فوق جسم الحاضر: رفض إطار والقناة باقية
    ws.add(
      jsonEncode({
        'pairing': _sign(
          token: token,
          pairingId: pairingId,
          method: 'WS',
          path: '/ws',
          correlationId: 'bind-ch-swap-1',
          body: '["OTHER"]',
        ),
        'correlationId': 'bind-ch-swap-1',
        'body': '["CMD"]',
      }),
    );
    final reply = await _nextReply(queue);
    expect(reply, contains('"error":"token_required"'));
    // والقناة باقية: أمر صالح بتوقيع جسمه بعينها يجيب بعدها
    ws.add(
      jsonEncode({
        'pairing': _sign(
          token: token,
          pairingId: pairingId,
          method: 'WS',
          path: '/ws',
          correlationId: 'bind-ch-good-1',
          body: '["CMD"]',
        ),
        'correlationId': 'bind-ch-good-1',
        'body': '["CMD"]',
      }),
    );
    final goodReply = await _nextReply(queue);
    expect(
      goodReply,
      contains('"ok":true'),
      reason: 'the refusal was a frame rejection - the channel stayed open',
    );
  }, skip: _channelSkip);

  test('a captured channel command replayed is refused '
      'pair_signature_replay', () async {
    final (pr, token, pairingId) = await _paired();
    final srv = _bridge(pr);
    final port = await srv.start(preferredPort: 0);
    addTearDown(srv.stop);
    final (ws, queue) = await _openPairedChannel(port, token, pairingId);
    addTearDown(ws.close);
    final captured = jsonEncode({
      'pairing': _sign(
        token: token,
        pairingId: pairingId,
        method: 'WS',
        path: '/ws',
        correlationId: 'bind-ch-cap-1',
        body: '["CMD"]',
      ),
      'correlationId': 'bind-ch-cap-1',
      'body': '["CMD"]',
    });
    ws.add(captured);
    final first = await _nextReply(queue);
    expect(first, contains('"ok":true'), reason: 'the command crossed once');
    // الغلاف الأسير يعاد حرفاً: ذاكرة الإعادة تحرس كل أمر فرادى
    ws.add(captured);
    final replay = await _nextReply(queue);
    expect(
      replay,
      contains('"error":"pair_signature_replay"'),
      reason: 'the same command proof never proves twice',
    );
    // والقناة باقية: أمر طازج يجيب بعد الإعادة
    ws.add(
      jsonEncode({
        'pairing': _sign(
          token: token,
          pairingId: pairingId,
          method: 'WS',
          path: '/ws',
          correlationId: 'bind-ch-cap-2',
          body: '["CMD"]',
        ),
        'correlationId': 'bind-ch-cap-2',
        'body': '["CMD"]',
      }),
    );
    final freshReply = await _nextReply(queue);
    expect(freshReply, contains('"ok":true'));
  }, skip: _channelSkip);

  test('a channel command without a proof is refused token_required and '
      'the channel stays open', () async {
    final (pr, token, pairingId) = await _paired();
    final srv = _bridge(pr);
    final port = await srv.start(preferredPort: 0);
    addTearDown(srv.stop);
    final (ws, queue) = await _openPairedChannel(port, token, pairingId);
    addTearDown(ws.close);
    // الغلاف بلا إثبات: token_required من سجل القبول نفسه
    ws.add(
      jsonEncode({'correlationId': 'bind-ch-noproof-1', 'body': '["CMD"]'}),
    );
    final noProof = await _nextReply(queue);
    expect(noProof, contains('"error":"token_required"'));
    // والرسالة الخام القديمة ليست غلافاً أصلاً: bad_request والقناة باقية
    ws.add(jsonEncode(['RAW-CMD']));
    final raw = await _nextReply(queue);
    expect(raw, contains('"error":"bad_request"'));
    // أمر صالح بعد الرفضين: القناة بقيت مفتوحة طوالهما
    ws.add(
      jsonEncode({
        'pairing': _sign(
          token: token,
          pairingId: pairingId,
          method: 'WS',
          path: '/ws',
          correlationId: 'bind-ch-noproof-2',
          body: '["CMD"]',
        ),
        'correlationId': 'bind-ch-noproof-2',
        'body': '["CMD"]',
      }),
    );
    final goodReply = await _nextReply(queue);
    expect(goodReply, contains('"ok":true'));
  }, skip: _channelSkip);

  test('a deferred proof refuses settle until provesBody succeeds', () async {
    final (pr, token, pairingId) = await _paired();
    final proof = _sign(
      token: token,
      pairingId: pairingId,
      correlationId: 'bind-defer-1',
      body: '["CMD"]',
    );
    final a = await pr.admit(
      origin: _origin,
      pairingProof: proof,
      method: 'POST',
      path: '/',
      correlationId: 'bind-defer-1',
    );
    expect(a.acceptedPath, IntakeAdmissionPath.originWithPairedToken);
    expect(
      a.awaitsBodyProof,
      isTrue,
      reason: 'the HTTP door deferred the signature to the body',
    );
    // الحارس: التسوية قبل الإثبات استدعاء خاطئ صارخ لا قبول صامت
    expect(
      () => a.settle(),
      throwsStateError,
      reason:
          'settling before the proof would accept a signature that was '
          'never judged',
    );
    // والإثبات الفاشل لا يفتح التسوية
    expect(a.provesBody(utf8.encode('["OTHER"]')), isFalse);
    expect(() => a.settle(), throwsStateError);
    // الإثبات الصحيح يفتحها والتأثير يهبط فعلاً: مفتاح الإعادة مسجل
    expect(a.provesBody(utf8.encode('["CMD"]')), isTrue);
    a.settle();
    expect(a.rejection, isNull);
    final twin = await pr.admit(
      origin: _origin,
      pairingProof: proof,
      method: 'POST',
      path: '/',
      correlationId: 'bind-defer-1',
    );
    twin.settle();
    expect(
      twin.rejection?.code,
      'pair_signature_replay',
      reason: 'the settle after prove recorded the replay key for real',
    );
  });

  test(
    'provesBody sticks to its success and a settled record proves nothing',
    () async {
      final (pr, token, pairingId) = await _paired();
      final proof = _sign(
        token: token,
        pairingId: pairingId,
        correlationId: 'bind-stick-1',
        body: '["CMD"]',
      );
      final a = await pr.admit(
        origin: _origin,
        pairingProof: proof,
        method: 'POST',
        path: '/',
        correlationId: 'bind-stick-1',
      );
      expect(a.provesBody(utf8.encode('["CMD"]')), isTrue);
      // النجاح لصق بالسجل: نداء لاحق ببايتات أخرى لا ينقض ما ثبت
      expect(
        a.provesBody(utf8.encode('["OTHER"]')),
        isTrue,
        reason: 'a proven fact does not unprove on a later call',
      );
      a.settle();
      // وبعد التسوية لا يثبت السجل شيئاً ولا ينتظر جسماً
      expect(a.awaitsBodyProof, isFalse);
      expect(a.provesBody(utf8.encode('["CMD"]')), isFalse);
    },
  );

  test('a channel command refused by the origin quota reads '
      'origin_rate_limited as a frame and the channel stays open', () async {
    // الحصة المدرجة بميزانية ثلاثة: المصافحة تسوي مقعدها والاعتماد
    // مقعده وكل أمر مقعده كأوامر HTTP — النفاد يُرد إطاراً والقناة
    // تبقى، ودوران النافذة بالساعة المحقونة يجيب الصالح بعدها فيثبت
    // أن القناة كانت حية طوال الرفض
    final clockMs = <int>[DateTime.now().millisecondsSinceEpoch];
    final (pr, token, pairingId) = await _paired(
      listedQuota: 3,
      nowMs: () => clockMs[0],
    );
    final srv = LocalIntakeServer(
      telemetry: const SilentTelemetry(),
      protection: pr,
      nowMs: () => clockMs[0],
      onCommand: (_) async => const CommandOutcome(ok: true),
      // القناة لا تُسلَّح حيث سقف النقل غير متاح (الرفض عند البناء)
      config: LocalIntakeServer.wsTransportCeilingSupported
          ? const BridgeConfig(wsPath: '/ws')
          : const BridgeConfig(),
    );
    final port = await srv.start(preferredPort: 0);
    addTearDown(srv.stop);
    final (ws, queue) = await _openPairedChannel(port, token, pairingId);
    addTearDown(ws.close);
    // الأمر الأول يختم الميزانية كلها ويجيب
    ws.add(
      jsonEncode({
        'pairing': _sign(
          token: token,
          pairingId: pairingId,
          method: 'WS',
          path: '/ws',
          correlationId: 'bind-quota-1',
          body: '["CMD"]',
        ),
        'correlationId': 'bind-quota-1',
        'body': '["CMD"]',
      }),
    );
    final first = await _nextReply(queue);
    expect(first, contains('"ok":true'));
    // الثاني فوق الميزانية: إطار الرفض القائم والقناة باقية
    ws.add(
      jsonEncode({
        'pairing': _sign(
          token: token,
          pairingId: pairingId,
          method: 'WS',
          path: '/ws',
          correlationId: 'bind-quota-2',
          body: '["CMD"]',
        ),
        'correlationId': 'bind-quota-2',
        'body': '["CMD"]',
      }),
    );
    final refused = await _nextReply(queue);
    expect(refused, contains('"error":"origin_rate_limited"'));
    // ودوران النافذة: الصالح الثالث يجيب على القناة نفسها — حيّة طوال
    clockMs[0] += 61_000;
    ws.add(
      jsonEncode({
        'pairing': _sign(
          token: token,
          pairingId: pairingId,
          method: 'WS',
          path: '/ws',
          correlationId: 'bind-quota-3',
          body: '["CMD"]',
        ),
        'correlationId': 'bind-quota-3',
        'body': '["CMD"]',
      }),
    );
    final afterWindow = await _nextReply(queue);
    expect(
      afterWindow,
      contains('"ok":true'),
      reason:
          'the frame rejection left the channel alive - the drained '
          'window admits the next honest command on the same channel',
    );
  }, skip: _channelSkip);
}
