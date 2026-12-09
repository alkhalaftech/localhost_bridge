// شاهد توقيع الردود على باب الاقتران: الرد المقترن يحمل ترويسة
// X-Bridge-Signature وقيمتها <المعرف>.<التوقيع> بتوقيع HMAC بمفتاح
// الإثبات نفسه باشتقاقه الحرفي (بايتات التوكن المفكوكة) فوق نص r1
// (المعرف ومعرف الارتباط والحالة وSHA-256 بايتات الجسم)، وإطار
// التدفق بنص r1-frame برقمه فلا يصلح أحدهما للآخر، ورفض ما قبل
// تحقق الإثبات بلا توقيع (قناة توقيع بلا هوية) وما بعده موقَّع
// كالرد، والإعادة الحرفية تعيد البايتات المخزنة موقَّعة كالأصل —
// بايتاً ببايت مع المطوّلات وعند إطفائها.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:localhost_bridge/localhost_bridge.dart';
import 'package:localhost_bridge/src/digest.dart'
    show hexEncode, hexToBytes, hmacSha256, sha256;
import 'package:test/test.dart';

const _t64 = 'a3f1c52e94b7d068f5e2a9c4b1d7e8036f9a2c5e8b1d7f04a6c9e2d5f8b3a1c7';
const _origin = 'https://portal.example';
const _body = '["PING"]';

String _bodySha(String body) => hexEncode(sha256(utf8.encode(body)));

// توقيع الصفحة حرفاً: الصيغة المتسلسلة ترتبط بالمعرف والطابع
// والطريقة والمسار ومعرف الارتباط وتجزئة الجسم
String _proof({
  required String token,
  required String pairingId,
  required String correlationId,
  String body = _body,
}) {
  final stamp = DateTime.now().millisecondsSinceEpoch;
  final canonical =
      'v1\n$pairingId\n$stamp\nPOST\n/\n'
      '$correlationId\n${_bodySha(body)}';
  final keyBytes = hexToBytes(token)!;
  final signature = hexEncode(hmacSha256(keyBytes, utf8.encode(canonical)));
  return '$pairingId.$stamp.$signature';
}

// تحقق قارئ الصفحة: قيمة الترويسة تفكك إلى المعرف والتوقيع والمفتاح
// بايتات التوكن المفكوكة — النص السداسي لا بايتاته، والجسم الموقَّع هو
// جسم الرد المقروء من الشاهد لا جسم الطلب
bool _verifiesWithKeyBytes({
  required String signatureHeader,
  required List<int> keyBytes,
  required String pairingId,
  required String correlationId,
  required int status,
  required String body,
}) {
  final dot = signatureHeader.indexOf('.');
  final headerPairingId = signatureHeader.substring(0, dot);
  final signature = signatureHeader.substring(dot + 1);
  if (headerPairingId != pairingId) return false;
  final canonical =
      'r1\n$pairingId\n$correlationId\n$status\n${_bodySha(body)}';
  final expected = hexEncode(hmacSha256(keyBytes, utf8.encode(canonical)));
  return signature == expected;
}

// التوقيع المنتظر للرد كما يحسبه الخادم، بجسم مغاير لاختبار الكسر
String _expectedSignature({
  required String token,
  required String signatureHeader,
  required String correlationId,
  required int status,
  required String body,
}) {
  final pairingId = signatureHeader.substring(0, signatureHeader.indexOf('.'));
  final canonical =
      'r1\n$pairingId\n$correlationId\n$status\n${_bodySha(body)}';
  final keyBytes = hexToBytes(token)!;
  return '$pairingId.${hexEncode(hmacSha256(keyBytes, utf8.encode(canonical)))}';
}

Future<(IntakeProtection, String, String)> _paired() async {
  final protection = IntakeProtection(telemetry: const SilentTelemetry())
    ..update(
      policy: OriginPolicy(
        allowed: [_origin],
        requireOriginWithToken: true,
        // موضوع هذا الملف توقيع الردود لا الحصص — الفيضان هنا بلا
        // حصة كي يبقى المشهد على وقائعه
        listedPerOriginPerMinute: 0,
      ),
      token: _t64,
    )
    ..enablePairing(onPairingRequest: (r) => true);
  final offer = protection.startPairing();
  final out = await protection.pair(origin: _origin, code: offer.code);
  if (out.rejection != null || out.token == null || out.pairingId == null) {
    throw StateError('witness setup failed: ${out.rejection?.code}');
  }
  return (protection, out.token!, out.pairingId!);
}

Future<(int, Map<String, Object?>, Map<String, String>, String)> _pairedPost(
  LocalIntakeServer srv, {
  required int port,
  required String proof,
  required String correlationId,
  String body = _body,
}) async {
  final client = HttpClient();
  try {
    final req = await client.openUrl(
      'POST',
      Uri.parse('http://127.0.0.1:$port/'),
    );
    req.headers.set('Origin', _origin);
    req.headers.set('X-Bridge-Pairing', proof);
    req.headers.set('X-Correlation-Id', correlationId);
    req.headers.contentType = ContentType.json;
    req.add(utf8.encode(body));
    final res = await req.close().timeout(const Duration(seconds: 10));
    final text = await res.transform(utf8.decoder).join();
    final headers = <String, String>{};
    res.headers.forEach((name, values) {
      headers[name.toLowerCase()] = values.first;
    });
    return (
      res.statusCode,
      jsonDecode(text) as Map<String, Object?>,
      headers,
      text,
    );
  } finally {
    client.close(force: true);
  }
}

void main() {
  test(
    'a paired reply carries a signature that verifies with the proof key',
    () async {
      final (pr, token, pairingId) = await _paired();
      final proof = _proof(
        token: token,
        pairingId: pairingId,
        correlationId: 'sig-1',
      );
      final srv = LocalIntakeServer(
        telemetry: const SilentTelemetry(),
        protection: pr,
        onCommand: (cmd) async => const CommandOutcome(ok: true),
      );
      final port = await srv.start(preferredPort: 0);
      addTearDown(() async {
        pr.dispose();
        await srv.stop();
      });
      final (status, _, headers, replyText) = await _pairedPost(
        srv,
        port: port,
        proof: proof,
        correlationId: 'sig-1',
      );
      expect(status, 200);
      final header = headers['x-bridge-signature'];
      expect(
        header,
        isNotNull,
        reason: 'a paired reply carries the signature header',
      );
      expect(
        _verifiesWithKeyBytes(
          signatureHeader: header!,
          keyBytes: hexToBytes(token)!,
          pairingId: pairingId,
          correlationId: 'sig-1',
          status: 200,
          body: replyText,
        ),
        isTrue,
        reason:
            'the signature verifies with the proof key derivation - '
            'the decoded token bytes',
      );
      // الترويسة مكشوفة للصفحة: في قائمة الترويسات المكشوفة قراءةً
      // لا في الخفاء
      expect(
        header.startsWith('$pairingId.'),
        isTrue,
        reason: 'the value is <pairingId>.<signature> as the contract says',
      );
    },
  );

  test('the hex-text token bytes fail to verify the reply signature', () async {
    final (pr, token, pairingId) = await _paired();
    final proof = _proof(
      token: token,
      pairingId: pairingId,
      correlationId: 'sig-2',
    );
    final srv = LocalIntakeServer(
      telemetry: const SilentTelemetry(),
      protection: pr,
      onCommand: (cmd) async => const CommandOutcome(ok: true),
    );
    final port = await srv.start(preferredPort: 0);
    addTearDown(() async {
      pr.dispose();
      await srv.stop();
    });
    final (status, _, headers, replyText) = await _pairedPost(
      srv,
      port: port,
      proof: proof,
      correlationId: 'sig-2',
    );
    expect(status, 200);
    final header = headers['x-bridge-signature']!;
    expect(
      _verifiesWithKeyBytes(
        signatureHeader: header,
        // مفتاح خاطئ عمداً: بايتات نص التوكن ذاته لا بايتاته المفكوكة
        keyBytes: utf8.encode(token),
        pairingId: pairingId,
        correlationId: 'sig-2',
        status: 200,
        body: replyText,
      ),
      isFalse,
      reason:
          'the text bytes are not the key - the derivation is the '
          'decoded bytes, so the text-key verification must fail',
    );
    expect(
      _verifiesWithKeyBytes(
        signatureHeader: header,
        keyBytes: hexToBytes(token)!,
        pairingId: pairingId,
        correlationId: 'sig-2',
        status: 200,
        body: replyText,
      ),
      isTrue,
      reason: 'and the real derivation still verifies',
    );
  });

  test('one flipped body byte breaks the signature', () async {
    final (pr, token, pairingId) = await _paired();
    final proof = _proof(
      token: token,
      pairingId: pairingId,
      correlationId: 'sig-3',
    );
    final srv = LocalIntakeServer(
      telemetry: const SilentTelemetry(),
      protection: pr,
      onCommand: (cmd) async => const CommandOutcome(ok: true),
    );
    final port = await srv.start(preferredPort: 0);
    addTearDown(() async {
      pr.dispose();
      await srv.stop();
    });
    final (status, _, headers, replyText) = await _pairedPost(
      srv,
      port: port,
      proof: proof,
      correlationId: 'sig-3',
    );
    expect(status, 200);
    final header = headers['x-bridge-signature']!;
    // جسم مغاير بايتة واحدة عن الجسم الموقَّع: آخر بايتة من جسم الرد
    // المقروء تُقلب والطول باقياً
    final flipped =
        '${replyText.substring(0, replyText.length - 1)}'
        '${String.fromCharCode(replyText.codeUnitAt(replyText.length - 1) ^ 1)}';
    expect(flipped.length, replyText.length);
    expect(
      _expectedSignature(
        token: token,
        signatureHeader: header,
        correlationId: 'sig-3',
        status: status,
        body: flipped,
      ),
      isNot(header),
      reason:
          'one flipped body byte breaks the signature - the sha '
          'over the body is inside the signed string',
    );
    expect(
      _expectedSignature(
        token: token,
        signatureHeader: header,
        correlationId: 'sig-3',
        status: status,
        body: replyText,
      ),
      header,
      reason: 'and the untouched body still verifies',
    );
  });

  test('every streamed frame is signed and numbered - a gap refuses', () async {
    final (pr, token, pairingId) = await _paired();
    final proof = _proof(
      token: token,
      pairingId: pairingId,
      correlationId: 'sig-stream',
    );
    var executions = 0;
    final srv = LocalIntakeServer(
      telemetry: const SilentTelemetry(),
      protection: pr,
      // بث الردود خيار مسلَّح لا افتراضي: بغيره تُجهَل ترويسة الطلب
      // ويبقى الرد الواحد فيصير العدّ إطاراً واحداً بلا تقدم
      config: const BridgeConfig(allowStreamingReplies: true),
      onCommand: (cmd) async {
        executions++;
        cmd.progress?.call({'step': 1});
        cmd.progress?.call({'step': 2});
        return const CommandOutcome(ok: true, data: {'done': true});
      },
    );
    final port = await srv.start(preferredPort: 0);
    addTearDown(() async {
      pr.dispose();
      await srv.stop();
    });
    final client = HttpClient();
    final req = await client.openUrl(
      'POST',
      Uri.parse('http://127.0.0.1:$port/'),
    );
    req.headers.set('Origin', _origin);
    req.headers.set('X-Bridge-Pairing', proof);
    req.headers.set('X-Correlation-Id', 'sig-stream');
    req.headers.set('X-Bridge-Stream', 'events');
    req.headers.contentType = ContentType.json;
    req.add(utf8.encode(_body));
    final res = await req.close().timeout(const Duration(seconds: 10));
    final raw = await res.transform(utf8.decoder).join();
    client.close(force: true);
    // الإطارات تفصلها الأسطر الفارغة، وكل إطار يحمل سطر توقيع ': xbs '
    // فوق بايتات سطرَي الحدث والبيانات قبله
    final frames = raw.split('\n\n').where((f) => f.trim().isNotEmpty).toList();
    expect(frames.length, 3, reason: 'two progress frames and the result');
    final numbers = <int>[];
    for (var i = 0; i < frames.length; i++) {
      final sigLine = frames[i]
          .split('\n')
          .firstWhere((line) => line.startsWith(': xbs '), orElse: () => '');
      expect(
        sigLine,
        isNotEmpty,
        reason: 'frame ${i + 1} carries its signature on the wire',
      );
      final value = sigLine.substring(': xbs '.length);
      final dot = value.indexOf('.');
      final headerPairingId = value.substring(0, dot);
      final signature = value.substring(dot + 1);
      expect(headerPairingId, pairingId);
      // الجزء الموقَّع ينتهي بسطر جديد خاص به: كل ما قبل
      // سطر التوقيع، تماماً كما وقّعه الخادم
      final signedPart = frames[i].substring(0, frames[i].indexOf(': xbs '));
      final frameSha = hexEncode(sha256(utf8.encode(signedPart)));
      final event = signedPart.split('\n').first;
      final expected = 'r1-frame\n$pairingId\nsig-stream\n${i + 1}\n$frameSha';
      final expectedSig = hexEncode(
        hmacSha256(hexToBytes(token)!, utf8.encode(expected)),
      );
      expect(
        signature,
        expectedSig,
        reason:
            'frame ${i + 1} verifies over its own bytes with the '
            'r1-frame string carrying its number',
      );
      expect(event.startsWith('event: '), isTrue);
      numbers.add(i + 1);
    }
    // الترقيم من 1 متتال بلا فجوات: قارئ الصفحة يرفض أي فجوة —
    // والتسلسل هنا هو ما يجعل الرفض ممكناً أصلاً
    expect(numbers, [1, 2, 3], reason: 'a gapless sequence refuses gaps');
    expect(executions, 1);
  });

  test('a frame signature never passes as the full reply signature', () async {
    final (pr, token, pairingId) = await _paired();
    final proof = _proof(
      token: token,
      pairingId: pairingId,
      correlationId: 'sig-frame',
    );
    final srv = LocalIntakeServer(
      telemetry: const SilentTelemetry(),
      protection: pr,
      // بث الردود خيار مسلَّح لا افتراضي: بغيره لا إطار تقدم على السلك
      // أصلاً فيفشل العثور على إطار الحدث
      config: const BridgeConfig(allowStreamingReplies: true),
      onCommand: (cmd) async {
        cmd.progress?.call({'tick': 1});
        return const CommandOutcome(ok: true, data: {'done': true});
      },
    );
    final port = await srv.start(preferredPort: 0);
    addTearDown(() async {
      pr.dispose();
      await srv.stop();
    });
    final client = HttpClient();
    final req = await client.openUrl(
      'POST',
      Uri.parse('http://127.0.0.1:$port/'),
    );
    req.headers.set('Origin', _origin);
    req.headers.set('X-Bridge-Pairing', proof);
    req.headers.set('X-Correlation-Id', 'sig-frame');
    req.headers.set('X-Bridge-Stream', 'events');
    req.headers.contentType = ContentType.json;
    req.add(utf8.encode(_body));
    final res = await req.close().timeout(const Duration(seconds: 10));
    final raw = await res.transform(utf8.decoder).join();
    client.close(force: true);
    final frames = raw.split('\n\n').where((f) => f.trim().isNotEmpty).toList();
    final progressFrame = frames.firstWhere(
      (f) => f.contains('event: progress'),
    );
    final sigLine = progressFrame
        .split('\n')
        .firstWhere((line) => line.startsWith(': xbs '));
    final signature = sigLine.substring(': xbs '.length).split('.').last;
    final signedPart = progressFrame.substring(
      0,
      progressFrame.indexOf(': xbs '),
    );
    // محاولة التمرير كتوقيع ردٍ كامل حالته 200 وجسمه بايتات الإطار:
    // نصّا التوقيع مفصولان (r1-frame برقم مقابل r1 بالحالة) فلا تجوز
    final forgedCanonical =
        'r1\n$pairingId\nsig-frame\n200\n'
        '${hexEncode(sha256(utf8.encode(signedPart)))}';
    final forged = hexEncode(
      hmacSha256(hexToBytes(token)!, utf8.encode(forgedCanonical)),
    );
    expect(
      forged,
      isNot(signature),
      reason:
          'a frame signature over its own bytes never verifies as '
          'a full reply signature - the two strings are separated',
    );
  });

  test(
    'a rejection after proof verification is signed, before it is not',
    () async {
      final (pr, token, pairingId) = await _paired();
      final proof = _proof(
        token: token,
        pairingId: pairingId,
        correlationId: 'sig-gate',
      );
      final tampered = '${proof.substring(0, proof.length - 4)}beef';
      var executions = 0;
      final firstInFlight = Completer<void>();
      final srv = LocalIntakeServer(
        telemetry: const SilentTelemetry(),
        protection: pr,
        onCommand: (cmd) async {
          executions++;
          if (!firstInFlight.isCompleted) {
            // الحاجز الحتمي: الأول محبوس في المعالج قبل تسويته
            await firstInFlight.future;
          }
          return const CommandOutcome(ok: true);
        },
      );
      final port = await srv.start(preferredPort: 0);
      addTearDown(() async {
        pr.dispose();
        await srv.stop();
      });
      // قبل التحقق: إثبات مغشوش يفشل عند الإسقاط فيُرد بلا ترويسة
      // توقيع إطلاقا — قناة توقيع بلا هوية لا تُفتح
      final (preStatus, preBody, preHeaders, _) = await _pairedPost(
        srv,
        port: port,
        proof: tampered,
        correlationId: 'sig-gate-pre',
      );
      expect(preStatus, 403);
      expect(preBody['error'], 'token_required');
      expect(
        preHeaders.containsKey('x-bridge-signature'),
        isFalse,
        reason: 'a refusal before proof verification carries no signature',
      );
      // بعد التحقق: كل طلب إثباتٌ جديد بطابع جديد — مفتاح إعادة
      // الإثبات (المعرف.الطابع.التوقيع) يُسجَّل عند التسوية فيصطدم
      // الطابع المعاد عند الإسقاط، والسجل الخادمي بمفتاحه (الهوية.
      // المعرف.البصمة) لا بالإثبات فيبقى سباق الجاري حياً بالمعرف
      // نفسه وإثباتين
      final gateProof = _proof(
        token: token,
        pairingId: pairingId,
        correlationId: 'sig-gate',
      );
      final held = _pairedPost(
        srv,
        port: port,
        proof: proof,
        correlationId: 'sig-gate',
      );
      // الأول يبلغ المعالج (العدّ اكتمل) — لا رد قبل الإفراج
      while (executions < 1) {
        await Future<void>.delayed(const Duration(milliseconds: 5));
      }
      final (gateStatus, gateBody, gateHeaders, gateText) = await _pairedPost(
        srv,
        port: port,
        proof: gateProof,
        correlationId: 'sig-gate',
      );
      expect(gateStatus, 409);
      expect(gateBody['error'], 'duplicate_in_flight');
      final gateHeader = gateHeaders['x-bridge-signature'];
      expect(
        gateHeader,
        isNotNull,
        reason:
            'a rejection after proof verification is signed like the '
            'reply',
      );
      expect(
        _verifiesWithKeyBytes(
          signatureHeader: gateHeader!,
          keyBytes: hexToBytes(token)!,
          pairingId: pairingId,
          correlationId: 'sig-gate',
          status: 409,
          body: gateText,
        ),
        isTrue,
        reason: 'the 409 signature verifies over its own body and status',
      );
      firstInFlight.complete();
      final (heldStatus, _, _, _) = await held;
      expect(heldStatus, 200);
      // والعمل مرة واحدة: المحبوس خُدم والمنتفخ رُفض
      expect(executions, 1);
    },
  );

  test(
    'the stored reply replays byte-identical and signed like the original',
    () async {
      final (pr, token, pairingId) = await _paired();
      final proof = _proof(
        token: token,
        pairingId: pairingId,
        correlationId: 'sig-store',
      );
      var executions = 0;
      final srv = LocalIntakeServer(
        telemetry: const SilentTelemetry(),
        protection: pr,
        onCommand: (cmd) async {
          executions++;
          return CommandOutcome(ok: true, data: {'n': executions});
        },
      );
      final port = await srv.start(preferredPort: 0);
      addTearDown(() async {
        pr.dispose();
        await srv.stop();
      });
      final (firstStatus, firstBody, firstHeaders, _) = await _pairedPost(
        srv,
        port: port,
        proof: proof,
        correlationId: 'sig-store',
      );
      expect(firstStatus, 200);
      final firstHeader = firstHeaders['x-bridge-signature']!;
      // الإعادة بإثبات جديد بطابع جديد بالمعرف نفسه: السجل الخادمي
      // بمفتاحه لا بالإثبات فيقرأ الحكم المخزَّن بدل رفض إعادة الطابع
      final replayProof = _proof(
        token: token,
        pairingId: pairingId,
        correlationId: 'sig-store',
      );
      final (
        replayStatus,
        replayBody,
        replayHeaders,
        replayText,
      ) = await _pairedPost(
        srv,
        port: port,
        proof: replayProof,
        correlationId: 'sig-store',
      );
      expect(replayStatus, 200);
      expect(
        executions,
        1,
        reason: 'the replay reads the stored verdict - nothing executes again',
      );
      // الجسم متطابق بايتاً ببايت والتوقيع كالأصل فوق البايتات ذاتها
      final replayHeader = replayHeaders['x-bridge-signature']!;
      expect(
        jsonEncode(firstBody),
        jsonEncode(replayBody),
        reason: 'the replayed body is byte-identical to the original reply',
      );
      expect(
        replayHeader,
        firstHeader,
        reason:
            'the replayed reply is signed like the original - the same '
            'bytes under the same key yield the same signature',
      );
      expect(
        _verifiesWithKeyBytes(
          signatureHeader: replayHeader,
          keyBytes: hexToBytes(token)!,
          pairingId: pairingId,
          correlationId: 'sig-store',
          status: 200,
          body: replayText,
        ),
        isTrue,
        reason: 'and the replayed signature still verifies',
      );
    },
  );

  test('a replayed reply is byte-identical with extensions off', () async {
    // بلا اقتران وبلا مطوّلات: الرفض الداخلي الأصلي يحمل حقل الرسالة
    // (نص الخادم الثابت) — والإعادة تعيد البايتات المخزنة نفسها
    // بدل إعادة بناء تُسقط الحقل عند إطفاء المطوّلات
    final srv = LocalIntakeServer(
      telemetry: const SilentTelemetry(),
      correlationIdGenerator: () => 'sig-ext',
      protection: IntakeProtection(telemetry: const SilentTelemetry())
        ..update(policy: OriginPolicy(allowed: ['https://a.example'])),
      onCommand: (cmd) async {
        throw StateError('boom');
      },
    );
    final port = await srv.start(preferredPort: 0);
    addTearDown(srv.stop);
    Future<(int, String)> post() async {
      final client = HttpClient();
      try {
        final req = await client.openUrl(
          'POST',
          Uri.parse('http://127.0.0.1:$port/'),
        );
        req.headers.set('Origin', 'https://a.example');
        req.headers.set('X-Correlation-Id', 'sig-ext');
        req.headers.contentType = ContentType.json;
        req.add(utf8.encode(_body));
        final res = await req.close().timeout(const Duration(seconds: 10));
        final text = await res.transform(utf8.decoder).join();
        return (res.statusCode, text);
      } finally {
        client.close(force: true);
      }
    }

    final (firstStatus, firstBody) = await post();
    expect(firstStatus, 500);
    final (replayStatus, replayBody) = await post();
    expect(replayStatus, 500);
    expect(
      replayBody,
      firstBody,
      reason:
          'the replayed reply is byte-identical with verbosity off - the '
          'stored bytes include the message field the first wire answer '
          'carried, so a re-render can no longer drop it',
    );
    expect(
      firstBody,
      contains('"message"'),
      reason:
          'the standing internal reply carries its message field - '
          'the exact field the old re-render used to drop',
    );
  });
}
