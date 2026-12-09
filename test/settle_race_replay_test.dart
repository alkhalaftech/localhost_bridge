// شاهد سباق التسوية في باب الاقتران: مفتاح الإعادة يُقرأ عند الإسقاط
// ولا يُكتب إلا عند التسوية، والنافذة بينهما يملؤها قراءة الجسم —
// فنسخة الإثبات المعاد إرسالها تعبر الإسقاط ما دام الأول غير مسوّى.
// الشاهد يحبس النسخة الأولى قبل تسويتها ببوابة قراءة حتمية (جسم
// معلَن وصلت ترويسته وبايتاته ناقصة — لا نوم ولا اعتماد على سرعة
// المشغّل)، فتصل نسخته وتعبر الإسقاط، ثم يُفرَج عن الجسم: ولا
// يُثبت أيٌّ من النسختين خُدِمت — فمن تُخدَم من سُوّيت أولاً وقد
// تكون المعادة إن قُرئ جسمها أسرع، والنسختان مربوطتان بالجسم نفسه
// فالأثر واحد: 200 واحدة بالضبط ورفض إعادة واحدة بالضبط والعمل
// مرة واحدة. والمضادة: توقيعان مختلفان داخل النافذة نفسها يُخدمان
// معاً.
import 'dart:convert';
import 'dart:io';

import 'package:localhost_bridge/localhost_bridge.dart';
import 'package:localhost_bridge/src/digest.dart'
    show hexEncode, hmacSha256, sha256;
import 'package:test/test.dart';

const _t64 = 'a3f1c52e94b7d068f5e2a9c4b1d7e8036f9a2c5e8b1d7f04a6c9e2d5f8b3a1c7';
const _origin = 'https://portal.example';
const _body = '["CMD"]';

// توقيع الصفحة حرفاً: الطابع من ساعة الجدار الحقيقية والصيغة
// المتسلسلة ترتبط بالمعرف والطابع والطريقة والمسار وSHA-256 الجسم
String _sign({
  required String token,
  required String pairingId,
  required String correlationId,
}) {
  final stamp = DateTime.now().millisecondsSinceEpoch;
  final bodySha = hexEncode(sha256(utf8.encode(_body)));
  final canonical =
      'v1\n$pairingId\n$stamp\nPOST\n/\n'
      '$correlationId\n$bodySha';
  final keyBytes = [
    for (var i = 0; i + 1 < token.length; i += 2)
      int.parse(token.substring(i, i + 2), radix: 16),
  ];
  final signature = hexEncode(hmacSha256(keyBytes, utf8.encode(canonical)));
  return '$pairingId.$stamp.$signature';
}

Future<(IntakeProtection, String, String)> _paired() async {
  final protection = IntakeProtection(telemetry: SilentTelemetry())
    ..update(
      policy: const OriginPolicy(
        allowed: [_origin],
        requireOriginWithToken: true,
        // موضوع هذا الملف سباق تسوية الإثبات لا الحصص — والفيضان
        // هنا بلا حصة كي يبقى المشهد على وقائعه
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

Future<(int, Map<String, Object?>)> _post(
  int port, {
  required String proof,
  required String correlationId,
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
    req.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
    req.add(utf8.encode(_body));
    final res = await req.close();
    final text = await res.transform(utf8.decoder).join();
    return (res.statusCode, jsonDecode(text) as Map<String, Object?>);
  } finally {
    client.close(force: true);
  }
}

void main() {
  test(
    'a proof resent inside the settle window yields exactly one 200, one pair_signature_replay, and one execution',
    () async {
      final (pr, token, pairingId) = await _paired();
      // الإثبات الأسير نفسه للنسختين والجسم نفسه: نسخةُ الإثبات
      // المعاد إرسالها تحمل الترويسة ذاتها فتقرأ إعادةً لا إخفاقاً
      final proof = _sign(
        token: token,
        pairingId: pairingId,
        correlationId: 'cid-race',
      );
      var executions = 0;
      final srv = LocalIntakeServer(
        telemetry: SilentTelemetry(),
        protection: pr,
        onCommand: (cmd) async {
          executions++;
          return const CommandOutcome(ok: true);
        },
      );
      final port = await srv.start(preferredPort: 0);
      addTearDown(() async {
        pr.dispose();
        await srv.stop();
      });
      // النسخة الأولى محبوسة قبل تسويتها ببوابة القراءة الحتمية:
      // ترويسة الجسم المعلَن وصلت وبايتاته ناقصة فيعبر الإسقاط
      // مؤجَّلاً والحكم منتحل حتى اكتمال البايتات
      final holder = HttpClient();
      final held = await holder.openUrl(
        'POST',
        Uri.parse('http://127.0.0.1:$port/'),
      );
      held.headers.set('Origin', _origin);
      held.headers.set('X-Bridge-Pairing', proof);
      held.headers.set('X-Correlation-Id', 'cid-race');
      held.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
      held.contentLength = _body.length;
      held.add(utf8.encode(_body.substring(0, 1)));
      await held.flush();
      // نسخة الإثبات تصل كاملة وتعبر الإسقاط: المفتاح ما يزال غير
      // مسجل فالأول غير مسوّى — وهي تسوى وتسجل المفتاح
      final (resentStatus, resentBody) = await _post(
        port,
        proof: proof,
        correlationId: 'cid-race',
      );
      // يُفرَج عن الجسم: الأولى تسوى على مفتاح مسجل فتنقلب رفض
      // الإعادة — فلا تبلغ المعالج أبداً
      held.add(utf8.encode(_body.substring(1)));
      final heldRes = await held.close();
      final heldText = await heldRes.transform(utf8.decoder).join();
      holder.close(force: true);
      final statuses = [resentStatus, heldRes.statusCode]..sort();
      expect(
        statuses,
        [200, 403],
        reason:
            'exactly one 200 and one replay refusal - the witness '
            'does not pin which copy was served, whichever settles '
            'first is the served one',
      );
      final refusedError = heldRes.statusCode == 403
          ? (jsonDecode(heldText) as Map<String, Object?>)['error']
          : resentBody['error'];
      expect(
        refusedError,
        'pair_signature_replay',
        reason:
            'the refusal is the standing replay code of the live '
            'state - never a new code',
      );
      expect(
        executions,
        1,
        reason:
            'the work runs exactly once - the settle flipped into the '
            'refusal before the handler, so neither copy runs twice '
            'and the refused copy never runs at all',
      );
    },
  );

  test('two different proofs inside the same window both serve', () async {
    final (pr, token, pairingId) = await _paired();
    var executions = 0;
    final srv = LocalIntakeServer(
      telemetry: SilentTelemetry(),
      protection: pr,
      onCommand: (cmd) async {
        executions++;
        return const CommandOutcome(ok: true);
      },
    );
    final port = await srv.start(preferredPort: 0);
    addTearDown(() async {
      pr.dispose();
      await srv.stop();
    });
    // توقيعان مختلفان (معرفا ارتباط مختلفان فيصيغان مختلفان) داخل
    // النافذة نفسها: لا تصادم مفتاح فكلا الأمرين مشروعان يُخدمان
    final proofA = _sign(
      token: token,
      pairingId: pairingId,
      correlationId: 'cid-two-a',
    );
    final proofB = _sign(
      token: token,
      pairingId: pairingId,
      correlationId: 'cid-two-b',
    );
    final (statusA, bodyA) = await _post(
      port,
      proof: proofA,
      correlationId: 'cid-two-a',
    );
    final (statusB, bodyB) = await _post(
      port,
      proof: proofB,
      correlationId: 'cid-two-b',
    );
    expect(
      statusA,
      200,
      reason: 'a distinct signature inside the window is a fresh proof',
    );
    expect(
      statusB,
      200,
      reason:
          'the second distinct signature serves too - the replay '
          'memory collides identical proofs alone',
    );
    expect(bodyA['ok'], isTrue, reason: 'the first command ran to its outcome');
    expect(
      bodyB['ok'],
      isTrue,
      reason: 'the second command ran to its outcome',
    );
    expect(
      executions,
      2,
      reason: 'two legitimate proofs inside the same window execute twice',
    );
  });
}
