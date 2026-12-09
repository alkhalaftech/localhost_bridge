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
// معاً. وثالثُها يمسك زاوية السعة: مفتاحُ السباق المسجل في فيضان
// آخر خانة (المخزن الرئيسي ممتلئ) يساوي المسجل في الرئيسي — فحصُ
// التسوية يقرأ المخزنين وإلا تنفذ النسختان.
import 'dart:convert';
import 'dart:io';

import 'package:localhost_bridge/localhost_bridge.dart';
import 'package:localhost_bridge/src/digest.dart'
    show hexEncode, hmacSha256, sha256;
import 'package:test/test.dart';

const _t64 = 'a3f1c52e94b7d068f5e2a9c4b1d7e8036f9a2c5e8b1d7f04a6c9e2d5f8b3a1c7';
const _origin = 'https://portal.example';
const _body = '["CMD"]';

String _bodySha(String body) => hexEncode(sha256(utf8.encode(body)));
final _blankBodySha = _bodySha('');

// توقيع الصفحة حرفاً: الطابع من ساعة الجدار الحقيقية والصيغة
// المتسلسلة ترتبط بالمعرف والطابع والطريقة والمسار وSHA-256 الجسم
String _sign({
  required String token,
  required String pairingId,
  required String correlationId,
  String body = _body,
  int? stamp,
}) {
  final stampMs = stamp ?? DateTime.now().millisecondsSinceEpoch;
  final bodySha = _bodySha(body);
  final canonical =
      'v1\n$pairingId\n$stampMs\nPOST\n/\n'
      '$correlationId\n$bodySha';
  final keyBytes = [
    for (var i = 0; i + 1 < token.length; i += 2)
      int.parse(token.substring(i, i + 2), radix: 16),
  ];
  final signature = hexEncode(hmacSha256(keyBytes, utf8.encode(canonical)));
  return '$pairingId.$stampMs.$signature';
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

/// Several paired origins over ONE protection - one replay cache and
/// one overflow store behind them all.
Future<(IntakeProtection, List<(String, String)>)> _pairedPool(
  int count,
) async {
  final protection = IntakeProtection(telemetry: SilentTelemetry())
    ..update(
      policy: const OriginPolicy(
        allowed: [_origin],
        requireOriginWithToken: true,
        listedPerOriginPerMinute: 0,
      ),
      token: _t64,
    )
    ..enablePairing(onPairingRequest: (r) => true);
  final members = <(String, String)>[];
  for (var i = 0; i < count; i++) {
    final offer = protection.startPairing();
    final out = await protection.pair(origin: _origin, code: offer.code);
    if (out.rejection != null || out.token == null || out.pairingId == null) {
      throw StateError('witness setup failed: ${out.rejection?.code}');
    }
    members.add((out.token!, out.pairingId!));
  }
  return (protection, members);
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

// رحلة رفض محايدة السعة: أصل خارج السياسة بلا ترويسة إثبات فيُرفض
// قبل أن يسجل القبول شيئاً — واكتمال ردها حاجزُ تصريف حتمي يجبر
// حلقة الأحداث على صرف أحداث بايتات الحابسين المنزلة قبلها
Future<int> _probe(int port) async {
  final client = HttpClient();
  try {
    final req = await client.openUrl(
      'POST',
      Uri.parse('http://127.0.0.1:$port/'),
    );
    req.headers.set('Origin', 'https://stranger.example');
    req.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
    req.add(utf8.encode(_body));
    final res = await req.close();
    await res.drain<void>();
    return res.statusCode;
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

  test(
    'a raced key registered in the overflow store at the cap still flips the twin into pair_signature_replay',
    () async {
      final (pr, members) = await _pairedPool(5);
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
      // الإثبات الأسير نفسه للنسختين على اقتران خامس حرة الحصة
      final (raceToken, racePairingId) = members[4];
      final proof = _sign(
        token: raceToken,
        pairingId: racePairingId,
        correlationId: 'cid-overflow-race',
      );
      // النسختان محبوستان قبل تسويتهما ببوابة القراءة الحتمية: كل
      // ترويسة وصلت وبايتتها الأولى عبرت فاعبر الإسقاط قبل الامتلاء
      // والحكم منتحل حتى اكتمال البايتات
      final holders = <(HttpClient, HttpClientRequest)>[];
      for (var i = 0; i < 2; i++) {
        final holder = HttpClient();
        final held = await holder.openUrl(
          'POST',
          Uri.parse('http://127.0.0.1:$port/'),
        );
        held.headers.set('Origin', _origin);
        held.headers.set('X-Bridge-Pairing', proof);
        held.headers.set('X-Correlation-Id', 'cid-overflow-race');
        held.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
        held.contentLength = _body.length;
        held.add(utf8.encode(_body.substring(0, 1)));
        await held.flush();
        holders.add((holder, held));
      }
      // حاجز التصريف الحتمي قبل الملء: رحلة ذهاب وعودة كاملة يرفضها
      // الخادم قبل أن يسجل القبول شيئاً (أصل خارج السياسة بلا ترويسة
      // إثبات فلا مفتاح إعادة ولا خانة حصة) — حلقة الملء شلال مهام
      // دقيقة لا يدور فيه حدثُ مقبس، فاكتمالُ رد الرحلة يجبر حلقة
      // الأحداث على صرف أحداث بايتات الحابسين المنزلة قبلها، فيكون
      // إسقاطُ النسختين واقعاً منجزاً قبل أول عداد ملء قطعاً
      final probeStatus = await _probe(port);
      expect(
        probeStatus,
        403,
        reason:
            'the drain probe is a refusal that records nothing in the '
            'replay stores - its completion proves both held copies '
            'have already been projected',
      );
      // الملء: أربع حصص اقتران × 1,024 = 4,096 إثباتاً مسوّى فريداً —
      // الرئيسي يبلغ سقفه والنسختان ما زالتا محبوستين غير مسوّتين
      final stampBase = DateTime.now().millisecondsSinceEpoch;
      for (var i = 0; i < 4096; i++) {
        final (fillToken, fillPairingId) = members[i % 4];
        final entry = await pr.admit(
          origin: _origin,
          pairingProof: _sign(
            token: fillToken,
            pairingId: fillPairingId,
            correlationId: 'fill$i',
            body: '',
            stamp: stampBase + i,
          ),
          proofBodySha256: _blankBodySha,
          correlationId: 'fill$i',
        );
        entry.settle();
        expect(entry.rejection, isNull, reason: 'filler $i is accepted');
      }
      // النسخة المعادة تُفرَّج أولاً: تسوى على مفتاح غير مسجل فيسجل
      // في فيضان آخر خانة (الرئيسي ممتلئ) وتُخدم ويحسب العمل
      final (bHolder, bHeld) = holders[1];
      bHeld.add(utf8.encode(_body.substring(1)));
      final bRes = await bHeld.close();
      final bText = await bRes.transform(utf8.decoder).join();
      expect(
        bRes.statusCode,
        200,
        reason:
            'the resend settles while the main store is full - its key '
            'registers in the overflow store and it is served',
      );
      expect(jsonDecode(bText)['ok'], isTrue);
      // النسخة الأصلية تُفرَّج بعده: تسوى على مفتاح مسجل في الفيضان —
      // فحص التسوية يقرأ الفيضان مع الرئيسي فتنقلب رفض الإعادة
      final (aHolder, aHeld) = holders[0];
      aHeld.add(utf8.encode(_body.substring(1)));
      final aRes = await aHeld.close();
      final aText = await aRes.transform(utf8.decoder).join();
      aHolder.close(force: true);
      bHolder.close(force: true);
      final statuses = [bRes.statusCode, aRes.statusCode]..sort();
      expect(
        statuses,
        [200, 403],
        reason:
            'the overflow-registered key refuses the twin exactly like '
            'a main-store key - both stores answer the settle re-check',
      );
      expect(
        (jsonDecode(aText) as Map<String, Object?>)['error'],
        'pair_signature_replay',
        reason: 'the refusal is the standing replay code of the live state',
      );
      expect(
        executions,
        1,
        reason:
            'the work runs exactly once - removing the overflow read '
            'from the settle re-check would serve both copies and run '
            'the work twice, which is the defect this witness pins',
      );
    },
  );
}
