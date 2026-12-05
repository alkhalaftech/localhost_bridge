// شاهد تأكيد الاقتران على شاشة المضيف: الرمز الصحيح يفتح سؤالاً واحداً
// للمضيف (PairingRequest بالأصل كما وصل وبموعد decideBy من الساعة
// المحقونة) — الجواب المتزامن يحسم في الرحلة نفسها، والمستقبلي يقرأ
// 202 pending فتعيد الصفحة الإرسال بالرمز نفسه حتى التوكن أو pair_denied.
// الجواب المتأخر عن الحظ مهمل بلا توكن ولا أثر، والاستثناء رفض،
// والميزانية لكل أصل والخمسون كلياً تقتل الجلسة عندها. عناوين
// إنجليزية (حزمة منشورة)؛ كل الزمن على الساعة المحقونة عبر nowMs —
// لا انتظار زمن ولا اعتماد على سرعة المشغّل (تأخير الصفر الوحيد
// تحويلٌ في طابور الأحداث لا انتظار ساعة).
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:localhost_bridge/localhost_bridge.dart';
import 'package:localhost_bridge/src/digest.dart'
    show hexEncode, hmacSha256, sha256;

const _t64 = 'a3f1c52e94b7d068f5e2a9c4b1d7e8036f9a2c5e8b1d7f04a6c9e2d5f8b3a1c7';

final _clockMs = <int>[1_000_000];

class _Rec extends BridgeTelemetry {
  final warns = <String>[];
  @override
  void info(
    String m, {
    BridgeCategory category = BridgeCategory.network,
    Map<String, Object?>? context,
  }) {}
  @override
  void warn(
    String m, {
    BridgeCategory category = BridgeCategory.network,
    Map<String, Object?>? context,
  }) {
    warns.add(m);
  }

  @override
  void error(
    String m, {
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
  }) async => await body();
}

var _idSeq = 0;
String _cid() => 'confirm-${_idSeq++}';

LocalIntakeServer _server({required IntakeProtection pr}) => LocalIntakeServer(
  telemetry: _Rec(),
  correlationIdGenerator: _cid,
  nowMs: () => _clockMs[0],
  onCommand: (_) async => const CommandOutcome(ok: true),
  protection: pr,
);

IntakeProtection _confirmed({
  required List<String> allowed,
  required FutureOr<bool> Function(PairingRequest request) onPairingRequest,
  List<PairingInfo>? pairedOut,
}) => IntakeProtection(telemetry: _Rec(), nowMs: () => _clockMs[0])
  ..update(
    policy: OriginPolicy(allowed: allowed, requireOriginWithToken: true),
    token: _t64,
  )
  ..enablePairing(onPairingRequest: onPairingRequest, onPaired: pairedOut?.add);

// نداء سؤال يُجاب مستقبلاً بلا اكتمال: عدّاد أسئلته يثبت «مرة واحدة»
class _HeldAsker {
  var asks = 0;
  final _held = <Completer<bool>>[];

  bool get heldOpen => _held.any((c) => !c.isCompleted);

  void answerAll(bool approved) {
    for (final c in _held) {
      if (!c.isCompleted) c.complete(approved);
    }
  }

  Future<bool> ask(PairingRequest request) {
    asks++;
    final c = Completer<bool>();
    _held.add(c);
    return c.future;
  }
}

Future<(int, String, Map<String, String>)> _send(
  int port, {
  String? origin,
  required String body,
}) async {
  final client = HttpClient();
  try {
    final req = await client.open('POST', '127.0.0.1', port, '/pair');
    if (origin != null) req.headers.set('Origin', origin);
    req.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
    req.add(utf8.encode(body));
    final res = await req.close().timeout(const Duration(seconds: 8));
    final text = await res.transform(utf8.decoder).join();
    final flat = <String, String>{};
    res.headers.forEach((name, values) {
      flat[name.toLowerCase()] = values.join(', ');
    });
    return (res.statusCode, text, flat);
  } finally {
    client.close(force: true);
  }
}

// توقيع صفحة بنفس بناء شاهد التوقيع القائم — الطابع من ساعة الجدار
// (نافذة الانحراف تُقاس عليها لا على الساعة المحقونة)
String _sign({
  required String token,
  required String pairingId,
  required String correlationId,
}) {
  final stamp = DateTime.now().millisecondsSinceEpoch;
  // سطر الجسم الأخير: جسم الشهادات هنا الفراغ الصامت
  final bodySha = hexEncode(sha256(utf8.encode('')));
  final canonical = 'v1\n$pairingId\n$stamp\nPOST\n/\n$correlationId\n$bodySha';
  final keyBytes = [
    for (var i = 0; i + 1 < token.length; i += 2)
      int.parse(token.substring(i, i + 2), radix: 16),
  ];
  final signature = hexEncode(hmacSha256(keyBytes, utf8.encode(canonical)));
  return '$pairingId.$stamp.$signature';
}

void main() {
  setUp(() {
    _clockMs[0] = 1_000_000;
    _idSeq = 0;
  });

  test('a correct code without approval issues no token: the answer is '
      '202 pending and onPaired never fires', () async {
    final paired = <PairingInfo>[];
    final held = _HeldAsker();
    final pr = _confirmed(
      allowed: ['https://portal.example'],
      onPairingRequest: held.ask,
      pairedOut: paired,
    );
    final srv = _server(pr: pr);
    final port = await srv.start(preferredPort: 0);
    addTearDown(srv.stop);
    final offer = pr.startPairing();
    final (status, body, headers) = await _send(
      port,
      origin: 'https://portal.example',
      body: '{"pairingCode":"${offer.code}"}',
    );
    expect(status, 202, reason: 'the open question parks the attempt');
    final json = jsonDecode(body) as Map<String, Object?>;
    expect(json['ok'], true);
    expect(json['pending'], true);
    expect(json.containsKey('token'), isFalse);
    expect(
      headers['access-control-allow-origin'],
      'https://portal.example',
      reason: 'the pending answer is readable like the rest of the door',
    );
    expect(paired, isEmpty, reason: 'no token before the host answers');
    expect(pr.pairedCount, 0);
  });

  test('a denial kills the session: no token is issued and the same code '
      'reads pair_denied', () async {
    final paired = <PairingInfo>[];
    final pr = _confirmed(
      allowed: ['https://portal.example'],
      onPairingRequest: (request) => false,
      pairedOut: paired,
    );
    final offer = pr.startPairing();
    final out = await pr.pair(
      origin: 'https://portal.example',
      code: offer.code,
    );
    expect(out.rejection?.code, 'pair_denied');
    expect(out.rejection!.status, 403);
    expect(out.token, isNull);
    expect(paired, isEmpty);
    expect(pr.pairedCount, 0);
    // والرمز نفسه بعدها يقرأ الرفض ذاته: الجلسة ميتة الاقتران لا ميتة
    // السجل — المضيف رفض فلا توكن من هذا الرمز إلى انتهاء عمره
    final resend = await pr.pair(
      origin: 'https://portal.example',
      code: offer.code,
    );
    expect(resend.rejection?.code, 'pair_denied');
    expect(resend.token, isNull);
  });

  test(
    'sixty seconds without an answer is a denial on the injected clock',
    () async {
      final paired = <PairingInfo>[];
      final held = _HeldAsker();
      final pr = _confirmed(
        allowed: ['https://portal.example'],
        onPairingRequest: held.ask,
        pairedOut: paired,
      );
      final offer = pr.startPairing();
      final out = await pr.pair(
        origin: 'https://portal.example',
        code: offer.code,
      );
      expect(out.isPending, isTrue);
      // ستون ثانية كاملة بلا جواب على الساعة المحقونة — النافذة تُغلق
      // عندها فالسؤال يصير مرفوضاً لا معلقاً
      _clockMs[0] += 60_000;
      final resend = await pr.pair(
        origin: 'https://portal.example',
        code: offer.code,
      );
      expect(resend.rejection?.code, 'pair_denied');
      expect(resend.rejection!.status, 403);
      expect(paired, isEmpty);
      expect(pr.pairedCount, 0);
    },
  );

  test('approval issues a token bound to the origin the host was asked '
      'about, character for character', () async {
    final paired = <PairingInfo>[];
    PairingRequest? asked;
    final pr = _confirmed(
      allowed: ['https://portal.example'],
      onPairingRequest: (request) {
        asked = request;
        return true;
      },
      pairedOut: paired,
    );
    final offer = pr.startPairing();
    final out = await pr.pair(
      origin: 'https://portal.example',
      code: offer.code,
    );
    expect(out.rejection, isNull);
    expect(out.token, matches(RegExp(r'^[0-9a-f]{64}$')));
    // الربط حرفاً بالأصل الذي سُئل عنه المضيف
    expect(asked, isNotNull);
    expect(paired.single.origin, asked!.origin);
    // والدليل الحي: الإثبات الموقَّع من الأصل نفسه يعبر على الربط
    final proof = _sign(
      token: out.token!,
      pairingId: out.pairingId!,
      correlationId: 'confirm-bound',
    );
    final a = await pr.admit(
      origin: asked!.origin,
      method: 'POST',
      path: '/',
      pairingProof: proof,
      // النص الموقَّع يضم سطر معرف الارتباط — فالباب يحمله نفسه الذي
      // وُقِّع عليه وإلا خالف التوقيع
      correlationId: 'confirm-bound',
      proofBodySha256: hexEncode(sha256(utf8.encode(''))),
    );
    a.settle();
    expect(a.acceptedPath, IntakeAdmissionPath.originWithPairedToken);
  });

  test('the host receives the origin as it arrived, in punycode, never '
      'decoded', () async {
    const punycode = 'https://xn--mgberp4a5d4ar.example';
    PairingRequest? asked;
    final pr = _confirmed(
      allowed: [punycode],
      onPairingRequest: (request) {
        asked = request;
        return true;
      },
    );
    final offer = pr.startPairing();
    // الوارد بحروفه العليا وبشرطة ذيله: التطبيع يخفض ويقصّ ولا يفكّ
    final out = await pr.pair(
      origin: 'HTTPS://XN--MGBERP4A5D4AR.EXAMPLE/',
      code: offer.code,
    );
    expect(out.rejection, isNull);
    expect(asked, isNotNull);
    expect(
      asked!.origin,
      punycode,
      reason:
          'the bridge normalizes and never decodes - punycode stays '
          'punycode character for character',
    );
  });

  test('a second correct code while a question is pending asks the host '
      'once, never twice', () async {
    final held = _HeldAsker();
    final pr = _confirmed(
      allowed: ['https://portal.example'],
      onPairingRequest: held.ask,
    );
    final offer = pr.startPairing();
    final first = await pr.pair(
      origin: 'https://portal.example',
      code: offer.code,
    );
    expect(first.isPending, isTrue);
    final second = await pr.pair(
      origin: 'https://portal.example',
      code: offer.code,
    );
    expect(second.isPending, isTrue);
    expect(
      held.asks,
      1,
      reason:
          'the question is asked once per pairing session - the '
          're-send reads pending, never a second prompt',
    );
  });

  test('an approval callback that throws is a denial', () async {
    final paired = <PairingInfo>[];
    // الاستثناء المتزامن: رفض في الرحلة نفسها لا انهيار للباب
    final pr = _confirmed(
      allowed: ['https://portal.example'],
      onPairingRequest: (request) => throw StateError('host UI exploded'),
      pairedOut: paired,
    );
    final offer = pr.startPairing();
    final out = await pr.pair(
      origin: 'https://portal.example',
      code: offer.code,
    );
    expect(out.rejection?.code, 'pair_denied');
    expect(out.rejection!.status, 403);
    expect(out.token, isNull);
    final resend = await pr.pair(
      origin: 'https://portal.example',
      code: offer.code,
    );
    expect(resend.rejection?.code, 'pair_denied');
    expect(paired, isEmpty);
    // وخطأ مستقبل النداء داخل الحظ رفض كذلك: الجلسة تقرأ الرفض بعدها
    final pr2 = _confirmed(
      allowed: ['https://portal.example'],
      onPairingRequest: (request) async => throw StateError('host died'),
      pairedOut: paired,
    );
    final offer2 = pr2.startPairing();
    final parked = await pr2.pair(
      origin: 'https://portal.example',
      code: offer2.code,
    );
    expect(parked.isPending, isTrue);
    // تحويلٌ في طابور الأحداث لاستكمال المستقبل الفاشل — لا انتظار ساعة
    await Future<void>.delayed(Duration.zero);
    final afterError = await pr2.pair(
      origin: 'https://portal.example',
      code: offer2.code,
    );
    expect(afterError.rejection?.code, 'pair_denied');
  });

  test('five wrong codes from one origin do not stop another origin', () async {
    final held = _HeldAsker();
    final pr = _confirmed(
      allowed: ['https://portal.example', 'https://second.example'],
      onPairingRequest: held.ask,
    );
    // جلسة حية واحدة تمتص أخطاء الأصلين كلٍّ على ميزانيته
    pr.startPairing();
    for (var i = 0; i < 5; i++) {
      final out = await pr.pair(
        origin: 'https://portal.example',
        code: '00000$i',
      );
      expect(out.rejection?.code, 'pair_code_invalid', reason: 'attempt $i');
    }
    final over = await pr.pair(
      origin: 'https://portal.example',
      code: '999999',
    );
    expect(over.rejection?.code, 'pair_budget_exceeded');
    expect(over.rejection!.status, 429);
    expect(
      over.rejection!.retryAfterMs,
      isNotNull,
      reason: 'the wait names the honest remaining session life',
    );
    // الأصل الثاني بميزانيته الكاملة: الخطأ عنده invalid لا 429
    final secondWrong = await pr.pair(
      origin: 'https://second.example',
      code: '888888',
    );
    expect(secondWrong.rejection?.code, 'pair_code_invalid');
    // ورمزه الصحيح يعمل ويُسأل ويُوافق — لا يحمل ذنب جاره: نداء المضيف
    // مستقبَل فيقرأ الطريق الأول pending، والجواب يستكمل بتحويلٍ في
    // طابور الأحداث (لا انتظار ساعة) قبل الإعادة التي تسلّم التوكن
    final secondOffer = pr.startPairing();
    final parked = await pr.pair(
      origin: 'https://second.example',
      code: secondOffer.code,
    );
    expect(parked.isPending, isTrue, reason: 'the ask rides a held future');
    held.answerAll(true);
    await Future<void>.delayed(Duration.zero);
    final ok = await pr.pair(
      origin: 'https://second.example',
      code: secondOffer.code,
    );
    expect(ok.rejection, isNull);
    expect(ok.token, isNotNull);
    expect(held.asks, 1);
  });

  test('the fifty-first wrong code from different origins finds the session '
      'dead', () async {
    final origins = <String>[
      for (var i = 0; i < 51; i++) 'https://origin$i.example',
    ];
    final pr = _confirmed(
      allowed: origins,
      onPairingRequest: (request) => true,
    );
    final offer = pr.startPairing();
    // خمسون أصلاً بمحاولة خاطئة واحدة لكل منها: الجلسة تموت عند
    // الخمسين لا بعدها
    for (var i = 0; i < 50; i++) {
      final out = await pr.pair(origin: origins[i], code: '000001');
      expect(
        out.rejection?.code,
        'pair_code_invalid',
        reason: 'wrong attempt $i from its own origin',
      );
    }
    // الواحدة والخمسون تجد الجلسة ميتة: رمز مجهول لا ميزانية ولا جلسة
    final fiftyFirst = await pr.pair(origin: origins[50], code: '000001');
    expect(
      fiftyFirst.rejection?.code,
      'pair_code_invalid',
      reason:
          'the session died at its fiftieth wrong attempt - the next '
          'code finds no live session to charge',
    );
    // وحتى الرمز الصحيح لا يعيد الجلسة الميتة: الموت موت
    final dead = await pr.pair(origin: origins[0], code: offer.code);
    expect(dead.rejection?.code, 'pair_code_invalid');
    expect(dead.token, isNull);
  });

  test('202 pending, then the token after approval, and pair_denied after '
      'a denial', () async {
    final held = _HeldAsker();
    final pr = _confirmed(
      allowed: ['https://portal.example'],
      onPairingRequest: held.ask,
    );
    final srv = _server(pr: pr);
    final port = await srv.start(preferredPort: 0);
    addTearDown(srv.stop);
    // الطريق الكامل للسؤال المعلق: 202 ثم التوكن على الإعادة
    final firstOffer = pr.startPairing();
    final (pendingStatus, pendingBody, _) = await _send(
      port,
      origin: 'https://portal.example',
      body: '{"pairingCode":"${firstOffer.code}"}',
    );
    expect(pendingStatus, 202);
    final pendingJson = jsonDecode(pendingBody) as Map<String, Object?>;
    expect(pendingJson['pending'], true);
    held.answerAll(true);
    final (tokenStatus, tokenBody, _) = await _send(
      port,
      origin: 'https://portal.example',
      body: '{"pairingCode":"${firstOffer.code}"}',
    );
    expect(tokenStatus, 200);
    final tokenJson = jsonDecode(tokenBody) as Map<String, Object?>;
    expect(tokenJson['ok'], true);
    expect('${tokenJson['token']}', matches(RegExp(r'^[0-9a-f]{64}$')));
    // والسؤال المرفوض: 202 ثم pair_denied على الإعادة
    final secondOffer = pr.startPairing();
    final (deniedPending, deniedPendingBody, _) = await _send(
      port,
      origin: 'https://portal.example',
      body: '{"pairingCode":"${secondOffer.code}"}',
    );
    expect(deniedPending, 202);
    expect(
      (jsonDecode(deniedPendingBody) as Map<String, Object?>)['pending'],
      true,
    );
    held.answerAll(false);
    final (deniedStatus, deniedBody, _) = await _send(
      port,
      origin: 'https://portal.example',
      body: '{"pairingCode":"${secondOffer.code}"}',
    );
    expect(deniedStatus, 403);
    expect(deniedBody, contains('"error":"pair_denied"'));
  });

  test('the correct code from an origin other than the bound one is a wrong '
      'attempt on that origin and leaves the question untouched', () async {
    final held = _HeldAsker();
    final pr = _confirmed(
      allowed: ['https://portal.example', 'https://stranger.example'],
      onPairingRequest: held.ask,
    );
    final offer = pr.startPairing();
    final first = await pr.pair(
      origin: 'https://portal.example',
      code: offer.code,
    );
    expect(first.isPending, isTrue);
    // الرمز الصحيح نفسه من أصل آخر: محاولة خاطئة على صاحبها ولا تمس السؤال
    final stranger = await pr.pair(
      origin: 'https://stranger.example',
      code: offer.code,
    );
    expect(stranger.rejection?.code, 'pair_code_invalid');
    expect(stranger.token, isNull);
    expect(held.asks, 1, reason: 'the bound question stands untouched');
    // والمحاولة نفسها حُسبت على الأصل الغريب: خمس محاولاته ثم قفله هو
    for (var i = 0; i < 4; i++) {
      final more = await pr.pair(
        origin: 'https://stranger.example',
        code: '00000$i',
      );
      expect(more.rejection?.code, 'pair_code_invalid');
    }
    final strangerSpent = await pr.pair(
      origin: 'https://stranger.example',
      code: '777777',
    );
    expect(strangerSpent.rejection?.code, 'pair_budget_exceeded');
    // وصاحب السؤال يكمل طريقه: الموافقة تصدر التوكن — والجواب يستكمل
    // بتحويلٍ في طابور الأحداث قبل الإعادة، فجسم pair المتزامن يقرأ
    // الحالة المستكملة لا القديمة
    held.answerAll(true);
    await Future<void>.delayed(Duration.zero);
    final done = await pr.pair(
      origin: 'https://portal.example',
      code: offer.code,
    );
    expect(done.rejection, isNull);
    expect(done.token, isNotNull);
    expect(held.asks, 1);
  });

  test('an answer that completes after the deadline issues no token: the '
      'resend reads pair_denied', () async {
    final paired = <PairingInfo>[];
    final held = _HeldAsker();
    final pr = _confirmed(
      allowed: ['https://portal.example'],
      onPairingRequest: held.ask,
      pairedOut: paired,
    );
    final offer = pr.startPairing();
    final out = await pr.pair(
      origin: 'https://portal.example',
      code: offer.code,
    );
    expect(out.isPending, isTrue);
    // النافذة تغمض أولاً ثم يصل الجواب: متأخر فمهمل — لا توكن ولا أثر
    _clockMs[0] += 60_000;
    held.answerAll(true);
    // تحويلٌ في طابور الأحداث لاستكمال الجواب المتأخر — لا انتظار ساعة
    await Future<void>.delayed(Duration.zero);
    final resend = await pr.pair(
      origin: 'https://portal.example',
      code: offer.code,
    );
    expect(resend.rejection?.code, 'pair_denied');
    expect(resend.token, isNull);
    expect(paired, isEmpty, reason: 'the late answer issued nothing');
    expect(pr.pairedCount, 0);
  });

  test('the same answer inside the deadline issues the token', () async {
    final paired = <PairingInfo>[];
    final held = _HeldAsker();
    final pr = _confirmed(
      allowed: ['https://portal.example'],
      onPairingRequest: held.ask,
      pairedOut: paired,
    );
    final offer = pr.startPairing();
    final out = await pr.pair(
      origin: 'https://portal.example',
      code: offer.code,
    );
    expect(out.isPending, isTrue);
    // المضاد: الجواب نفسه داخل الحظ — الموافقة تصدر التوكن ومرة واحدة
    held.answerAll(true);
    await Future<void>.delayed(Duration.zero);
    final resend = await pr.pair(
      origin: 'https://portal.example',
      code: offer.code,
    );
    expect(resend.rejection, isNull);
    expect(resend.token, matches(RegExp(r'^[0-9a-f]{64}$')));
    expect(paired, hasLength(1));
    // والإعادة الثالثة تسلّم التوكن نفسه بلا نداء ثانٍ
    final again = await pr.pair(
      origin: 'https://portal.example',
      code: offer.code,
    );
    expect(again.token, resend.token);
  });

  test('decideBy is the question time plus sixty seconds on the injected '
      'clock', () async {
    PairingRequest? asked;
    final pr = _confirmed(
      allowed: ['https://portal.example'],
      onPairingRequest: (request) {
        asked = request;
        return true;
      },
    );
    final offer = pr.startPairing();
    final out = await pr.pair(
      origin: 'https://portal.example',
      code: offer.code,
    );
    expect(out.rejection, isNull);
    expect(asked, isNotNull);
    expect(
      asked!.decideBy.millisecondsSinceEpoch,
      _clockMs[0] + 60_000,
      reason:
          'the host closes its prompt at the injected clock reading '
          'the question was asked at, plus the window',
    );
  });

  test(
    'a qualified page pairs end to end with a synchronous approval',
    () async {
      final paired = <PairingInfo>[];
      final saved = <(String, String, int)>[];
      final rec = _Rec();
      final pr = IntakeProtection(telemetry: rec, nowMs: () => _clockMs[0])
        ..update(
          policy: const OriginPolicy(
            allowed: ['https://portal.example'],
            requireOriginWithToken: true,
          ),
          token: _t64,
        )
        ..enablePairing(
          onPairingRequest: (request) => true,
          onPaired: paired.add,
          onPairedSave: (origin, token, lifetimeMs) async {
            saved.add((origin, token, lifetimeMs));
          },
        );
      final offer = pr.startPairing();
      final out = await pr.pair(
        origin: 'https://portal.example',
        code: offer.code,
      );
      expect(out.isPending, isFalse, reason: 'the sync answer decides at once');
      expect(out.rejection, isNull);
      expect(out.token, matches(RegExp(r'^[0-9a-f]{64}$')));
      expect(out.pairingId, matches(RegExp(r'^[0-9a-f]{16}$')));
      expect(out.expiresInSeconds, 24 * 60 * 60);
      expect(paired, hasLength(1));
      // تحويلٌ في طابور الأحداث لخطاف الحفظ المحتوى — لا انتظار ساعة
      await Future<void>.delayed(Duration.zero);
      expect(saved, hasLength(1));
      expect(saved.single.$1, 'https://portal.example');
      expect(saved.single.$3, 24 * 60 * 60 * 1000);
    },
  );
}
