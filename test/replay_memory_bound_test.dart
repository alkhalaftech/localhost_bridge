// شاهد ذاكرة إعادة الإثبات: السقف يرفض لا يطرد (الإثبات الجديد فوق
// 4,096 يرد 503 بمهلة إعادة صادقة وما خُزن يبقى حراً بذاكرة الإعادة)،
// وحصة المعرف 1,024 ترفض صاحبها وحده 503 بمهلة إلى انتهاء أقدم مدخل له
// وغيره يواصل الإثبات، والساعة واحدة: عمر المدخل وقراءة الطابع على
// ساعة الجدار المحقونة ذاتها فالقفزات تحكم الاثنين معاً (القفزة
// للخلف لا تعيد فتح نافذة للباهت، والقفزة للأمام ترفض الباهت لعمره
// بلا حاجة مدخله وتقبل الطابع داخل نافذة الجدار الجديد — وهو ما
// يثبت التوحيد: بالقراءة القديمة رتيبةً لما قبل طابع مستقبلي أصلاً).
import 'dart:async';
import 'dart:convert';

import 'package:localhost_bridge/localhost_bridge.dart';
import 'package:localhost_bridge/src/digest.dart'
    show hexEncode, hmacSha256, sha256;
import 'package:test/test.dart';

const _origin = 'https://portal.example';

String _bodySha(String body) => hexEncode(sha256(utf8.encode(body)));
final _blankBodySha = _bodySha('');

String _sign({
  required String token,
  required String pairingId,
  required int stamp,
  String method = 'POST',
  String path = '/',
  String correlationId = '',
  String body = '',
}) {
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

/// A paired origin on an injectable wall clock (the one clock the stamp
/// freshness and the replay age both read). The auto-consent keeps the
/// witness on the channel, off the question window.
Future<(IntakeProtection, String, String)> _paired({
  required int Function() clock,
}) async {
  final protection =
      IntakeProtection(telemetry: const SilentTelemetry(), wallMs: clock)
        ..update(
          policy: OriginPolicy(
            allowed: [_origin],
            requireOriginWithToken: true,
            listedPerOriginPerMinute: 0,
          ),
          token: generateBridgeToken(),
        )
        ..enablePairing(onPairingRequest: (request) => true);
  final offer = protection.startPairing();
  final out = await protection.pair(origin: _origin, code: offer.code);
  if (out.rejection != null || out.token == null || out.pairingId == null) {
    throw StateError('witness setup failed: ${out.rejection?.code}');
  }
  return (protection, out.token!, out.pairingId!);
}

/// Several paired origins over ONE protection - one replay cache behind
/// them all.
Future<(IntakeProtection, List<(String, String)>)> _pairedPool({
  required int Function() clock,
  required int count,
}) async {
  final protection =
      IntakeProtection(telemetry: const SilentTelemetry(), wallMs: clock)
        ..update(
          policy: OriginPolicy(
            allowed: [_origin],
            requireOriginWithToken: true,
            listedPerOriginPerMinute: 0,
          ),
          token: generateBridgeToken(),
        )
        ..enablePairing(onPairingRequest: (request) => true);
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

void main() {
  test(
    'the 4,097th distinct proof reads 503 replay_memory_full with '
    'Retry-After, and replaying the first still refuses as a replay',
    () async {
      final clockMs = <int>[1_000_000];
      final (pr, members) = await _pairedPool(
        clock: () => clockMs[0],
        count: 4,
      );
      var accepted = 0;
      IntakeRejection? full;
      for (var i = 0; i < 4100; i++) {
        clockMs[0] = 1_000_000 + i;
        final (token, pairingId) = members[i % members.length];
        final a = await pr.admit(
          origin: _origin,
          pairingProof: _sign(
            token: token,
            pairingId: pairingId,
            stamp: clockMs[0],
            correlationId: 'c$i',
          ),
          proofBodySha256: _blankBodySha,
          correlationId: 'c$i',
        );
        a.settle();
        if (a.rejection == null) {
          accepted++;
        } else {
          full ??= a.rejection;
        }
      }
      expect(
        accepted,
        4096,
        reason:
            'four full per-pairing shares of 1,024 - the global cap '
            'refuses the newest proof and evicts nothing',
      );
      expect(full?.code, 'replay_memory_full');
      expect(full?.status, 503);
      expect(
        full?.retryAfterMs,
        greaterThanOrEqualTo(1000),
        reason: 'the honest hint points at the oldest stored entry',
      );
      // والمدخل الأول باقٍ بذاكرة الإعادة: إعادة إثباته ترفض إعادة (لا
      // طرد أزاله — الفيض رفض الأمر الجديد حصراً)
      clockMs[0] = 1_000_000 + 50_000;
      final (firstToken, firstPairingId) = members[0];
      final replayed = await pr.admit(
        origin: _origin,
        pairingProof: _sign(
          token: firstToken,
          pairingId: firstPairingId,
          stamp: 1_000_000,
          correlationId: 'c0',
        ),
        proofBodySha256: _blankBodySha,
        correlationId: 'c0',
      );
      replayed.settle();
      expect(
        replayed.rejection?.code,
        'pair_signature_replay',
        reason:
            'the first proof is still stored - replaying it refuses '
            'as a replay',
      );
    },
  );

  test('a clock jumped five minutes back does not reopen a window: the '
      'stale proof is refused', () async {
    final clockMs = <int>[1_000_000];
    final (pr, token, pairingId) = await _paired(clock: () => clockMs[0]);
    final proof = _sign(token: token, pairingId: pairingId, stamp: clockMs[0]);
    final entered = await pr.admit(
      origin: _origin,
      pairingProof: proof,
      proofBodySha256: _blankBodySha,
    );
    entered.settle();
    expect(entered.rejection, isNull);
    // القفزة للخلف: جدار الخادم خلف الطابع بخمس دقائق — الباهت خارج
    // نافذة الانحراف من الجهتين فيُرفض ولا تنفتح نافذة له
    clockMs[0] = 1_000_000 - 300_000;
    final stale = await pr.admit(
      origin: _origin,
      pairingProof: proof,
      proofBodySha256: _blankBodySha,
    );
    stale.settle();
    expect(
      stale.acceptedPath,
      isNull,
      reason:
          'the stale proof is refused - the unified wall clock never '
          'reopens a window behind itself',
    );
    expect(stale.rejection, isNotNull);
  });

  test('a clock jumped forward: the proof now outside the window is '
      'refused for its age and needs no entry', () async {
    final clockMs = <int>[1_000_000];
    final (pr, token, pairingId) = await _paired(clock: () => clockMs[0]);
    final proof = _sign(token: token, pairingId: pairingId, stamp: clockMs[0]);
    final entered = await pr.admit(
      origin: _origin,
      pairingProof: proof,
      proofBodySha256: _blankBodySha,
    );
    entered.settle();
    expect(entered.rejection, isNull);
    // القفزة للأمام فوق العمر كله: الباهت يُرفض لعمره (بوابة النضارة
    // تجيب قبل أي ذاكرة — فلا يحتاج مدخله أصلاً) وليس بإعادة محكومة
    clockMs[0] = 1_000_000 + 120_500;
    final aged = await pr.admit(
      origin: _origin,
      pairingProof: proof,
      proofBodySha256: _blankBodySha,
    );
    aged.settle();
    expect(
      aged.acceptedPath,
      isNull,
      reason:
          'refused for its age - the '
          'freshness gate answers before the cache does',
    );
    expect(aged.rejection, isNotNull);
    // والبرهان على الساعة الموحدة: الطابع داخل نافذة الجدار الجديد
    // يُقبل (بالقراءة القديمة رتيبةً كان يُرد باهتاً قبل أي حكم — فرق
    // عصر بلا نهاية بين الطابع ورتيبة الإنتاج)
    clockMs[0] = 1_000_000 + 121_000;
    final freshStamp = 1_000_000 + 61_000;
    final fresh = _sign(
      token: token,
      pairingId: pairingId,
      stamp: freshStamp,
      correlationId: 'fresh',
    );
    final freshAdmission = await pr.admit(
      origin: _origin,
      pairingProof: fresh,
      proofBodySha256: _blankBodySha,
      correlationId: 'fresh',
    );
    freshAdmission.settle();
    expect(
      freshAdmission.acceptedPath,
      IntakeAdmissionPath.originWithPairedToken,
      reason:
          'the unified wall clock accepts a stamp inside the new '
          "wall's window - the monotonic read never judged a stamp",
    );
  });

  test('a pairing that fills its 1,024 share reads 503 alone with '
      'Retry-After to its oldest entry while another pairing keeps '
      'proving', () async {
    final clockMs = <int>[1_000_000];
    final (pr, members) = await _pairedPool(clock: () => clockMs[0], count: 2);
    final (fullToken, fullPairingId) = members[0];
    final (otherToken, otherPairingId) = members[1];
    // حصة الأول تمتلئ 1,024 إثباتاً مقبولاً (طابع لكل ملي ثانية)
    for (var i = 0; i < 1024; i++) {
      clockMs[0] = 1_000_000 + i;
      final a = await pr.admit(
        origin: _origin,
        pairingProof: _sign(
          token: fullToken,
          pairingId: fullPairingId,
          stamp: clockMs[0],
          correlationId: 'f$i',
        ),
        proofBodySha256: _blankBodySha,
        correlationId: 'f$i',
      );
      a.settle();
      expect(a.rejection, isNull, reason: 'share entry $i is accepted');
    }
    // الفيض: الرفض له وحده 503 بمهلة إلى انتهاء أقدم مدخل له
    clockMs[0] = 1_000_000 + 1024;
    final overflow = await pr.admit(
      origin: _origin,
      pairingProof: _sign(
        token: fullToken,
        pairingId: fullPairingId,
        stamp: clockMs[0],
        correlationId: 'overflow',
      ),
      proofBodySha256: _blankBodySha,
      correlationId: 'overflow',
    );
    overflow.settle();
    expect(overflow.rejection?.code, 'replay_memory_full');
    expect(overflow.rejection?.status, 503);
    expect(
      overflow.rejection?.retryAfterMs,
      120_000 - 1024,
      reason:
          'the hint points at the pairing own oldest entry: '
          '120,000 - (now - first-seen)',
    );
    // والاقتران الآخر يواصل الإثبات كأن شيئاً لم يكن
    final other = await pr.admit(
      origin: _origin,
      pairingProof: _sign(
        token: otherToken,
        pairingId: otherPairingId,
        stamp: clockMs[0],
        correlationId: 'other',
      ),
      proofBodySha256: _blankBodySha,
      correlationId: 'other',
    );
    other.settle();
    expect(
      other.acceptedPath,
      IntakeAdmissionPath.originWithPairedToken,
      reason: 'the other pairing keeps proving untouched',
    );
  });
}
