// شاهد هوية مصدر منع التكرار المشتق على TrustedCommand: المصدر هو ما
// يفتّح سجل الإعادة به، فيُشتق من حقائق سجل الإدخال المقبولة أقواها
// أولا — معرّف الاقتران للمقترن، واسم مقبس الباب الموثوق، وبصمة التوكن
// (أول 16 محرفاً سداسياً من SHA-256 للتوكن الخام) لا التوكن نفسه أبداً،
// والأصل المطبّع للمقبول بأصله؛ والأمر المبني يدوياً بلا سجل يبقي
// source نفسه حرفاً. البناء على مستوى الحماية مباشرة بساعة محقونة —
// لا انتظار زمن ولا مقابس حية هنا، وطريقة التوقيع نفسها التي توقع بها
// الصفحة على السلك (canonical بسطر الجسم الأخير وHMAC بمفاتيح التوكن
// الخام المفكوكة).
import 'dart:convert';

import 'package:test/test.dart';
import 'package:localhost_bridge/localhost_bridge.dart';
import 'package:localhost_bridge/src/digest.dart'
    show hexEncode, hmacSha256, sha256;

const _t64 = 'a3f1c52e94b7d068f5e2a9c4b1d7e8036f9a2c5e8b1d7f04a6c9e2d5f8b3a1c7';

final _clockMs = <int>[1_000_000];

// يُقترن أصلاً مؤهلاً بسياسة الطبقتين ويعيد الثلاثية التي تبني بها
// الشواهد تواقيعها: الحماية المقترنة والتوكن المقترن ومعرّف الاقتران —
// والموافقة آلية متزامنة فموضوع الشاهد الاشتقاق لا نافذة السؤال
Future<(IntakeProtection, String, String)> _strictPaired() async {
  final protection =
      IntakeProtection(telemetry: SilentTelemetry(), nowMs: () => _clockMs[0])
        ..update(
          policy: const OriginPolicy(
            allowed: ['https://portal.example'],
            requireOriginWithToken: true,
            // موضوع هذا الملف الاشتقاق لا الحصص — بلا حصة يبقى المشهد كما
            // وُلد مهما تكرر النداء
            listedPerOriginPerMinute: 0,
          ),
          token: _t64,
        )
        ..enablePairing(onPairingRequest: (request) => true);
  final offer = protection.startPairing();
  final out = await protection.pair(
    origin: 'https://portal.example',
    code: offer.code,
  );
  if (out.rejection != null || out.token == null) {
    throw StateError('witness setup failed: ${out.rejection?.code}');
  }
  return (protection, out.token!, out.pairingId!);
}

// حماية مدرجة أصل واحد بلا طبقتين: مسارا التوكن والأصل المجردان
IntakeProtection _listed() =>
    IntakeProtection(telemetry: SilentTelemetry(), nowMs: () => _clockMs[0])
      ..update(
        policy: const OriginPolicy(
          allowed: ['https://portal.example'],
          listedPerOriginPerMinute: 0,
        ),
        token: _t64,
      );

// تجزئة الجسم سداسياً — سطر الجسم الأخير في canonical
String _bodySha(String body) => hexEncode(sha256(utf8.encode(body)));

// يبني ترويستَي التوقيع بنفس طريقة الصفحة حرفا: الطابع من ساعة الجدار
// الحقيقية (نافذة الانحراف تُقاس عليها) والمفتاح بايتات التوكن الخام
// المفكوكة من الhex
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

TrustedCommand _commandOf(IntakeAdmission admission) => TrustedCommand(
  source: admission.origin ?? 'unknown-origin',
  payloads: const <String>[],
  headers: const <String, String>{},
  correlationId: 'cid-dedup-identity',
  admission: admission,
);

void main() {
  setUp(() {
    _clockMs[0] = 1_000_000;
  });

  test(
    'a paired request derives its dedup source from the pairing id',
    () async {
      final (pr, token, pairingId) = await _strictPaired();
      final proof = _sign(token: token, pairingId: pairingId);
      final admission = await pr.admit(
        origin: 'https://portal.example',
        method: 'POST',
        path: '/',
        pairingProof: proof,
        proofBodySha256: _bodySha(''),
      );
      // الإثبات هو الهوية: مسار الطبقتين المقترنتين لا الأصل ولا التوكن —
      // والتحقق هنا في مكانه فالبصمة ممرَّرة والجسم هو ما وقّع عليه
      expect(admission.acceptedPath, IntakeAdmissionPath.originWithPairedToken);
      expect(
        _commandOf(admission).dedupSource,
        'pairing:$pairingId',
        reason:
            'the pairing id is the strongest fact the record holds, so '
            'two pages behind one listed origin never share a dedup entry',
      );
    },
  );

  test('a token request derives its dedup source from the token fingerprint, '
      'never the token itself', () async {
    final pr = _listed();
    final admission = await pr.admit(bridgeToken: _t64);
    expect(admission.acceptedPath, IntakeAdmissionPath.token);
    final fingerprint = hexEncode(sha256(utf8.encode(_t64))).substring(0, 16);
    final source = _commandOf(admission).dedupSource;
    expect(
      source,
      'token:$fingerprint',
      reason:
          'the holder set of the token is one dedup source, keyed '
          'by the fingerprint alone',
    );
    expect(
      source.contains(_t64),
      isFalse,
      reason: 'the raw token never rides the derived value',
    );
    expect(
      source.contains(_t64.substring(0, 16)),
      isFalse,
      reason: 'not even a prefix of the raw token may leak into it',
    );
  });

  test('an origin-admitted request derives its dedup source from the '
      'normalized origin', () async {
    final pr = _listed();
    final admission = await pr.admit(origin: 'https://portal.example');
    expect(admission.acceptedPath, IntakeAdmissionPath.listed);
    expect(
      _commandOf(admission).dedupSource,
      'origin:https://portal.example',
      reason: 'the normalized origin is the identity the policy qualified',
    );
  });

  test(
    'a unix-socket request derives its dedup source from the socket name',
    () async {
      final pr = _listed();
      final admission = await pr.admit(
        bridgeToken: _t64,
        socketName: 'bridge.sock',
      );
      // الباب الموثوق أخص من التوكن المشترك: المسار مقبول بالتوكن لكن
      // اسم المقبس هو ما وثق به الباب فكان هو الهوية
      expect(admission.acceptedPath, IntakeAdmissionPath.token);
      expect(admission.socketName, 'bridge.sock');
      expect(
        _commandOf(admission).dedupSource,
        'unix:bridge.sock',
        reason:
            'the owner-only socket vouches for its callers, so the '
            'socket name keys their dedup, not the shared token',
      );
    },
  );

  test('a hand-built command keeps its source as the dedup source', () {
    // بلا سجل إدخال لا حقيقة تُشتق — فالمصدر هو source نفسه، وغائب
    // الأصل يبقي unknown-origin كما بُني به لا مشتركاً من الخادم
    final command = TrustedCommand(
      source: 'unknown-origin',
      payloads: const <String>[],
      headers: const <String, String>{},
      correlationId: 'cid-hand-built',
    );
    expect(command.dedupSource, 'unknown-origin');
    expect(command.dedupSource, command.source);
    // وبأي قيمة سماها المضيف تبقى هي المصدر حرفاً — الاشتقاق لا يخترع
    // هوية بلا سجل
    const named = TrustedCommand(
      source: 'host-feed',
      payloads: <String>[],
      headers: <String, String>{},
      correlationId: 'cid-hand-built',
    );
    expect(named.dedupSource, 'host-feed');
    expect(named.dedupSource, named.source);
  });
}
