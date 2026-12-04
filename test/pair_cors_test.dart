// شاهد صدى باب الاقتران على السلك (POST وOPTIONS على /pair): المؤهل
// وحده يقرأ الرد — غير المؤهل يحجب المتصفح حكمه كله فلا يصير باب
// الإقلاع قناة قراءة لكل صفحة. غير المؤهل هنا أصلُ اكتشاف سؤاله
// معلّق: صدى القبول كان يجيب له بينما تأهيل الاقتران يستثنيه، فالاختبار
// الحدّي على الفرق بين القاعدتين لا على الأجنبي الذي كان الpreflight
// خاصته صامتاً أصلاً. والمضادتان تثبتان أن الأصل المؤهل ما زال يقرأ
// بابه نجاحاً ورفضاً. عناوين إنجليزية (حزمة منشورة)؛ الساعة محقونة
// عبر nowMs فلا انتظار زمن ولا اعتماد على سرعة المشغّل.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:localhost_bridge/localhost_bridge.dart';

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
String _cid() => 'pair-cors-${_idSeq++}';

LocalIntakeServer _server({required IntakeProtection pr, required _Rec rec}) =>
    LocalIntakeServer(
      telemetry: rec,
      correlationIdGenerator: _cid,
      nowMs: () => _clockMs[0],
      onCommand: (_) async => const CommandOutcome(ok: true),
      protection: pr,
    );

IntakeProtection _strictListed(_Rec rec) =>
    IntakeProtection(telemetry: rec, nowMs: () => _clockMs[0])
      ..update(
        policy: OriginPolicy(
          allowed: ['https://portal.example'],
          requireOriginWithToken: true,
          // نداء الموافقة مسلّح وجوابه لا يكتمل أبدا: الأصل الغريب يبقى
          // سؤالاً معلّقاً لم يشهد له المستضيف — وصدى القبول يجيب له
          // (أصل اكتشاف) بينما تأهيل الاقتران يستثنيه، فالفرق بين
          // القاعدتين هو نفسه ما يقيسه الشاهد
          onUnknownOrigin: (origin) => Completer<OriginConsent>().future,
        ),
        token: _t64,
      )
      // موافقة آلية متزامنة: موضوع هذا الملف صدى الباب لا نافذة السؤال
      ..enablePairing(onPairingRequest: (request) => true);

Future<(int, String, Map<String, String>)> _send(
  int port, {
  String method = 'POST',
  String path = '/pair',
  String? origin,
  Map<String, String> headers = const {},
  String? body,
}) async {
  final client = HttpClient();
  try {
    final req = await client.open(method, '127.0.0.1', port, path);
    if (origin != null) req.headers.set('Origin', origin);
    headers.forEach(req.headers.set);
    if (body != null) {
      req.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
      req.add(utf8.encode(body));
    }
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

String _pairBody(String code) => '{"pairingCode":"$code"}';

void main() {
  setUp(() {
    _clockMs[0] = 1_000_000;
    _idSeq = 0;
  });

  test('POST /pair from an unqualified origin carries no '
      'Access-Control-Allow-Origin', () async {
    final rec = _Rec();
    final pr = _strictListed(rec);
    final srv = _server(pr: pr, rec: rec);
    final port = await srv.start(preferredPort: 0);
    addTearDown(srv.stop);
    // أصل اكتشاف سؤاله معلّق يصل الباب بجسم سليم: صدى القبول كان يجيب
    // له، وبوابة التأهيل ترفضه قبل حكم الرمز — والصدى بقرار التأهيل
    // نفسه فلا ترويسة قراءة أصلاً
    final (status, body, headers) = await _send(
      port,
      origin: 'https://stranger.example',
      body: _pairBody('123456'),
    );
    expect(status, 403);
    expect(body, contains('"error":"origin_not_listed"'));
    expect(
      headers.containsKey('access-control-allow-origin'),
      isFalse,
      reason: 'the browser must block reading whatever the door answered',
    );
  });

  test('OPTIONS /pair from an unqualified origin carries no '
      'Access-Control-Allow-Origin', () async {
    final rec = _Rec();
    final pr = _strictListed(rec);
    final srv = _server(pr: pr, rec: rec);
    final port = await srv.start(preferredPort: 0);
    addTearDown(srv.stop);
    // الpreflight على باب الاقتران يقرأ تأهيل الاقتران لا صدى القبول:
    // أصل الاكتشاف الذي كان صدى القبول يجيب preflight الخاص به لا يرى
    // ترويسة القراءة على باب الاقتران حتى على الـ204
    final (status, _, headers) = await _send(
      port,
      method: 'OPTIONS',
      origin: 'https://stranger.example',
    );
    expect(status, 204);
    expect(
      headers.containsKey('access-control-allow-origin'),
      isFalse,
      reason: 'an unvouched origin gets no preflight echo on the pairing door',
    );
  });

  test('POST /pair from a qualified origin echoes its origin', () async {
    final rec = _Rec();
    final pr = _strictListed(rec);
    final srv = _server(pr: pr, rec: rec);
    final port = await srv.start(preferredPort: 0);
    addTearDown(srv.stop);
    // المضاد: الأصل المدرج يفتح الباب برمز صحيح ويقرأ رده بنجاحه
    final offer = pr.startPairing();
    final (status, body, headers) = await _send(
      port,
      origin: 'https://portal.example',
      body: _pairBody(offer.code),
    );
    expect(status, 200);
    expect(body, contains('"ok":true'));
    expect(
      headers['access-control-allow-origin'],
      'https://portal.example',
      reason: 'the qualified page still reads its own door',
    );
  });

  test('OPTIONS /pair from a qualified origin echoes its origin', () async {
    final rec = _Rec();
    final pr = _strictListed(rec);
    final srv = _server(pr: pr, rec: rec);
    final port = await srv.start(preferredPort: 0);
    addTearDown(srv.stop);
    // المضاد: الpreflight للأصل المؤهل يجاب بصدى أصله كي يصل الطلب أصلاً
    final (status, _, headers) = await _send(
      port,
      method: 'OPTIONS',
      origin: 'https://portal.example',
    );
    expect(status, 204);
    expect(
      headers['access-control-allow-origin'],
      'https://portal.example',
      reason: 'the qualified preflight stays answerable',
    );
  });
}
