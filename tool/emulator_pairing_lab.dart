// شاهد المحاكي — الاقتران على Android: يشغّل تركيب المختبر نفسه على
// المضيف (جسر صارم بالاقتران المسلح + صفحة المختبر + مجمّع التقارير)
// ويطبع أوامر adb reverse بالمنافذ الفعلية وعنوان الفتح، ثم ينتظر أعلام
// الصفحة الخمسة من المجمع ويحسم PASS/INCOMPLETE بخروج واضح.
//
// لماذا أداة مستقلة؟ منافذ المختبر ephemeral داخل الاختبار فلا تعرفها
// أوامر adb، وكروم Android لا يفرغ DOM (لا --dump-dom) فالصفحة تعيد
// علاماتها إلى المجمّع — والقناة نفسها مثبتة على متصفح سطح مكتب في
// اختبار المختبر (شاهد «قناة التقرير») قبل أن يسلكها المحاكي.
//
// الاستعمال حرفيا (من جذر الحزمة):
//   dart run tool/emulator_pairing_lab.dart
// يطبع ثلاثة أسطر تنفيذية؛ نفّذها على المضيف:
//   adb reverse tcp:<جسر> tcp:<جسر> && adb reverse tcp:<صفحة> tcp:<صفحة>
//   adb shell am start -a android.intent.action.VIEW -d "http://127.0.0.1:<صفحة>/?report=1"
// فتفتح الصفحة على كروم المحاكي وتقرأ الأداة الأعلام وتحسم.
//
// صفحة هذه الأداة مرآة مختصرة لكتلة الاقتران في صفحة المختبر
// (browser_lab_test.dart) بنفس الcanonical والتوقيع وبالمفتاح نفسه:
// بايتات التوكن الخام الاثنتان والثلاثون مفكوكة من الhex — والشاهد
// الحاكم يبقى اختبار المختبر؛ هذه الأداة قناة تشغيل على المحاكي حصرا.
import 'dart:convert';
import 'dart:io';

import 'package:localhost_bridge/localhost_bridge.dart';

String _page({required int bridgePort, required String code}) =>
    '''
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>localhost_bridge emulator pairing lab</title></head>
<body>
<pre id="lab-results"></pre>
<script>
'use strict';
const BRIDGE = 'http://127.0.0.1:$bridgePort';
const PAIRING_CODE = '$code';
const results = document.getElementById('lab-results');
const marks = [];
function mark(line) { marks.push(line); results.textContent += line + '\\n'; }

// PAGE-PROOF-BEGIN
// توقيع الصفحة بنفس طريقة التصميم حرفا: HMAC-SHA-256 عبر WebCrypto فوق
// canonical = "v1\\n<pairingId>\\n<stamp>\\n<method>\\n<path>\\n<cid>\\n<sha256(body)>" —
// 127.0.0.1 سياق آمن فcrypto.subtle متاح على http الحلقي، وسطر الجسم
// الأخير يربط التوقيع ببايتات الجسم المرسلة بعينها
async function signProof(tokenHex, pairingId, method, path, correlationId, body) {
  const stamp = Date.now();
  const bodyDigest = await crypto.subtle.digest(
      'SHA-256', new TextEncoder().encode(body));
  const bodyHex = Array.from(new Uint8Array(bodyDigest))
      .map(b => b.toString(16).padStart(2, '0')).join('');
  const canonical = 'v1\\n' + pairingId + '\\n' + stamp + '\\n' +
                    method + '\\n' + path + '\\n' + correlationId +
                    '\\n' + bodyHex;
  const keyBytes = new Uint8Array(
      tokenHex.match(/.{2}/g).map(h => parseInt(h, 16)));
  const key = await crypto.subtle.importKey(
      'raw', keyBytes, {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']);
  const sig = await crypto.subtle.sign(
      'HMAC', key, new TextEncoder().encode(canonical));
  const sigHex = Array.from(new Uint8Array(sig))
      .map(b => b.toString(16).padStart(2, '0')).join('');
  return pairingId + '.' + stamp + '.' + sigHex;
}

// التحقق بWebCrypto بمشتق مفتاح الإثبات نفسه (البايتات المفكوكة):
// الرد بنص r1 (المعرف ومعرف الارتباط والحالة وSHA-256 بايتات الجسم)
// — ردٌ بلا توقيع صحيح فشلٌ لا نتيجة، ورفضٌ غير موقَّع لا يُبنى
// عليه قرار
async function verifyReplySig(tokenHex, sigValue, pairingId, correlationId, status, bodyText) {
  const dot = sigValue.indexOf('.');
  if (dot <= 0) return false;
  if (sigValue.slice(0, dot) !== pairingId) return false;
  const sigBytes = new Uint8Array(
      sigValue.slice(dot + 1).match(/.{2}/g).map(h => parseInt(h, 16)));
  const bodyDigest = await crypto.subtle.digest(
      'SHA-256', new TextEncoder().encode(bodyText));
  const canonical = 'r1\\n' + pairingId + '\\n' + correlationId + '\\n' +
                    status + '\\n' +
                    Array.from(new Uint8Array(bodyDigest))
                        .map(b => b.toString(16).padStart(2, '0')).join('');
  const keyBytes = new Uint8Array(
      tokenHex.match(/.{2}/g).map(h => parseInt(h, 16)));
  const key = await crypto.subtle.importKey(
      'raw', keyBytes, {name: 'HMAC', hash: 'SHA-256'}, false, ['verify']);
  return crypto.subtle.verify(
      'HMAC', key, sigBytes, new TextEncoder().encode(canonical));
}
// PAGE-PROOF-END

(async () => {
  mark('EMU-PAGE-ORIGIN:' + location.origin);
  // حد إعادة الإرسال بعد الـ202: السؤال معلق على المضيف ويُجاب مستقبلاً
  // فيمرّ الطريق الحقيقي — إعادة محدودة بالرمز نفسه حتى التوكن أو الرفض
  // لا انتظار مفتوح، وكل خطوة بعلامتها المسمّاة
  const RESEND_LIMIT = 5;
  const RESEND_GAP_MS = 250;
  const sleepMs = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const pairOnce = () => fetch(BRIDGE + '/pair', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({pairingCode: PAIRING_CODE}),
  });
  try {
    let pairRes = await pairOnce();
    let pairBody = await pairRes.json().catch(() => null);
    if (pairRes.status === 202 && pairBody && pairBody.pending === true) {
      mark('EMU-PAIR-PENDING:202');
      for (let attempt = 1; attempt <= RESEND_LIMIT; attempt++) {
        await sleepMs(RESEND_GAP_MS);
        pairRes = await pairOnce();
        pairBody = await pairRes.json().catch(() => null);
        mark('EMU-PAIR-RESEND:' + attempt + ':' + pairRes.status);
        if (pairRes.status !== 202) break;
      }
      if (pairRes.status === 202) {
        mark('EMU-PAIR-STILL-PENDING:' + RESEND_LIMIT);
      } else {
        mark('EMU-PAIR-RESOLVED:' + pairRes.status);
      }
    }
    if (pairRes.status === 200 && pairBody && pairBody.token) {
      const proof = await signProof(
          pairBody.token, pairBody.pairingId, 'POST', '/', 'emu-paired-1',
          '["EMULATOR-WITNESS"]');
      const signed = await fetch(BRIDGE, {
        method: 'POST',
        headers: {'Content-Type': 'application/json',
                  'X-Bridge-Pairing': proof,
                  'X-Correlation-Id': 'emu-paired-1'},
        body: '["EMULATOR-WITNESS"]',
      });
      const signedText = await signed.clone().text();
      let signedBody = null;
      try { signedBody = JSON.parse(signedText); } catch (e) {}
      mark('EMU-PAIRED:' + signed.status + ':' +
           (signedBody && signedBody.ok === true ? 'true' : 'false'));
      // تحقق توقيع الرد بمشتق مفتاح الإثبات نفسه: رد بلا توقيع
      // صحيح فشلٌ لا نتيجة
      const sigHeader = signed.headers.get('x-bridge-signature');
      const sigVerified = sigHeader
          ? await verifyReplySig(pairBody.token, sigHeader,
              pairBody.pairingId, 'emu-paired-1', signed.status, signedText)
          : false;
      mark('EMU-PAIRED-SIG:' + (sigVerified ? 'ok' : 'failure'));
      const replay = await fetch(BRIDGE, {
        method: 'POST',
        headers: {'Content-Type': 'application/json',
                  'X-Bridge-Pairing': proof,
                  'X-Correlation-Id': 'emu-paired-1'},
        body: '["EMULATOR-WITNESS"]',
      });
      const replayBody = await replay.json().catch(() => null);
      mark('EMU-REPLAY:' + replay.status + ':' +
           (replayBody && replayBody.error ? replayBody.error : 'no-error'));
      const bare = await fetch(BRIDGE, {
        method: 'POST',
        headers: {'Content-Type': 'application/json',
                  'X-Correlation-Id': 'emu-bare-1'},
        body: '["EMULATOR-WITNESS"]',
      });
      const bareBody = await bare.json().catch(() => null);
      mark('EMU-BARE:' + bare.status + ':' +
           (bareBody && bareBody.error ? bareBody.error : 'no-error'));
      // الرفض غير الموقَّع (قبل تحقق الإثبات) لا يُبنى عليه قرار
      mark('EMU-REJECT-UNSIGNED:no-decision');
    } else {
      mark('EMU-PAIRING:' + pairRes.status + ':' +
           (pairBody && pairBody.error ? pairBody.error : 'unreadable'));
    }
  } catch (browserError) {
    mark('EMU-THREW');
  }
  // العودة إلى المجمّع على أصل الصفحة نفسه — آخر نداء في الصفحة
  try {
    await fetch('/lab-report', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({marks: marks}),
    });
  } catch (e) {
    mark('EMU-REPORT:THREW');
  }
})();
</script>
</body>
</html>
''';

Future<void> main() async {
  final protection = IntakeProtection(telemetry: const SilentTelemetry());
  final pageServer = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  final pageOrigin = 'http://127.0.0.1:${pageServer.port}';
  protection.update(
    policy: OriginPolicy(allowed: [pageOrigin], requireOriginWithToken: true),
    token: generateBridgeToken(),
  );
  // الموافقة مستقبلٌ يُجاب فوراً بعد الرحلة الأولى فيقرأ السلك 202 ثم
  // التوكن على الإعادة — الطريق الحقيقي للسؤال لا مختصر متزامن
  protection.enablePairing(onPairingRequest: (request) async => true);
  final bridge = LocalIntakeServer(
    onCommand: (_) async => const CommandOutcome(ok: true),
    telemetry: const SilentTelemetry(),
    correlationIdGenerator: () =>
        'emu-${DateTime.now().microsecondsSinceEpoch}',
    protection: protection,
  );
  final bridgePort = await bridge.start(preferredPort: 0);
  final offer = protection.startPairing();
  final html = _page(bridgePort: bridgePort, code: offer.code);

  final reports = <Map<String, Object?>>[];
  pageServer.listen((request) async {
    if (request.uri.path == '/lab-report') {
      if (request.method == 'POST') {
        final body = await utf8.decoder.bind(request).join();
        try {
          reports.add((jsonDecode(body) as Map).cast<String, Object?>());
        } on FormatException {
          reports.add(<String, Object?>{'marks': <Object?>[]});
        }
        for (final mark in (reports.last['marks'] as List? ?? const [])) {
          stdout.writeln('[EMULATOR-WITNESS] $mark');
        }
        request.response.headers.contentType = ContentType.json;
        request.response.write('{"ok":true}');
        await request.response.close();
        return;
      }
      request.response.headers.contentType = ContentType.json;
      request.response.write(jsonEncode(reports));
      await request.response.close();
      return;
    }
    if (request.uri.path != '/') {
      request.response.statusCode = HttpStatus.notFound;
      await request.response.close();
      return;
    }
    request.response.headers.contentType = ContentType.html;
    request.response.write(html);
    await request.response.close();
  });

  stdout.writeln('EMULATOR-WITNESS: the lab is up - run these on the host:');
  stdout.writeln(
    '  adb reverse tcp:$bridgePort tcp:$bridgePort && '
    'adb reverse tcp:${pageServer.port} tcp:${pageServer.port}',
  );
  stdout.writeln(
    '  adb shell am start -a android.intent.action.VIEW '
    '-d "http://127.0.0.1:${pageServer.port}/?report=1"',
  );
  stdout.writeln('waiting for the page marks (Ctrl+C to abort)...');

  const wanted = <String>[
    'EMU-PAIR-PENDING:202',
    'EMU-PAIR-RESOLVED:200',
    'EMU-PAIRED:200:true',
    'EMU-REPLAY:403:pair_signature_replay',
    'EMU-BARE:403:token_required',
  ];
  final deadline = DateTime.now().add(const Duration(minutes: 3));
  var pass = false;
  while (DateTime.now().isBefore(deadline)) {
    await Future<void>.delayed(const Duration(milliseconds: 500));
    final seen = reports
        .expand((r) => (r['marks'] as List? ?? const []).cast<String>())
        .toList();
    pass = wanted.every(seen.contains);
    if (pass) break;
  }
  await bridge.stop();
  await pageServer.close(force: true);
  if (pass) {
    stdout.writeln(
      'EMULATOR-WITNESS: PASS - pair, signed command, replay '
      'refusal, and the bare strict refusal all read on the emulator '
      'browser',
    );
    exit(0);
  }
  stdout.writeln(
    'EMULATOR-WITNESS: INCOMPLETE - the marks did not arrive '
    'within three minutes; check the adb reverse commands above and '
    'the emulator Chrome version',
  );
  exit(1);
}
