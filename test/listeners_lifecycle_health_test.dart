// المستمعات ودورة الحياة وصفحة الصحة: مستمع ::1 الاختياري يوسّع
// سلطات المضيف في البدء نفسه، ومستمع مقبس unix الاختياري يخدم
// عملاء CLI المحليين خلف أذونات ملف للمالك وحده، وpause/resume
// يعيدان ربط المنفذ المحفوظ (أو يرفضانه بفشل الربط المسمى حين
// أخذه process آخر)، ومعلومات النسخة تحمل المنفذ الفعلي ومعرف
// نسخة مستقراً وإصدار البروتوكول، وصفحة /health المسلَّحة تعبر
// البوابة الواقفة وتجيب الأصل المقبول وحده بلا إصدار ولا تفصيل.
// والافتراضي نفسه صار يسلح مستمع ::1 في هذه النسخة: الخياران
// الآخران مطفأان افتراضياً والسلك غير المسلَّح مطابق حرفاً بحرف
// للإصدارات السابقة (‏GET ‏/health ما يزال يقرأ 405، ومجموعة
// السلطات تحفظ صور IPv4 للعودة المحلية بعينها).
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:localhost_bridge/localhost_bridge.dart';
import 'package:localhost_bridge/src/intake_invariants.dart'
    show computeAuthorities;
import 'package:test/test.dart';

const _t64 = 'a3f1c52e94b7d068f5e2a9c4b1d7e8036f9a2c5e8b1d7f04a6c9e2d5f8b3a1c7';

class Rig {
  late final LocalIntakeServer srv;
  late final IntakeProtection protection;
  final commands = <TrustedCommand>[];
}

Future<Rig> rig({
  BridgeConfig? config,
  OriginPolicy policy = const OriginPolicy(),
  String? token = _t64,
}) async {
  final r = Rig();
  r.protection = IntakeProtection(telemetry: const SilentTelemetry())
    ..update(policy: policy, token: token);
  r.srv = LocalIntakeServer(
    onCommand: (cmd) async {
      r.commands.add(cmd);
      return const CommandOutcome(ok: true);
    },
    telemetry: const SilentTelemetry(),
    correlationIdGenerator: () => 'j18-1',
    protection: r.protection,
    config: config ?? const BridgeConfig(),
  );
  await r.srv.start(preferredPort: 0);
  return r;
}

/// A token-riding POST command the way a local CLI sends it: the shared
/// token, no Origin, no fetch metadata - the standing token path.
Future<(int status, Map<String, Object?> json, Map<String, String> headers)>
postCommand(
  String host,
  int port, {
  required String token,
  String path = '/',
}) async {
  final client = HttpClient();
  final req = await client.postUrl(Uri.parse('http://$host:$port$path'));
  if (token.isNotEmpty) req.headers.set('X-Bridge-Token', token);
  req.headers.contentType = ContentType.json;
  req.write('["PING"]');
  final resp = await req.close().timeout(const Duration(seconds: 10));
  final text = await resp.transform(utf8.decoder).join();
  final headers = <String, String>{};
  resp.headers.forEach(
    (name, values) => headers[name.toLowerCase()] = values.first,
  );
  client.close(force: true);
  return (resp.statusCode, jsonDecode(text) as Map<String, Object?>, headers);
}

/// A GET request read to the end, with a host/origin override so the
/// authority gate and the origin gate are exercised independently of the
/// dial address.
Future<(HttpClientResponse, String)> get(
  String host,
  int port,
  String path, {
  String? hostHeader,
  String? origin,
  String? token,
}) async {
  final client = HttpClient();
  final req = await client.openUrl('GET', Uri.parse('http://$host:$port$path'));
  if (hostHeader != null) req.headers.set(HttpHeaders.hostHeader, hostHeader);
  if (origin != null) req.headers.set('Origin', origin);
  if (origin != null) {
    req.headers.set('Sec-Fetch-Mode', 'cors');
    req.headers.set('Sec-Fetch-Dest', 'empty');
  }
  if (token != null) req.headers.set('X-Bridge-Token', token);
  final resp = await req.close().timeout(const Duration(seconds: 10));
  final body = await resp.transform(utf8.decoder).join();
  client.close(force: true);
  return (resp, body);
}

/// Decodes a chunked body the way any raw HTTP client must - the managed
/// close frames its reply as chunks (the same bytes a raw TCP client
/// reads; HttpClient decodes them transparently there).
String _decodeChunked(String body) {
  final out = StringBuffer();
  var i = 0;
  while (i < body.length) {
    final lineEnd = body.indexOf('\r\n', i);
    if (lineEnd < 0) break;
    final size = int.parse(body.substring(i, lineEnd), radix: 16);
    if (size == 0) break;
    out.write(body.substring(lineEnd + 2, lineEnd + 2 + size));
    i = lineEnd + 2 + size + 2;
  }
  return out.toString();
}

/// One raw HTTP POST over a connected unix socket - the CLI client shape:
/// the socket path is the transport fact, the request line is plain HTTP.
Future<(int status, Map<String, Object?> json)> unixCommand(
  String socketPath, {
  required String token,
}) async {
  final socket = await Socket.connect(
    InternetAddress(socketPath, type: InternetAddressType.unix),
    0,
  );
  final head =
      'POST / HTTP/1.1\r\n'
      'Host: localhost\r\n'
      'X-Bridge-Token: $token\r\n'
      'Content-Type: application/json\r\n'
      'Content-Length: 8\r\n'
      'Connection: close\r\n\r\n["PING"]';
  socket.add(utf8.encode(head));
  await socket.flush();
  final reply = await utf8.decoder
      .bind(socket)
      .join()
      .timeout(const Duration(seconds: 10));
  socket.destroy();
  final headerBlock = reply.indexOf('\r\n\r\n');
  final statusLine = reply.split('\r\n').first;
  final status = int.parse(statusLine.split(' ')[1]);
  final headers = reply.substring(0, headerBlock).toLowerCase();
  final rawBody = reply.substring(headerBlock + 4);
  final body = headers.contains('transfer-encoding: chunked')
      ? _decodeChunked(rawBody)
      : rawBody;
  final json = jsonDecode(body) as Map<String, Object?>;
  return (status, json);
}

bool get _isPosix => Platform.isLinux || Platform.isMacOS;

/// A fresh owner-only temp directory to hand as the unix socket parent;
/// the caller owns the cleanup. The socket path itself is chosen by the
/// package - it creates its own private directory inside this parent and
/// the live path reads from the server's unixSocketPath getter.
Future<Directory> _unixParentDir() async {
  final dir = await Directory.systemTemp.createTemp('lb-j18-sock-');
  // عقد التمهيد: الأب الممرر للحزمة للمالك وحده — والمجلد المؤقت قد يولد
  // 0755 لا 0700 باختلاف المنصة فيجب التضييق الصريح قبل تمريره
  await Process.run('/bin/chmod', <String>['700', dir.path]);
  return dir;
}

void main() {
  // ── شاهد الـ::1: المستمع الاختياري يخدم ويعيد الربط، والسلطات تتوسع ──
  test('the optional ::1 listener serves commands and rebinds with the '
      'IPv4 listener on a fresh start', () async {
    final r = await rig(config: const BridgeConfig(listenIPv6Loopback: true));
    addTearDown(r.srv.stop);
    final port = r.srv.port;
    final (status4, json4, _) = await postCommand(
      '127.0.0.1',
      port,
      token: _t64,
    );
    expect(status4, 200, reason: 'the standing IPv4 listener keeps its course');
    expect(json4['ok'], isTrue);
    final (status6, json6, _) = await postCommand('[::1]', port, token: _t64);
    expect(status6, 200, reason: 'the armed ::1 listener serves the same wire');
    expect(json6['ok'], isTrue);
    // إعادة الربط: stop ثم start من جديد يخدم العنوين معا
    await r.srv.stop();
    expect(r.srv.isListening, isFalse);
    final rebound = await r.srv.start(preferredPort: port);
    expect(rebound, port);
    final (status4b, _, _) = await postCommand('127.0.0.1', port, token: _t64);
    expect(status4b, 200, reason: 'the IPv4 address rebinds');
    final (status6b, _, _) = await postCommand('[::1]', port, token: _t64);
    expect(status6b, 200, reason: 'the ::1 address rebinds');
  });

  test('arming the ::1 listener widens the Host authorities in the same '
      'start - [::1]:port is an authority only then', () async {
    final r = await rig(config: const BridgeConfig(listenIPv6Loopback: true));
    addTearDown(r.srv.stop);
    final port = r.srv.port;
    final (status, _, _) = await postCommand('127.0.0.1', port, token: _t64);
    expect(status, 200);
    // Host بصيغة الـIPv6 يمرّ وهو مسلح: الطلب يعبر بوابة السلطة ويصل
    // بوابة الطريقة (405 كأي GET) — أما غير المحلي فيُرد 403 قبلهما
    final (v6hostResp, _) = await get(
      '127.0.0.1',
      port,
      '/',
      hostHeader: '[::1]:$port',
    );
    expect(
      v6hostResp.statusCode,
      405,
      reason:
          'the armed ::1 listener adds its Host forms to the same '
          'authority set - the request crosses the authority gate and '
          'reads the standing method gate, not the 403 refusal',
    );
    await r.srv.stop();
    // مطفأً صراحةً المجموعة تبقى حرفا كما هي: Host بذاته يُرد 403 —
    // الافتراضي نفسه صار يسلح المستمع فالإطفاء هنا قرار معلن لا غياب
    final off = await rig(
      config: const BridgeConfig(listenIPv6Loopback: false),
    );
    addTearDown(off.srv.stop);
    final (refusedResp, refusedBody) = await get(
      '127.0.0.1',
      off.srv.port,
      '/',
      hostHeader: '[::1]:${off.srv.port}',
    );
    expect(refusedResp.statusCode, 403);
    expect(refusedBody, contains('"error":"blocked_by_protection"'));
  });

  test('computeAuthorities keeps the IPv4 forms and adds the ::1 forms '
      'exactly when asked', () {
    final off = computeAuthorities(9200, const []);
    expect(off.contains('[::1]:9200'), isFalse);
    expect(off.contains('::1'), isFalse);
    expect(off.length, 4);
    final on = computeAuthorities(9200, const [], ipv6Loopback: true);
    expect(on.contains('[::1]:9200'), isTrue);
    expect(on.contains('::1'), isTrue);
    expect(on.contains('127.0.0.1:9200'), isTrue);
    expect(on.contains('localhost:9200'), isTrue);
    expect(on.contains('127.0.0.1'), isTrue);
    expect(on.contains('localhost'), isTrue);
    expect(on.length, 6);
  });

  // ── شاهد الـUnix socket: الطلب يُخدم والملف بصلاحيات المالك وحده ──
  test('the optional unix-socket listener serves a local CLI client and '
      'the socket file carries owner-only permissions', () async {
    if (!_isPosix) {
      return; // مقابس unix واقعة في Linux/macOS؛ الشاهد الحي يشغّل هناك
    }
    final dir = await _unixParentDir();
    addTearDown(() async {
      try {
        await dir.delete(recursive: true);
      } on Object {
        // التنظيف بالمحاولة الحسنة: شجرة المقبس من شغل الحزمة وحدها
      }
    });
    final r = await rig(
      policy: const OriginPolicy(requireFetchMetadata: false),
      config: BridgeConfig(unixSocketDir: dir.path),
    );
    addTearDown(r.srv.stop);
    // المسار الفعلي أثناء الاستماع من الـgetter المنشور: المقبس في مجلد
    // أنشأه الجسر داخل الأب لا في الأب نفسه
    final sockPath = r.srv.unixSocketPath!;
    expect(
      File(sockPath).parent.parent.path,
      dir.path,
      reason:
          'the socket lives in a private directory the package created '
          'directly inside the given parent',
    );
    expect(
      File(sockPath).parent.path,
      isNot(dir.path),
      reason: 'the socket file is never placed in the parent itself',
    );
    final (status, json) = await unixCommand(sockPath, token: _t64);
    expect(status, 200, reason: 'the unix listener serves the standing wire');
    expect(json['ok'], isTrue);
    // صلاحيات الملف: مقبس مجال يونكس بصلاحيات المالك وحده
    final stat = File(sockPath).statSync();
    expect(stat.type, FileSystemEntityType.unixDomainSock);
    // ‏0x3F = بتات المجموعة والآخرون في صيغة posix الصلاحية
    expect(
      stat.mode & 0x3F,
      0,
      reason:
          'group and other carry no permission bits - the file '
          'permission is the boundary',
    );
    // الإيقاف يرفع المقبس والمجلد الخاص معاً فلا أثر داخل الأب
    await r.srv.stop();
    expect(
      r.srv.unixSocketPath,
      isNull,
      reason: 'the live path reads null once listening ends',
    );
    final gone = File(sockPath).statSync().type;
    expect(
      gone,
      FileSystemEntityType.notFound,
      reason: 'the socket file the package created is removed at stop',
    );
    expect(
      dir.listSync(),
      isEmpty,
      reason:
          'the private directory the package created is lifted with the '
          'socket - only package-made entries ever existed here',
    );
    // إعادة الربط بعد stop: مجلد ومقبس جديدان تولّدهما البدء الجديد
    final rebound = await r.srv.start(preferredPort: 0);
    expect(rebound, greaterThan(0));
    final sockPath2 = r.srv.unixSocketPath!;
    expect(
      sockPath2,
      isNot(sockPath),
      reason: 'each start creates its own fresh directory',
    );
    final (status2, json2) = await unixCommand(sockPath2, token: _t64);
    expect(status2, 200);
    expect(json2['ok'], isTrue);
  });

  test('a writable parent without the sticky bit fails the start closed '
      'naming the folder, and the tightened directory serves', () async {
    if (!_isPosix) {
      return; // مقابس unix واقعة في Linux/macOS؛ الشاهد الحي يشغّل هناك
    }
    final dir = await _unixParentDir();
    addTearDown(() async {
      try {
        await dir.delete(recursive: true);
      } on Object {
        // التنظيف بغاية الجهد: إخفاق حذف المجلد المؤقت لا يغيّر نتيجة الشاهد
      }
    });
    // الأب القابل للكتابة من غير المالك وبلا بت الالتصاق: البدء كله
    // يفشل فشلاً مغلقاً والرسالة تسمي المجلد والسبب — لا مجلد خاص يولد
    // أصلاً في مكان يمكن لغير المالك أن يعبث بمحتوياته
    await Process.run('/bin/chmod', <String>['777', dir.path]);
    // ضبط التمهيد بقناعي البوابة نفسيهما: قابل للكتابة لغير المالك
    // (0x12 = 0022 بصيغة posix) وبلا التصاق (0x200 = 01000، S_ISVTX)
    expect(dir.statSync().mode & 0x12, isNot(0));
    expect(dir.statSync().mode & 0x200, 0);
    final refused = Rig();
    refused.protection = IntakeProtection(telemetry: const SilentTelemetry())
      ..update(token: _t64);
    refused.srv = LocalIntakeServer(
      onCommand: (_) async => const CommandOutcome(ok: true),
      telemetry: const SilentTelemetry(),
      correlationIdGenerator: () => 'fr4-permissive',
      protection: refused.protection,
      config: BridgeConfig(unixSocketDir: dir.path),
    );
    await expectLater(
      refused.srv.start(preferredPort: 0),
      throwsA(
        isA<IntakeBindException>().having(
          (e) => e.message,
          'message',
          contains(dir.path),
        ),
      ),
    );
    expect(
      refused.srv.isListening,
      isFalse,
      reason: 'the writable unsticky parent closes the whole start',
    );
    expect(
      dir.listSync(),
      isEmpty,
      reason:
          'the refusal precedes the bind - the private socket directory '
          'is never created',
    );

    // الحالة المضادة بالشكل نفسه: الأب نفسه مضيَّقاً إلى المالك وحده
    // فيعبر البوابة والبدء يعمل ويخدم
    await Process.run('/bin/chmod', <String>['700', dir.path]);
    expect(dir.statSync().mode & 0x12, 0);
    final serving = Rig();
    serving.protection = IntakeProtection(telemetry: const SilentTelemetry())
      ..update(token: _t64);
    serving.srv = LocalIntakeServer(
      onCommand: (_) async => const CommandOutcome(ok: true),
      telemetry: const SilentTelemetry(),
      correlationIdGenerator: () => 'fr4-tightened',
      protection: serving.protection,
      config: BridgeConfig(unixSocketDir: dir.path),
    );
    addTearDown(serving.srv.stop);
    final port = await serving.srv.start(preferredPort: 0);
    expect(port, greaterThan(0), reason: 'the owner-only parent serves');
    final (status, json) = await unixCommand(
      serving.srv.unixSocketPath!,
      token: _t64,
    );
    expect(
      status,
      200,
      reason: 'the tightened parent serves the standing wire',
    );
    expect(json['ok'], isTrue);
  });

  test('a missing /bin/chmod fails the start closed and the failure '
      'message names /bin/chmod', () async {
    if (!_isPosix) {
      return; // مقابس unix واقعة في Linux/macOS؛ الشاهد الحي يشغّل هناك
    }
    // شاهد الأداة الغائبة: حين يتعذر تنفيذ /bin/chmod يفشل البدء كله
    // فشلاً مغلقاً والرسالة تسمّي الأداة نفسها كي يعرف المضيف الدواء —
    // لا مقبس بلا حاجز يخدم. البيئة التي يثبت فيها الشاهد هي التي قنّعت
    // الأداة فوق مسارها الثابت؛ وحيث تعمل الأداة لا سبيل لإفشال الحارس
    // فيُقال الصمت بصدق لا توهم إثباتاً
    final probeDir = await Directory.systemTemp.createTemp('lb-chmod-probe-');
    addTearDown(() async {
      try {
        await probeDir.delete(recursive: true);
      } on Object {
        // التنظيف بغاية الجهد: إخفاق حذف المجلد المؤقت لا يغيّر نتيجة الشاهد
      }
    });
    final probeFile = File('${probeDir.path}/probe');
    probeFile.writeAsStringSync('x');
    var chmodWorks = false;
    try {
      final probe = await Process.run('/bin/chmod', <String>[
        '600',
        probeFile.path,
      ]);
      chmodWorks = probe.exitCode == 0;
    } on Object {
      chmodWorks = false;
    }
    if (chmodWorks) {
      markTestSkipped(
        '/bin/chmod works here - the missing-tool refusal is proven only '
        'where the tool is masked above its fixed path',
      );
      return;
    }
    // تمهيد أب المقبس في مجلد ضيق سلفاً: بوابة الأب تقرأ الصلاحيات لا
    // هوية المالك، ومجلد المنزل في هذه البيئة ولد owner-only فيعبر
    // البوابة ويبلغ حاجزا التضييق حيث الأداة الغائبة هي الحكم
    Directory? parent;
    final homePath = Platform.environment['HOME'];
    if (homePath != null) {
      try {
        final home = Directory(homePath);
        final stat = home.statSync();
        if (stat.type == FileSystemEntityType.directory &&
            (stat.mode & 0x3F) == 0) {
          parent = home;
        }
      } on Object {
        parent = null;
      }
    }
    if (parent == null) {
      markTestSkipped(
        'no owner-only directory to stage the socket in - the '
        'missing-tool refusal cannot be staged here',
      );
      return;
    }
    // جرد ما قبله من مجلات الحزمة في الأب المشترك: بعد الفشل يُحصد
    // الجديد منه فقط — نظافة بيئة مشتركة شأن الشاهد
    final before = parent
        .listSync()
        .where(
          (e) => e.path.split(Platform.pathSeparator).last.startsWith('lb-'),
        )
        .toSet();
    addTearDown(() async {
      for (final entry in parent!.listSync()) {
        final isPackageEntry = entry.path
            .split(Platform.pathSeparator)
            .last
            .startsWith('lb-');
        if (isPackageEntry && !before.contains(entry)) {
          try {
            await entry.delete(recursive: true);
          } on Object {
            // التنظيف بغاية الجهد: إخفاق حذف المجلد المؤقت لا يغيّر نتيجة الشاهد
          }
        }
      }
    });
    final srv = LocalIntakeServer(
      onCommand: (_) async => const CommandOutcome(ok: true),
      telemetry: const SilentTelemetry(),
      correlationIdGenerator: () => 'chmod-missing',
      protection: IntakeProtection(telemetry: const SilentTelemetry())
        ..update(token: _t64),
      config: BridgeConfig(unixSocketDir: parent.path),
    );
    await expectLater(
      srv.start(preferredPort: 0),
      throwsA(
        isA<IntakeBindException>().having(
          (e) => e.message,
          'message',
          contains('/bin/chmod'),
        ),
      ),
    );
    expect(
      srv.isListening,
      isFalse,
      reason: 'the unguardable socket never serves',
    );
  });

  test('a chmod-guard failure lifts the private directory it just created '
      '- nothing is left behind', () async {
    if (!_isPosix) {
      return; // مقابس unix واقعة في Linux/macOS؛ الشاهد الحي يشغّل هناك
    }
    // نمط الشاهد الصادق: حيث تعمل الأداة لا سبيل لإفشال الحارس فيُقال
    // التخطي بصدق — والإثبات الحي في الحاوية التي قنّعت الأداة فوق
    // مسارها الثابت
    final probeDir = await Directory.systemTemp.createTemp('lb-chmod-probe-');
    addTearDown(() async {
      try {
        await probeDir.delete(recursive: true);
      } on Object {
        // التنظيف بغاية الجهد: إخفاق حذف المجلد المؤقت لا يغيّر نتيجة الشاهد
      }
    });
    final probeFile = File('${probeDir.path}/probe');
    probeFile.writeAsStringSync('x');
    var chmodWorks = false;
    try {
      final probe = await Process.run('/bin/chmod', <String>[
        '600',
        probeFile.path,
      ]);
      chmodWorks = probe.exitCode == 0;
    } on Object {
      chmodWorks = false;
    }
    if (chmodWorks) {
      markTestSkipped(
        '/bin/chmod works here - the guard failure is staged only where '
        'the tool is masked above its fixed path',
      );
      return;
    }
    // تمهيد أب المقبس في مجلد ضيق سلفاً: بوابة الأب تمرّ فيبقى فشل
    // الأداة الغائبة هو الحكم حيث المقبس وُلد فعلاً ثم رُفض حارسه
    Directory? parent;
    final homePath = Platform.environment['HOME'];
    if (homePath != null) {
      try {
        final home = Directory(homePath);
        final stat = home.statSync();
        if (stat.type == FileSystemEntityType.directory &&
            (stat.mode & 0x3F) == 0) {
          parent = home;
        }
      } on Object {
        parent = null;
      }
    }
    if (parent == null) {
      markTestSkipped(
        'no owner-only directory to stage the socket in - the guard '
        'failure cannot be staged here',
      );
      return;
    }
    // جرد ما قبله من مجلات الحزمة في الأب المشترك: يُحصد الجديد منه
    // فقط — نظافة بيئة مشتركة شأن الشاهد
    final before = parent
        .listSync()
        .where(
          (e) => e.path.split(Platform.pathSeparator).last.startsWith('lb-'),
        )
        .toSet();
    addTearDown(() async {
      for (final entry in parent!.listSync()) {
        final isPackageEntry = entry.path
            .split(Platform.pathSeparator)
            .last
            .startsWith('lb-');
        if (isPackageEntry && !before.contains(entry)) {
          try {
            await entry.delete(recursive: true);
          } on Object {
            // التنظيف بغاية الجهد: إخفاق حذف المجلد المؤقت لا يغيّر نتيجة الشاهد
          }
        }
      }
    });
    final srv = LocalIntakeServer(
      onCommand: (_) async => const CommandOutcome(ok: true),
      telemetry: const SilentTelemetry(),
      correlationIdGenerator: () => 'guard-leftover',
      protection: IntakeProtection(telemetry: const SilentTelemetry())
        ..update(token: _t64),
      config: BridgeConfig(unixSocketDir: parent.path),
    );
    await expectLater(
      srv.start(preferredPort: 0),
      throwsA(
        isA<IntakeBindException>().having(
          (e) => e.message,
          'message',
          contains('/bin/chmod'),
        ),
      ),
    );
    expect(
      srv.isListening,
      isFalse,
      reason: 'the unguardable socket never serves',
    );
    expect(
      parent
          .listSync()
          .where(
            (e) => e.path.split(Platform.pathSeparator).last.startsWith('lb-'),
          )
          .where((e) => !before.contains(e)),
      isEmpty,
      reason:
          'the failed bind lifts the private directory it just created - '
          'a leftover tree would hold the parent hostage and grow with '
          'every failed start',
    );
  });

  test('a permissive unix parent refuses the start at once with the '
      'folder-naming message - no port-unavailable wrap around it', () async {
    if (!_isPosix) {
      return; // مقابس unix واقعة في Linux/macOS؛ الشاهد الحي يشغّل هناك
    }
    final dir = await _unixParentDir();
    addTearDown(() async {
      try {
        await dir.delete(recursive: true);
      } on Object {
        // التنظيف بغاية الجهد: إخفاق حذف المجلد المؤقت لا يغيّر نتيجة الشاهد
      }
    });
    await Process.run('/bin/chmod', <String>['777', dir.path]);
    // ضبط التمهيد بقناعي البوابة نفسهما: كتابة لغير المالك بلا التصاق
    expect(dir.statSync().mode & 0x12, isNot(0));
    expect(dir.statSync().mode & 0x200, 0);
    final refused = Rig();
    refused.protection = IntakeProtection(telemetry: const SilentTelemetry())
      ..update(token: _t64);
    refused.srv = LocalIntakeServer(
      onCommand: (_) async => const CommandOutcome(ok: true),
      telemetry: const SilentTelemetry(),
      correlationIdGenerator: () => 'parent-early',
      protection: refused.protection,
      config: BridgeConfig(unixSocketDir: dir.path),
    );
    await expectLater(
      refused.srv.start(preferredPort: 0, fallbacks: const [0, 0]),
      throwsA(
        isA<IntakeBindException>().having(
          (e) => e.message,
          'message',
          startsWith('the unix socket parent directory'),
        ),
      ),
      reason:
          'the folder verdict answers the start directly - the '
          'port-unavailable wrap would burn every fallback for a '
          'failure no port caused',
    );
    expect(
      refused.srv.isListening,
      isFalse,
      reason: 'the permissive parent closes the whole start',
    );
    expect(
      dir.listSync(),
      isEmpty,
      reason:
          'the refusal precedes any bind - the private socket directory '
          'is never created',
    );
  });

  // ── شاهد pause/resume: المنفذ نفسه ومعرّف المثيل نفسه، أو رمز واضح ──
  test('resume rebinds the remembered port with the same instance id and '
      'serves again', () async {
    final r = await rig();
    addTearDown(r.srv.stop);
    final port = r.srv.port;
    final idBefore = r.srv.instanceId;
    final infoBefore = r.srv.instanceInfo;
    expect(infoBefore.port, port);
    expect(infoBefore.instanceId, idBefore);
    await r.srv.pause();
    expect(r.srv.isListening, isFalse);
    expect(r.srv.port, 0, reason: 'no bound port while paused');
    final resumedPort = await r.srv.resume();
    expect(
      resumedPort,
      port,
      reason:
          'resume rebinds the remembered port, '
          'never a fallback',
    );
    expect(
      r.srv.instanceId,
      idBefore,
      reason:
          'the instance id is the pinning identity - stable across '
          'pause/resume',
    );
    final (status, json, _) = await postCommand('127.0.0.1', port, token: _t64);
    expect(status, 200);
    expect(json['ok'], isTrue);
    expect(r.srv.instanceInfo.port, port);
  });

  test('resume with the port taken refuses with the named bind failure and '
      'keeps the pause state so the host can retry', () async {
    final r = await rig();
    addTearDown(r.srv.stop);
    final port = r.srv.port;
    final idBefore = r.srv.instanceId;
    await r.srv.pause();
    // منفذ مأخوذ: مقبس غريب يحتله قبل الاستئناف
    final occupier = await ServerSocket.bind(
      InternetAddress.loopbackIPv4,
      port,
    );
    addTearDown(occupier.close);
    await expectLater(
      r.srv.resume(),
      throwsA(
        isA<IntakeBindException>().having(
          (e) => e.message,
          'message',
          allOf(contains('resume'), contains('$port'), contains('taken')),
        ),
      ),
      reason:
          'the refusal names the fact - the remembered port is held by '
          'another listener',
    );
    expect(r.srv.isListening, isFalse);
    expect(r.srv.instanceId, idBefore);
    // حالة الإيقاف باقية: تحرر الحاجز ثم الاستئناف ينجح على المنفذ نفسه
    await occupier.close();
    final resumed = await r.srv.resume();
    expect(resumed, port);
  });

  test('pause and resume refuse their impossible states loudly', () async {
    final r = await rig();
    addTearDown(r.srv.stop);
    // استئناف بلا إيقاف
    await expectLater(r.srv.resume(), throwsA(isA<StateError>()));
    // معلقاً مرتين
    await r.srv.pause();
    await expectLater(r.srv.pause(), throwsA(isA<StateError>()));
    await r.srv.resume();
    // إيقاف خادم غير مستمع (لم يبدأ أصلاً)
    final fresh = Rig();
    fresh.protection = IntakeProtection(telemetry: const SilentTelemetry())
      ..update(token: _t64);
    fresh.srv = LocalIntakeServer(
      onCommand: (_) async => const CommandOutcome(ok: true),
      telemetry: const SilentTelemetry(),
      correlationIdGenerator: () => 'j18-3',
      protection: fresh.protection,
    );
    await expectLater(fresh.srv.pause(), throwsA(isA<StateError>()));
    // معلقاً ثم start جديد: البدء ينسى المنفذ المحفوظ ويكون جيلاً جديداً
    await r.srv.pause();
    final newPort = await r.srv.start(preferredPort: 0);
    addTearDown(r.srv.stop);
    expect(newPort, greaterThan(0));
    await expectLater(
      r.srv.resume(),
      throwsA(isA<StateError>()),
      reason: 'start supersedes the pause - the remembered port is forgotten',
    );
  });

  test('instanceInfo carries the actual port, a stable random id, and the '
      'protocol version', () async {
    final a = await rig();
    addTearDown(a.srv.stop);
    final b = await rig();
    addTearDown(b.srv.stop);
    expect(a.srv.instanceId, hasLength(32));
    expect(
      RegExp(r'^[0-9a-f]{32}$').hasMatch(a.srv.instanceId),
      isTrue,
      reason: 'the pinning id is 128 bits of secure random, hex',
    );
    expect(
      a.srv.instanceId,
      isNot(b.srv.instanceId),
      reason: 'two instances are two identities',
    );
    expect(a.srv.instanceInfo.port, a.srv.port);
    expect(
      a.srv.instanceInfo.protocolVersion,
      BridgeInstanceInfo.bridgeProtocolVersion,
    );
    expect(BridgeInstanceInfo.bridgeProtocolVersion, isNotEmpty);
    await a.srv.pause();
    expect(
      () => a.srv.instanceInfo,
      throwsA(isA<StateError>()),
      reason: 'the actual port exists only while a listener is bound',
    );
    // ومعرّف المثيل يبقى مقروءاً وهو معلق - التثبيت لا ينتظر الاستئناف
    expect(a.srv.instanceId, hasLength(32));
  });

  // ── شاهد /health: البوابة نفسها، والأصل المقبول وحده، بلا رقم إصدار ──
  test('the armed health page answers the accepted origin with exactly '
      'ok - no version, no details', () async {
    final r = await rig(
      policy: const OriginPolicy(allowed: ['https://portal.example']),
      token: null,
      config: const BridgeConfig(healthPath: '/health'),
    );
    addTearDown(r.srv.stop);
    final (resp, body) = await get(
      '127.0.0.1',
      r.srv.port,
      '/health',
      origin: 'https://portal.example',
    );
    expect(resp.statusCode, 200);
    expect(
      body,
      '{"ok":true}',
      reason: 'the whole body - no version number, no counters, no details',
    );
    final headers = <String, String>{};
    resp.headers.forEach(
      (name, values) => headers[name.toLowerCase()] = values.first,
    );
    expect(
      headers['access-control-allow-origin'],
      'https://portal.example',
      reason: 'the accepted origin reads its answer',
    );
    // ومعرف الارتباط يخيطها ككل رد
    expect(headers['x-correlation-id'], isNotEmpty);
  });

  test('the health page from a non-accepted origin reads a refusal with no '
      'CORS echo - the browser never sees it', () async {
    final r = await rig(
      policy: const OriginPolicy(allowed: ['https://portal.example']),
      token: null,
      config: const BridgeConfig(healthPath: '/health'),
    );
    addTearDown(r.srv.stop);
    final (resp, body) = await get(
      '127.0.0.1',
      r.srv.port,
      '/health',
      origin: 'https://evil.example',
    );
    expect(resp.statusCode, 403);
    expect(body, contains('origin_not_listed'));
    final headerNames = <String>[];
    resp.headers.forEach((name, _) => headerNames.add(name.toLowerCase()));
    expect(
      headerNames.contains('access-control-allow-origin'),
      isFalse,
      reason:
          'no echo for the rejected - the browser hides the whole '
          'answer, so probing /health reveals nothing',
    );
    expect(body.contains('0.2.0'), isFalse);
  });

  test('the health page sits behind the standing gates: disarmed stays 405, '
      'a foreign Host stays 403, a mounted door stays 405', () async {
    // مطفأة: GET /health يبقى 405 حرفاً كما كان
    final off = await rig(token: null);
    addTearDown(off.srv.stop);
    final (offResp, offBody) = await get(
      '127.0.0.1',
      off.srv.port,
      '/health',
      origin: 'https://portal.example',
    );
    expect(offResp.statusCode, 405);
    expect(offBody, contains('method_not_allowed'));
    // مسلحة وHost غير محلي: بوابة السلطة فوق الصفحة
    final r = await rig(
      policy: const OriginPolicy(allowed: ['https://portal.example']),
      token: null,
      config: const BridgeConfig(healthPath: '/health'),
    );
    addTearDown(r.srv.stop);
    final (hostResp, hostBody) = await get(
      '127.0.0.1',
      r.srv.port,
      '/health',
      hostHeader: 'evil.example',
      origin: 'https://portal.example',
    );
    expect(hostResp.statusCode, 403);
    expect(hostBody, contains('blocked_by_protection'));
    // باب المضيف المركب: الصفحة تجيب على مستمع الجسر نفسه حصراً
    final host = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(host.close);
    late final StreamSubscription<HttpRequest> forwarded;
    forwarded = host.listen((request) {
      unawaited(
        r.srv
            .handleHostRequest(request, hostPort: host.port)
            .catchError((Object _, StackTrace _) {}),
      );
    });
    addTearDown(forwarded.cancel);
    final client = HttpClient();
    final req = await client.getUrl(
      Uri.parse('http://127.0.0.1:${host.port}/health'),
    );
    req.headers.set('Origin', 'https://portal.example');
    req.headers.set('Sec-Fetch-Mode', 'cors');
    req.headers.set('Sec-Fetch-Dest', 'empty');
    final resp = await req.close().timeout(const Duration(seconds: 10));
    final body = await resp.transform(utf8.decoder).join();
    client.close(force: true);
    await forwarded.cancel();
    expect(
      resp.statusCode,
      405,
      reason:
          'the health page answers on the bridge listener only - a '
          'mounted door keeps the standing 405 like any GET',
    );
    expect(body, contains('method_not_allowed'));
    expect(r.commands, isEmpty);
  });

  test(
    'a bad healthPath is a construction error, not a mystery on the wire',
    () {
      void expectBad(
        String? healthPath, {
        String? wsPath,
        List<BridgeLocalPage>? pages,
      }) {
        expect(
          () => LocalIntakeServer(
            onCommand: (_) async => const CommandOutcome(ok: true),
            telemetry: const SilentTelemetry(),
            correlationIdGenerator: () => 'j18-4',
            config: BridgeConfig(
              healthPath: healthPath,
              wsPath: wsPath,
              localPages: pages,
            ),
          ),
          throwsArgumentError,
        );
      }

      expectBad('');
      expectBad('health');
      expectBad('/');
      expectBad('/pair');
      expectBad('/ws', wsPath: '/ws');
      expectBad(
        '/ui',
        pages: [const BridgeLocalPage(path: '/ui', content: 'x')],
      );
      // والمسار الصالح يبني بلا صوت
      LocalIntakeServer(
        onCommand: (_) async => const CommandOutcome(ok: true),
        telemetry: const SilentTelemetry(),
        correlationIdGenerator: () => 'j18-5',
        config: const BridgeConfig(healthPath: '/health'),
      ).config;
    },
  );

  test('a unix socket parent directory is a Linux/macOS option - Windows '
      'refuses it at construction', () {
    if (!Platform.isWindows) {
      return; // الرفض واقعة في Windows؛ الشاهد يشغّل هناك
    }
    expect(
      () => LocalIntakeServer(
        onCommand: (_) async => const CommandOutcome(ok: true),
        telemetry: const SilentTelemetry(),
        correlationIdGenerator: () => 'j18-6',
        config: const BridgeConfig(unixSocketDir: '/tmp/localhost_bridge'),
      ),
      throwsArgumentError,
    );
    // والمسار الفارغ رفض إعداد في كل المنصات
    expect(
      () => LocalIntakeServer(
        onCommand: (_) async => const CommandOutcome(ok: true),
        telemetry: const SilentTelemetry(),
        correlationIdGenerator: () => 'j18-7',
        config: const BridgeConfig(unixSocketDir: ''),
      ),
      throwsArgumentError,
    );
  });
}
