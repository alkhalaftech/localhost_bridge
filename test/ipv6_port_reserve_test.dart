// شاهد حجز منفذ الحلقة السادسة: الافتراضي يسلح مستمع ::1 الحقيقي
// فيحجز العنوان بالمنفذ نفسه (ربطُ اختبارٍ ثانٍ يفشل) ويخدم عليه،
// والإطفاء الصريح يتركه فارغاً كما كان — وعلى مشغّل بلا حلقة راجعة
// IPv6 يتخطى الشاهد بسبب مسمّى عن الجهاز لا عن الجسر.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:localhost_bridge/localhost_bridge.dart';
import 'package:test/test.dart';

const _t64 = 'a3f1c52e94b7d068f5e2a9c4b1d7e8036f9a2c5e8b1d7f04a6c9e2d5f8b3a1c7';

/// Whether this host has an IPv6 loopback at all - probed on an ephemeral
/// port so the skip decision is a fact about the machine, not about the
/// bridge.
Future<bool> _ipv6LoopbackAvailable() async {
  ServerSocket? probe;
  try {
    probe = await ServerSocket.bind(
      InternetAddress.loopbackIPv6,
      0,
      v6Only: true,
    );
    return true;
  } on SocketException {
    return false;
  } finally {
    await probe?.close();
  }
}

/// [listenV6] null rides the product default on purpose: the first two
/// witnesses must redden if the default alone reverts, and only the
/// opt-out counter passes the explicit false.
LocalIntakeServer _bridge({bool? listenV6}) => LocalIntakeServer(
  onCommand: (_) async => const CommandOutcome(ok: true),
  telemetry: const SilentTelemetry(),
  correlationIdGenerator: () => 'ipv6-port',
  protection: IntakeProtection(telemetry: const SilentTelemetry())
    ..update(policy: OriginPolicy(allowed: ['https://a.example'])),
  config: listenV6 == null
      ? const BridgeConfig()
      : BridgeConfig(listenIPv6Loopback: listenV6),
);

/// A tokened POST read to the end, dialing [host] with an optional Host
/// override so the authority gate is exercised independently of the dial
/// address.
Future<(int, Map<String, Object?>)> _command(
  String host,
  int port, {
  String? hostHeader,
}) async {
  final client = HttpClient();
  try {
    final req = await client.openUrl('POST', Uri.parse('http://$host:$port/'));
    if (hostHeader != null) req.headers.set(HttpHeaders.hostHeader, hostHeader);
    // السياسة المدرجة وحدها بلا توكن مسلّح: باب العبور هو الأصل المدرج
    // حصراً — بلا ترويسة أصل يجيب رفض الأصل القائم أياً كان عنوان الطلب
    req.headers.set('Origin', 'https://a.example');
    req.headers.set('X-Bridge-Token', _t64);
    req.headers.contentType = ContentType.json;
    req.add(utf8.encode('["PING"]'));
    final res = await req.close().timeout(const Duration(seconds: 10));
    final text = await res.transform(utf8.decoder).join();
    return (res.statusCode, jsonDecode(text) as Map<String, Object?>);
  } finally {
    client.close(force: true);
  }
}

void main() {
  test(
    'after start the default holds ::1 and a test bind of the same port fails',
    () async {
      if (!await _ipv6LoopbackAvailable()) {
        throw Skip('no IPv6 loopback on this host');
      }
      final server = _bridge();
      final port = await server.start(preferredPort: 0);
      addTearDown(server.stop);
      Object? failure;
      try {
        final second = await ServerSocket.bind(
          InternetAddress.loopbackIPv6,
          port,
          v6Only: true,
        );
        await second.close();
      } on Object catch (e) {
        failure = e;
      }
      expect(
        failure,
        isA<SocketException>(),
        reason:
            'the default arms the ::1 listener - the address is held by '
            'the bridge at that port, so a second bind of it fails',
      );
      expect(
        server.isListening,
        isTrue,
        reason: 'the failed foreign bind leaves the bridge untouched',
      );
      await server.stop();
      var freed = false;
      try {
        final after = await ServerSocket.bind(
          InternetAddress.loopbackIPv6,
          port,
          v6Only: true,
        );
        freed = true;
        await after.close();
      } on Object {
        freed = false;
      }
      expect(
        freed,
        isTrue,
        reason:
            'stop releases ::1 with the IPv4 side - the hold above '
            'was the bridge holding the address, not an environmental '
            'block',
      );
    },
  );

  test('a request via [::1] with the localhost name serves 200', () async {
    if (!await _ipv6LoopbackAvailable()) {
      throw Skip('no IPv6 loopback on this host');
    }
    final server = _bridge();
    final port = await server.start(preferredPort: 0);
    addTearDown(server.stop);
    final (viaV6, v6Body) = await _command('[::1]', port);
    expect(
      viaV6,
      200,
      reason: 'the default ::1 listener serves the same wire as IPv4',
    );
    expect(v6Body['ok'], isTrue);
    // الطلب على اسم localhost عبر باب الـ::1: الصيغتا في مجموعة
    // السلطات ذاتها المستوسعة في الربط نفسه
    final (localhostNamed, localhostBody) = await _command(
      '[::1]',
      port,
      hostHeader: 'localhost:$port',
    );
    expect(
      localhostNamed,
      200,
      reason: 'the localhost authority holds over the ::1 door too',
    );
    expect(localhostBody['ok'], isTrue);
  });

  test('with an explicit opt-out nothing listens on ::1', () async {
    if (!await _ipv6LoopbackAvailable()) {
      throw Skip('no IPv6 loopback on this host');
    }
    final server = _bridge(listenV6: false);
    final port = await server.start(preferredPort: 0);
    addTearDown(server.stop);
    ServerSocket? claimed;
    try {
      claimed = await ServerSocket.bind(
        InternetAddress.loopbackIPv6,
        port,
        v6Only: true,
      );
      expect(
        claimed.port,
        port,
        reason: 'the opt-out leaves ::1 free - a test bind of it succeeds',
      );
    } finally {
      await claimed?.close();
    }
    final (status, body) = await _command(
      '127.0.0.1',
      port,
      hostHeader: '[::1]:$port',
    );
    expect(
      status,
      403,
      reason:
          'with ::1 dark its Host form is no authority - the standing '
          'protection refusal answers as before the default flipped',
    );
    expect(
      body['error'],
      'blocked_by_protection',
      reason: 'the dark-::1 refusal keeps its standing code',
    );
  });
}
