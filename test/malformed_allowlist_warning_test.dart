// مداخل في OriginPolicy.allowed وBridgeConfig.extraHosts لا تطابق
// أي أصل أو ترويسة Host أبداً كانت تُقبل بصمت. التحقق لا يرفض (القائمة
// فاشلة-مغلقة أصلاً، والمدخل الميت لا يفتح شيئاً)، لكنه يقول كل مدخل
// ميت باسمه مرة واحدة: عند update للقائمة، وعند start لـ extraHosts.
import 'dart:convert';
import 'dart:io';

import 'package:localhost_bridge/localhost_bridge.dart';
import 'package:test/test.dart';

class _Rec extends BridgeTelemetry {
  final warns = <String>[];
  @override
  void info(
    String message, {
    BridgeCategory category = BridgeCategory.network,
    Map<String, Object?>? context,
  }) {}
  @override
  void warn(
    String message, {
    BridgeCategory category = BridgeCategory.network,
    Map<String, Object?>? context,
  }) => warns.add('$category $message');
  @override
  void error(
    String message, {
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
  }) => body();
}

const _deadAllowed = <String, String>{
  '': 'is blank',
  '   ': 'is blank',
  'not a url': 'whitespace or a control character',
  'ftp://a.example': 'uses the scheme "ftp"',
  'https://a.example:99999': 'has the port "99999"',
  'https://a.example:0': 'has the port "0"',
  'https://a.example:abc': 'has the port "abc"',
  'https://a.example:443': 'writes the default port :443',
  'http://localhost:80': 'writes the default port :80',
  'a.example:8443': 'is a bare host with a port',
};

const _goodAllowed = <String>[
  'https://portal.example',
  'portal.example',
  '*.corp.example.com',
  'https://portal.example:8443',
  'http://localhost:3000',
  'https://[::1]:8443',
];

const _n15Phrases = [
  'is blank',
  'whitespace or a control character',
  'uses the scheme',
  'has the port',
  'writes the default port',
  'is a bare host with a port',
];

Future<int> _status(int port, String origin) async {
  final c = HttpClient();
  try {
    final req = await c.open('POST', '127.0.0.1', port, '/');
    req.headers.set('Origin', origin);
    req.headers.set(HttpHeaders.contentTypeHeader, 'application/json');
    req.add(utf8.encode('["CMD"]'));
    final res = await req.close();
    await res.drain<void>();
    return res.statusCode;
  } finally {
    c.close(force: true);
  }
}

void main() {
  test('each dead allowlist entry is warned once, by name', () {
    final rec = _Rec();
    IntakeProtection(telemetry: rec).update(
      policy: OriginPolicy(allowed: [..._deadAllowed.keys, ..._goodAllowed]),
    );
    for (final MapEntry(key: entry, value: why) in _deadAllowed.entries) {
      final hits = rec.warns
          .where(
            (w) =>
                w.contains('allowlist entry "$entry"') &&
                w.contains(why) &&
                w.startsWith('BridgeCategory.security'),
          )
          .length;
      expect(
        hits,
        entry == '' || entry == '   ' ? greaterThan(0) : 1,
        reason: '"$entry" must be said once with: $why',
      );
    }
    for (final entry in _goodAllowed) {
      final n15 = rec.warns.where(
        (w) =>
            w.contains('allowlist entry "$entry"') &&
            _n15Phrases.any(w.contains),
      );
      expect(n15, isEmpty, reason: '"$entry" is a working entry');
    }
  });

  test(
    'a default-port entry really never matches (the warning is true)',
    () async {
      final srv = LocalIntakeServer(
        telemetry: const SilentTelemetry(),
        onCommand: (cmd) async => const CommandOutcome(ok: true),
        protection: IntakeProtection()
          ..update(
            policy: const OriginPolicy(
              allowed: ['https://a.example:443', 'https://b.example'],
              requireFetchMetadata: false,
            ),
          ),
      );
      final port = await srv.start(preferredPort: 0);
      addTearDown(srv.stop);
      expect(await _status(port, 'https://b.example'), 200);
      expect(await _status(port, 'https://a.example'), 403);
    },
  );

  test('each dead extraHosts entry is warned once at start, by name', () async {
    final rec = _Rec();
    const dead = <String, String>{
      '': 'is blank',
      'http://a.test': 'carries a scheme',
      'a b.test': 'contains whitespace',
      'a.test/path': 'contains whitespace',
      'user@a.test': 'contains whitespace',
      'a.test:99999': 'has the port "99999"',
      'a.test:': 'has the port ""',
    };
    final srv = LocalIntakeServer(
      telemetry: rec,
      onCommand: (cmd) async => const CommandOutcome(ok: true),
      config: BridgeConfig(
        extraHosts: [...dead.keys, 'localhost:8080', '[::1]:9000', 'my.box'],
      ),
    );
    await srv.start(preferredPort: 0);
    addTearDown(srv.stop);
    for (final MapEntry(key: entry, value: why) in dead.entries) {
      final hits = rec.warns
          .where(
            (w) => w.contains('extraHosts entry "$entry"') && w.contains(why),
          )
          .length;
      expect(hits, 1, reason: '"$entry" must be said once with: $why');
    }
    for (final good in ['localhost:8080', '[::1]:9000']) {
      expect(
        rec.warns.where(
          (w) =>
              w.contains('extraHosts entry "$good"') &&
              [
                'is blank',
                'carries a scheme',
                'contains whitespace',
                'has the port',
              ].any(w.contains),
        ),
        isEmpty,
        reason: '$good is a well-formed authority (no dead-entry warning)',
      );
    }
    // مضيف غير حلقي سليم الشكل: تحذير DNS-rebinding القائم وحده
    expect(
      rec.warns.where(
        (w) =>
            w.contains('extraHosts entry "my.box"') &&
            w.contains('not a loopback literal'),
      ),
      hasLength(1),
    );
  });
}
