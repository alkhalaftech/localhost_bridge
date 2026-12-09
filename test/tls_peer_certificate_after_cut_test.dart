// مقبس المحوّل الآمن بعد قطع موعد الترويسات (أو بعد إغلاق النظير
// أو الهدم) كان يرمي TypeError من peerCertificate لأن dart:io يهدم
// مرشّح TLS؛ والعقد العام لـ SecureSocket يَعِد بـ null حين لا شهادة.
// هنا يُقرأ الحقلان peerCertificate وselectedProtocol في كل حال.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:localhost_bridge/src/tls_handshake_feed.dart';
import 'package:test/test.dart';

import 'support/tls_cert.dart';

const _deadline = Duration(milliseconds: 400);

Future<(TlsHandshakeFeed, int)> _feed() async {
  final raw = await RawServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  final feed = TlsHandshakeFeed(
    raw: raw,
    context: tlsContext(),
    handshakeTimeout: const Duration(seconds: 5),
    headerTimeout: _deadline,
    openConnectionCap: 0,
    inFlightHandshakeCap: TlsHandshakeFeed.internalHandshakeCap,
    openConnectionTotal: () => 0,
    inFlightHandshakesTotal: () => 0,
    onCut: () {},
    onDelivered: () {},
    onOverHandshakeCap: (int _, int _) {},
    onOverConnectionCap: (int _, int _) {},
  );
  return (feed, raw.port);
}

Future<(SecureSocket, Socket)> _pair(TlsHandshakeFeed feed, int port) async {
  final delivered = Completer<Socket>();
  feed.listen(delivered.complete);
  final c = await SecureSocket.connect(
    '127.0.0.1',
    port,
    onBadCertificate: (_) => true,
  );
  unawaited(c.done.catchError((Object _) => c));
  c.listen((_) {}, onError: (Object _) {});
  final s = await delivered.future;
  return (s as SecureSocket, c as Socket);
}

void _expectNullReads(SecureSocket s, String when) {
  late final Object? cert;
  late final Object? proto;
  expect(() => cert = s.peerCertificate, returnsNormally, reason: when);
  expect(() => proto = s.selectedProtocol, returnsNormally, reason: when);
  // ignore: avoid_print
  print('PEER-CERT $when cert=$cert proto=$proto');
  expect(cert, isNull, reason: '$when: no client certificate');
  expect(proto, isNull, reason: '$when: no ALPN protocol');
}

void main() {
  test('live socket: no client certificate reads null', () async {
    final (feed, port) = await _feed();
    addTearDown(feed.close);
    final (s, c) = await _pair(feed, port);
    s.listen((_) {}, onError: (Object _) {});
    _expectNullReads(s, 'live');
    c.destroy();
    s.destroy();
  });

  test('after the header-deadline cut: null, never a TypeError', () async {
    final (feed, port) = await _feed();
    addTearDown(feed.close);
    final (s, c) = await _pair(feed, port);
    final done = Completer<void>();
    s.listen(
      (_) {},
      onError: (Object _) {},
      onDone: () => done.isCompleted ? null : done.complete(),
    );
    c.add(utf8.encode('GET / HTTP/1.1\r\nHost: x\r\nX-Slow'));
    await c.flush();
    await done.future.timeout(_deadline * 10);
    _expectNullReads(s, 'after-cut');
    c.destroy();
  });

  test('after the peer closes: null, never a TypeError', () async {
    final (feed, port) = await _feed();
    addTearDown(feed.close);
    final (s, c) = await _pair(feed, port);
    final done = Completer<void>();
    s.listen(
      (_) {},
      onError: (Object _) {},
      onDone: () => done.isCompleted ? null : done.complete(),
    );
    await c.close();
    await done.future.timeout(const Duration(seconds: 5));
    _expectNullReads(s, 'after-peer-close');
    s.destroy();
  });

  test('after the consumer destroys the socket: null', () async {
    final (feed, port) = await _feed();
    addTearDown(feed.close);
    final (s, c) = await _pair(feed, port);
    s.listen((_) {}, onError: (Object _) {});
    s.destroy();
    await Future<void>.delayed(const Duration(milliseconds: 50));
    _expectNullReads(s, 'after-destroy');
    c.destroy();
  });
}
