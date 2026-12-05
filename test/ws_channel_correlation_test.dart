// شاهد معرف الارتباط على قناة التوكن: حقل اختياري في رسالة الكائن —
// المخالف يرد bad_request والقناة تبقى مفتوحة لأمر تالٍ، والصالح يدخل
// سجل منع التكرار بمصدر القناة (بصمة التوكن المشتقة: قناتان بنفس
// المعرف والجسم تقرآن المخزن ذاته)، والغائب يولَّد كما اليوم ولا يدخل
// السجل. قناة الاقتران سلكها الغلاف الموقَّع ولا يمسه هذا الشاهد.
// سبب التخطي المسمّى تحت: القناة ترفض التسلح بلا سقف نقل.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:localhost_bridge/localhost_bridge.dart';

// التوكن المشترك واحد على مستوى الملف: الخادم يعدّ به ورسالة الاعتماد
// تحمله — عدم التطابق كان يرفض الاعتماد ويغلق القناة قبل أي أمر
// (نمط التوأم ws_channel_test.dart)
final _token = generateBridgeToken();
const _portal = 'https://portal.example';

// سبب تخطي شهود القناة على SDK لا تعرف dart:io سقف نقلها: القناة
// ترفض التسلح عند البناء بلا سقف ذاكرة، فشهود القناة وحدها تتخطى
// بمسمّى صادق
final String? _channelSkip = LocalIntakeServer.wsTransportCeilingSupported
    ? null
    : 'the channel refuses to arm without a transport ceiling below '
          'Dart 3.13 - the channel witnesses ride the channel';

class _Harness {
  int executed = 0;
  final executedCids = <String>[];

  Future<CommandOutcome> handle(TrustedCommand cmd) async {
    executed++;
    executedCids.add(cmd.correlationId);
    return CommandOutcome(ok: true, data: {'cid': cmd.correlationId});
  }
}

LocalIntakeServer _wsServer(_Harness h) {
  final protection = IntakeProtection(telemetry: SilentTelemetry())
    ..update(
      policy: const OriginPolicy(
        allowed: [_portal],
        listedPerOriginPerMinute: 0,
      ),
      token: _token,
    );
  return LocalIntakeServer(
    telemetry: SilentTelemetry(),
    protection: protection,
    config: const BridgeConfig(wsPath: '/ws'),
    onCommand: h.handle,
  );
}

// قناة معتمدة بالتوكن المشترك: الأصل بترويسة الاتصال والمهلة تحرس
// التعليق — بنمط openChannel في التوأم حرفاً
Future<WebSocket> _tokenChannel(int port, {String origin = _portal}) async {
  final ws = await WebSocket.connect(
    'ws://127.0.0.1:$port/ws',
    headers: {'Origin': origin},
  ).timeout(const Duration(seconds: 5));
  ws.add(jsonEncode(<String, Object?>{'token': _token}));
  return ws;
}

Future<Map<String, Object?>> _nextFrame(WebSocket ws) async {
  final frame = await ws.first;
  return jsonDecode(frame as String) as Map<String, Object?>;
}

void main() {
  test('a channel command with a disallowed correlation id reads bad_request '
      'and the channel stays open', () async {
    final h = _Harness();
    final srv = _wsServer(h);
    final port = await srv.start(preferredPort: 0);
    WebSocket? ws;
    try {
      ws = await _tokenChannel(port);
      ws.add(
        jsonEncode(<String, Object?>{
          'correlationId': 'bad id!',
          'payload': 'go',
        }),
      );
      final bad = await _nextFrame(ws);
      expect(bad['ok'], false);
      expect(bad['error'], 'bad_request');
      expect(h.executed, 0, reason: 'the disallowed id executes nothing');
      // القناة تبقى: أمر تالٍ صالح المعرف يجري على القناة نفسها
      ws.add(
        jsonEncode(<String, Object?>{'correlationId': 'ok-1', 'payload': 'go'}),
      );
      final good = await _nextFrame(ws);
      expect(good['ok'], true);
      expect(h.executed, 1);
    } finally {
      await ws?.close();
      clientCleanup(ws);
      await srv.stop().timeout(const Duration(seconds: 10));
    }
  }, skip: _channelSkip);

  test('a channel command with a valid correlation id enters the dedup by '
      'its channel source', () async {
    final h = _Harness();
    final srv = _wsServer(h);
    final port = await srv.start(preferredPort: 0);
    WebSocket? first;
    WebSocket? second;
    try {
      first = await _tokenChannel(port);
      first.add(
        jsonEncode(<String, Object?>{
          'correlationId': 'chan-1',
          'payload': 'go',
        }),
      );
      final firstReply = await _nextFrame(first);
      expect(firstReply['ok'], true);
      // إعادة بنفس المعرف على القناة نفسها: المخزن لا تنفيذ ثانٍ
      first.add(
        jsonEncode(<String, Object?>{
          'correlationId': 'chan-1',
          'payload': 'go',
        }),
      );
      final retryReply = await _nextFrame(first);
      expect(retryReply['ok'], true);
      expect(
        retryReply,
        firstReply,
        reason:
            'the stored verdict replays '
            'verbatim',
      );
      expect(h.executed, 1);
      // قناة ثانية بنفس التوكن وبنفس المعرف والجسم: المصدر بصمة التوكن
      // لا هوية القناة — فتقرأ المخزن ذاته ولا تنفذ ثانية
      second = await _tokenChannel(port);
      second.add(
        jsonEncode(<String, Object?>{
          'correlationId': 'chan-1',
          'payload': 'go',
        }),
      );
      final secondReply = await _nextFrame(second);
      expect(secondReply['ok'], true);
      expect(secondReply, firstReply);
      expect(
        h.executed,
        1,
        reason:
            'one token holder set - one dedup '
            'source, so the second channel reads the first verdict',
      );
    } finally {
      await first?.close();
      await second?.close();
      clientCleanup(first);
      clientCleanup(second);
      await srv.stop().timeout(const Duration(seconds: 10));
    }
  }, skip: _channelSkip);

  test('a channel command without a correlation id gets one generated and '
      'never enters the ledger', () async {
    final h = _Harness();
    final srv = _wsServer(h);
    final port = await srv.start(preferredPort: 0);
    WebSocket? ws;
    try {
      ws = await _tokenChannel(port);
      ws.add(jsonEncode(<String, Object?>{'payload': 'go'}));
      final firstReply = await _nextFrame(ws);
      expect(firstReply['ok'], true);
      ws.add(jsonEncode(<String, Object?>{'payload': 'go'}));
      final secondReply = await _nextFrame(ws);
      expect(secondReply['ok'], true);
      expect(
        h.executed,
        2,
        reason:
            'the generated ids are never the same - each message '
            'executes on its own, no ledger shares them',
      );
      expect(
        h.executedCids.toSet().length,
        2,
        reason:
            'two distinct '
            'generated ids',
      );
    } finally {
      await ws?.close();
      clientCleanup(ws);
      await srv.stop().timeout(const Duration(seconds: 10));
    }
  }, skip: _channelSkip);
}

// تفريغ مستقبل العميل تحت الرد — القناة أُغلقت بنفسها فالمستقبِل يبقى
// عالقاً إن لم يُلغَ صراحة
void clientCleanup(WebSocket? ws) {
  if (ws != null) {
    unawaited(ws.drain<void>().catchError((Object _) {}));
  }
}
