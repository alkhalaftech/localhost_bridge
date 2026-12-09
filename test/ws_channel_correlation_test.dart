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

/// Collects the channel's frames until [count] arrive, each decoded into
/// the reply map the server writes, and cancels its single subscription
/// once they are in - the WebSocket stream is single-subscription, so a
/// second listen on the same socket would throw outright.
Future<List<Map<String, Object?>>> _readFrames(
  WebSocket ws,
  int count, {
  Duration limit = const Duration(seconds: 5),
}) async {
  final frames = <Map<String, Object?>>[];
  final done = Completer<void>();
  late final StreamSubscription<Object?> sub;
  sub = ws.listen(
    (m) {
      frames.add(jsonDecode(m as String) as Map<String, Object?>);
      if (frames.length >= count && !done.isCompleted) done.complete();
    },
    onDone: () {
      if (!done.isCompleted) done.complete();
    },
    onError: (Object _) {
      if (!done.isCompleted) done.complete();
    },
  );
  await done.future.timeout(limit);
  unawaited(sub.cancel());
  return frames;
}

void main() {
  test('a channel command with a disallowed correlation id reads bad_request '
      'and the channel stays open', () async {
    final h = _Harness();
    final srv = _wsServer(h);
    final port = await srv.start(preferredPort: 0);
    WebSocket? ws;
    StreamSubscription<Object?>? frames;
    try {
      ws = await _tokenChannel(port);
      // مشترك واحد على المقبس كله: دفق الاشتراك الوحيد يرمي على أي
      // استماع ثانٍ، والأمر الصالح يُرسل بعد قراءة رد الرفض فقط كي يُقرأ
      // صفر التنفيذ قبل أن يجرِ الأمر التالي
      final badFrame = Completer<Map<String, Object?>>();
      final goodFrame = Completer<Map<String, Object?>>();
      frames = ws.listen((m) {
        final decoded = jsonDecode(m as String) as Map<String, Object?>;
        if (!badFrame.isCompleted) {
          badFrame.complete(decoded);
        } else if (!goodFrame.isCompleted) {
          goodFrame.complete(decoded);
        }
      });
      ws.add(
        jsonEncode(<String, Object?>{
          'correlationId': 'bad id!',
          'payload': 'go',
        }),
      );
      final bad = await badFrame.future;
      expect(bad['ok'], false);
      expect(bad['error'], 'bad_request');
      expect(h.executed, 0, reason: 'the disallowed id executes nothing');
      // القناة تبقى: أمر تالٍ صالح المعرف يجري على القناة نفسها
      ws.add(
        jsonEncode(<String, Object?>{'correlationId': 'ok-1', 'payload': 'go'}),
      );
      final good = await goodFrame.future;
      expect(good['ok'], true);
      expect(h.executed, 1);
    } finally {
      unawaited(frames?.cancel());
      await ws?.close();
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
    StreamSubscription<Object?>? firstFrames;
    try {
      first = await _tokenChannel(port);
      // مشترك واحد على المقبس الأول: دفق الاشتراك الوحيد يرمي على أي
      // استماع ثانٍ، والإعادة تُرسل بعد قراءة الرد الأول فقط كي تجيد
      // المخزنُ حكماً مخزناً لا سباقاً جارياً
      final firstReplyFrame = Completer<Map<String, Object?>>();
      final retryReplyFrame = Completer<Map<String, Object?>>();
      firstFrames = first.listen((m) {
        final decoded = jsonDecode(m as String) as Map<String, Object?>;
        if (!firstReplyFrame.isCompleted) {
          firstReplyFrame.complete(decoded);
        } else if (!retryReplyFrame.isCompleted) {
          retryReplyFrame.complete(decoded);
        }
      });
      first.add(
        jsonEncode(<String, Object?>{
          'correlationId': 'chan-1',
          'payload': 'go',
        }),
      );
      final firstReply = await firstReplyFrame.future;
      expect(firstReply['ok'], true);
      // إعادة بنفس المعرف على القناة نفسها: المخزن لا تنفيذ ثانٍ
      first.add(
        jsonEncode(<String, Object?>{
          'correlationId': 'chan-1',
          'payload': 'go',
        }),
      );
      final retryReply = await retryReplyFrame.future;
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
      final secondReply = (await _readFrames(second, 1)).single;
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
      unawaited(firstFrames?.cancel());
      await first?.close();
      await second?.close();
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
      // الأمران بلا معرف لا يدخلان السجل أصلاً فلا سباق بينهما —
      // يُرسلان معاً ويجيان بالترتيب على استماع وحيد
      ws.add(jsonEncode(<String, Object?>{'payload': 'go'}));
      ws.add(jsonEncode(<String, Object?>{'payload': 'go'}));
      final replies = await _readFrames(ws, 2);
      final firstReply = replies[0];
      final secondReply = replies[1];
      expect(firstReply['ok'], true);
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
      await srv.stop().timeout(const Duration(seconds: 10));
    }
  }, skip: _channelSkip);
}
