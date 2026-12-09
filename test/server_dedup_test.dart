// شاهد السجل الخادمي لمنع التكرار: الطلب الحامل معرفاً من العميل يدخل
// بعد قبوله كاملاً بمفتاح (الهوية المشتقة، المعرف) — الإعادة تقرأ
// المخزن ولا تنفيذ ثانٍ، والجاري يرد 409 بمهلة إعادة الثانية، والبصمة
// (المسار وبايتات الجسم) تفرّق إعادة الأمر عن إعادة المزيج، والطرد لا
// الرفض (حصة 256 للمصدر وسقف 4096 كلياً يطردان أقدم منتهٍ والجاري
// مثبّت)، وفوق حد التخزين 4 ك.ب يخزن الحكم وحده. سلوك القديم يرجع
// بالخيار الصريح. لا انتظار زمن ولا اعتماد على سرعة المشغل — البوابات
// Completer معلقة يكملها الشاهد بنفسه.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:localhost_bridge/localhost_bridge.dart';

const _portal = 'https://portal.example';
const _stranger = 'https://stranger.example';
const _evil = 'https://evil.example';

/// The witness harness: an execution counter, a capture list, and a
/// queue of pre-armed gates that pin handlers mid-flight; the witness
/// completes every armed gate by hand, whether a handler has already
/// taken it out of the queue or not.
class _Harness {
  int executed = 0;
  final executedCids = <String>[];
  final captured = <TrustedCommand>[];
  final gates = <Completer<CommandOutcome>>[];

  // كل بوابة سُلّحت تُحفظ هنا مع قائمة الطابور: النداء يسحب بوابته من
  // الطابور فيغيب عنه، والإكمال الجامع يمشي على هذا الحامل كي يبلغ
  // المسحوب قبل أن يكمله أحد
  final _armedGates = <Completer<CommandOutcome>>[];

  void armGates(int count) {
    for (var i = 0; i < count; i++) {
      final gate = Completer<CommandOutcome>();
      gates.add(gate);
      _armedGates.add(gate);
    }
  }

  void completeAllGates() {
    for (final gate in _armedGates) {
      if (!gate.isCompleted) gate.complete(const CommandOutcome(ok: true));
    }
    _armedGates.clear();
    gates.clear();
  }

  // حاجز حتمي: يكتمل لحظة وصول التقاط الفرق إلى العدد المطلوب — بلا
  // نوم ولا اعتماد على سرعة المشغل. كل نداء للقبول يشعل الحواجز
  // المستوفاة فوقه
  final _captureWatchers = <(int, Completer<void>)>[];

  Future<void> waitCaptured(int count) {
    if (captured.length >= count) return Future<void>.value();
    final completer = Completer<void>();
    _captureWatchers.add((count, completer));
    return completer.future;
  }

  void _pumpCaptureWatchers() {
    _captureWatchers.removeWhere((watch) {
      if (captured.length >= watch.$1) {
        if (!watch.$2.isCompleted) watch.$2.complete();
        return true;
      }
      return false;
    });
  }
}

LocalIntakeServer _server(
  _Harness h, {
  bool dedup = true,
  int maxSeatsPerOrigin = 4,
  int maxConcurrentRequests = 16,
  bool streaming = false,
  CommandOutcome Function(int invocation, TrustedCommand cmd)? customReply,
}) {
  final protection = IntakeProtection(telemetry: SilentTelemetry())
    ..update(
      policy: const OriginPolicy(
        allowed: [_portal],
        listedPerOriginPerMinute: 0,
      ),
      token: generateBridgeToken(),
    );
  return LocalIntakeServer(
    telemetry: SilentTelemetry(),
    protection: protection,
    config: BridgeConfig(
      commandDedup: dedup,
      maxSeatsPerOrigin: maxSeatsPerOrigin,
      maxConcurrentRequests: maxConcurrentRequests,
      allowStreamingReplies: streaming,
    ),
    onCommand: (cmd) async {
      h.captured.add(cmd);
      h._pumpCaptureWatchers();
      // العدّ قبل فرع البوابات: النداء المعلّق على بوابة بلغ المعالج
      // فعلاً فهو تنفيذ واقع يُحصى كغيره — وإلا نقص العدّاد بمقدار
      // المعلّق وأخفق ما تتوقعه شهودُ التثبيت من تعدّاده
      h.executed++;
      h.executedCids.add(cmd.correlationId);
      if (h.gates.isNotEmpty) {
        return h.gates.removeAt(0).future;
      }
      return customReply?.call(h.executed, cmd) ??
          CommandOutcome(ok: true, data: {'cid': cmd.correlationId});
    },
  );
}

HttpClient _client({int? maxPerHost}) => HttpClient()
  ..connectionTimeout = const Duration(seconds: 10)
  ..maxConnectionsPerHost = maxPerHost;

Future<(HttpClientResponse, String)> _send(
  HttpClient client,
  int port, {
  String? cid,
  String? body = 'ping',
  String origin = _portal,
  bool stream = false,
}) async {
  final request = await client.openUrl(
    'POST',
    Uri.parse('http://127.0.0.1:$port/'),
  );
  request.headers.set('content-type', 'text/plain');
  if (origin.isNotEmpty) request.headers.set('Origin', origin);
  if (cid != null) request.headers.set('X-Correlation-Id', cid);
  if (stream) request.headers.set('X-Bridge-Stream', 'events');
  // الجسم القابل للإبطال لنداء فيض حصة الأصول وحده: رفض الحصة يبثّ رده
  // قبل قراءة أي جسم ثم يقطع فورا — والجسم غير المقروء في مكمن
  // الاستقبال يجعل الإغلاق RST يبتلع الرد قبل أن يقرأه العميل، فنداء
  // الفيض يمرر بلا جسم ليكون الإغلاق هادئا بعد الرد المفرَّغ
  if (body != null) request.add(utf8.encode(body));
  final response = await request.close();
  final text = await response.transform(utf8.decoder).join();
  return (response, text);
}

void main() {
  test('a source sending 300 sequential commands with distinct ids is '
      'served throughout with no ledger_full', () async {
    final h = _Harness();
    final srv = _server(h);
    final port = await srv.start(preferredPort: 0);
    final client = _client();
    try {
      for (var i = 1; i <= 300; i++) {
        final (res, body) = await _send(
          client,
          port,
          cid: 'c$i',
          body: 'ping-$i',
        );
        expect(
          res.statusCode,
          200,
          reason:
              'attempt $i is served - the share evicts its oldest '
              'settled entry, it never refuses a fresh id',
        );
        expect(body.contains('ledger_full'), isFalse);
      }
      expect(h.executed, 300);
    } finally {
      client.close(force: true);
      await srv.stop().timeout(const Duration(seconds: 10));
    }
  });

  test('a retry of the last of those commands reads the stored reply and '
      'does not execute again', () async {
    final h = _Harness();
    final srv = _server(h);
    final port = await srv.start(preferredPort: 0);
    final client = _client();
    try {
      late String lastBody;
      for (var i = 1; i <= 300; i++) {
        final (res, body) = await _send(
          client,
          port,
          cid: 'c$i',
          body: 'ping-$i',
        );
        expect(res.statusCode, 200, reason: 'attempt $i');
        lastBody = body;
      }
      final (retryRes, retryBody) = await _send(
        client,
        port,
        cid: 'c300',
        body: 'ping-300',
      );
      expect(retryRes.statusCode, 200);
      expect(
        retryBody,
        lastBody,
        reason:
            'the stored reply replays '
            'verbatim, never rebuilt',
      );
      expect(h.executed, 300, reason: 'the retry executed nothing');
    } finally {
      client.close(force: true);
      await srv.stop().timeout(const Duration(seconds: 10));
    }
  });

  test('sixteen commands in flight hold their pinned entries: the '
      'seventeenth from the same source is refused by the seats, not the '
      'ledger', () async {
    final h = _Harness();
    // السقف العام فوق حصة الأصل: بوابة الانشغال العام تُفحص قبل بوابة
    // المقاعد، فلو تساوى السقفان لرُدّ السابع عشر server_busy بقطعه
    // الفوري الموثق، لا origin_seat_limit
    final srv = _server(h, maxSeatsPerOrigin: 16, maxConcurrentRequests: 32);
    final port = await srv.start(preferredPort: 0);
    final client = _client();
    try {
      h.armGates(16);
      final flights = <Future<(HttpClientResponse, String)>>[
        for (var i = 1; i <= 16; i++)
          _send(client, port, cid: 'gate$i', body: 'held-$i'),
      ];
      // الستة عشر أخذت مقاعدها ومداخلها جارية في السجل — حاجز حتمي
      // على التقاط الفرق لا نوم
      await h.waitCaptured(16);
      // الفيض بلا جسم: رفض الحصة يُبثّ قبل قراءة أي جسم (القطع الفوري
      // الموثق) فلا بايتات غير مقروءة تجعل إغلاق RST يبتلع الرد المفرَّغ
      final (overflowRes, overflowBody) = await _send(
        client,
        port,
        cid: 'overflow',
        body: null,
      );
      expect(
        overflowRes.statusCode,
        503,
        reason: 'the seventeenth is refused - by the seats',
      );
      expect(overflowBody.contains('origin_seat_limit'), isTrue);
      expect(
        overflowBody.contains('ledger_full'),
        isFalse,
        reason: 'the ledger share is 256 - it was never full',
      );
      expect(
        overflowBody.contains('duplicate_in_flight'),
        isFalse,
        reason:
            'a fresh id matches no stored entry - it is not a '
            'duplicate at all',
      );
      h.completeAllGates();
      for (final flight in flights) {
        final (res, _) = await flight;
        expect(res.statusCode, 200);
      }
      expect(h.executed, 16);
    } finally {
      client.close(force: true);
      await srv.stop().timeout(const Duration(seconds: 10));
    }
  });

  test('an explicit opt-out restores the no-ledger behavior', () async {
    final h = _Harness();
    final srv = _server(h, dedup: false);
    final port = await srv.start(preferredPort: 0);
    final client = _client();
    try {
      final (firstRes, _) = await _send(
        client,
        port,
        cid: 'same',
        body: 'ping-a',
      );
      final (secondRes, _) = await _send(
        client,
        port,
        cid: 'same',
        body: 'ping-a',
      );
      expect(firstRes.statusCode, 200);
      expect(secondRes.statusCode, 200);
      expect(
        h.executed,
        2,
        reason: 'the opt-out executes every request - no entry, no replay',
      );
    } finally {
      client.close(force: true);
      await srv.stop().timeout(const Duration(seconds: 10));
    }
  });

  test('a duplicate racing the running command reads 409 '
      'duplicate_in_flight with Retry-After of one second', () async {
    final h = _Harness();
    final srv = _server(h);
    final port = await srv.start(preferredPort: 0);
    final client = _client();
    try {
      h.armGates(1);
      final first = _send(client, port, cid: 'race', body: 'ping');
      // حاجز حتمي: المدخل الأول أُنشئ (الفحص يسبق التقاط المعالج) —
      // فالتكرار يصل إلى جارٍ مؤكد لا سباق توقيت
      await h.waitCaptured(1);
      final (dupRes, dupBody) = await _send(
        client,
        port,
        cid: 'race',
        body: 'ping',
      );
      expect(dupRes.statusCode, 409);
      expect(dupBody.contains('duplicate_in_flight'), isTrue);
      expect(dupRes.headers.value('retry-after'), '1');
      h.completeAllGates();
      final (firstRes, _) = await first;
      expect(firstRes.statusCode, 200);
      expect(h.executed, 1);
    } finally {
      client.close(force: true);
      await srv.stop().timeout(const Duration(seconds: 10));
    }
  });

  test('a retry after a streamed reply finished reads the final outcome '
      'alone, with no progress frames', () async {
    final h = _Harness();
    final protection = IntakeProtection(telemetry: SilentTelemetry())
      ..update(
        policy: const OriginPolicy(
          allowed: [_portal],
          listedPerOriginPerMinute: 0,
        ),
        token: generateBridgeToken(),
      );
    final srv = LocalIntakeServer(
      telemetry: SilentTelemetry(),
      protection: protection,
      config: const BridgeConfig(allowStreamingReplies: true),
      onCommand: (cmd) async {
        // إطاران للتقدم ثم الخاتمة: المخزن الخاتمة وحدها لا الإطارات
        cmd.progress?.call({'step': 1});
        cmd.progress?.call({'step': 2});
        h.executed++;
        return const CommandOutcome(ok: true, data: {'done': true});
      },
    );
    final port = await srv.start(preferredPort: 0);
    final client = _client();
    try {
      final (streamRes, streamBody) = await _send(
        client,
        port,
        cid: 'stream-me',
        stream: true,
      );
      expect(streamRes.statusCode, 200);
      expect(streamBody.contains('event: progress'), isTrue);
      expect(streamBody.contains('event: result'), isTrue);
      final (retryRes, retryBody) = await _send(client, port, cid: 'stream-me');
      expect(retryRes.statusCode, 200);
      expect(
        retryBody.contains('event: progress'),
        isFalse,
        reason:
            'the stored reply is the final verdict alone - the '
            'progress frames were never part of it',
      );
      expect(retryBody.contains('event:'), isFalse);
      expect(retryBody.contains('done'), isTrue);
      expect(h.executed, 1);
    } finally {
      client.close(force: true);
      await srv.stop().timeout(const Duration(seconds: 10));
    }
  });

  test('a 5 KiB reply is not stored: the retry reads 409 duplicate_settled '
      'and the handler never runs twice', () async {
    final h = _Harness();
    // الرد بجسمه هو ما يقاس على الحد: 5 ك.ب من البيانات فوق 4 ك.ب —
    // الرد الافتراضي الصغير كان سيمر الحد فيجعل الشاهد جوفاء
    final srv = _server(
      h,
      customReply: (invocation, cmd) =>
          CommandOutcome(ok: true, data: {'blob': 'y' * 5120}),
    );
    final port = await srv.start(preferredPort: 0);
    final client = _client();
    try {
      final (firstRes, _) = await _send(client, port, cid: 'big', body: 'ping');
      expect(firstRes.statusCode, 200);
      final (retryRes, retryBody) = await _send(
        client,
        port,
        cid: 'big',
        body: 'ping',
      );
      expect(retryRes.statusCode, 409);
      expect(retryBody.contains('duplicate_settled'), isTrue);
      expect(
        h.executed,
        1,
        reason:
            'the verdict alone is stored - the '
            'command never runs twice either way',
      );
    } finally {
      client.close(force: true);
      await srv.stop().timeout(const Duration(seconds: 10));
    }
  });

  test('a 1 KiB reply is replayed byte for byte', () async {
    final h = _Harness();
    final srv = _server(
      h,
      customReply: (invocation, cmd) =>
          CommandOutcome(ok: true, data: {'blob': 'y' * 1024}),
    );
    final port = await srv.start(preferredPort: 0);
    final client = _client();
    try {
      final (firstRes, firstBody) = await _send(
        client,
        port,
        cid: 'small',
        body: 'ping',
      );
      final (retryRes, retryBody) = await _send(
        client,
        port,
        cid: 'small',
        body: 'ping',
      );
      expect(firstRes.statusCode, 200);
      expect(retryRes.statusCode, 200);
      expect(retryBody, firstBody);
      expect(h.executed, 1);
    } finally {
      client.close(force: true);
      await srv.stop().timeout(const Duration(seconds: 10));
    }
  });

  test('the same correlation id with a body differing by one byte reads '
      '409 correlation_id_reused and the stored entry stays', () async {
    final h = _Harness();
    final srv = _server(h);
    final port = await srv.start(preferredPort: 0);
    final client = _client();
    try {
      final (firstRes, firstBody) = await _send(
        client,
        port,
        cid: 'reuse',
        body: 'ping-a',
      );
      expect(firstRes.statusCode, 200);
      final (diffRes, diffBody) = await _send(
        client,
        port,
        cid: 'reuse',
        body: 'ping-b',
      );
      expect(diffRes.statusCode, 409);
      expect(diffBody.contains('correlation_id_reused'), isTrue);
      expect(h.executed, 1, reason: 'the reuse executes nothing');
      final (againRes, againBody) = await _send(
        client,
        port,
        cid: 'reuse',
        body: 'ping-a',
      );
      expect(againRes.statusCode, 200, reason: 'the stored entry stays');
      expect(againBody, firstBody);
      expect(h.executed, 1);
    } finally {
      client.close(force: true);
      await srv.stop().timeout(const Duration(seconds: 10));
    }
  });

  test('the same id with the same body reads the stored result', () async {
    final h = _Harness();
    final srv = _server(h);
    final port = await srv.start(preferredPort: 0);
    final client = _client();
    try {
      final (firstRes, firstBody) = await _send(
        client,
        port,
        cid: 'same-id',
        body: 'ping-x',
      );
      final (retryRes, retryBody) = await _send(
        client,
        port,
        cid: 'same-id',
        body: 'ping-x',
      );
      expect(firstRes.statusCode, 200);
      expect(retryRes.statusCode, 200);
      expect(retryBody, firstBody);
      expect(h.executed, 1);
    } finally {
      client.close(force: true);
      await srv.stop().timeout(const Duration(seconds: 10));
    }
  });

  test('three hundred rejected requests with distinct ids leave the ledger '
      'empty and the legitimate source served', () async {
    final h = _Harness();
    final srv = _server(h);
    final port = await srv.start(preferredPort: 0);
    final client = _client();
    try {
      for (var i = 1; i <= 300; i++) {
        final (res, _) = await _send(
          client,
          port,
          cid: 'reject$i',
          body: 'ping-$i',
          origin: _evil,
        );
        expect(res.statusCode, 403, reason: 'rejected attempt $i');
      }
      expect(h.executed, 0, reason: 'a rejected request never runs');
      final (legitRes, legitBody) = await _send(
        client,
        port,
        cid: 'legit',
        body: 'ping',
      );
      expect(legitRes.statusCode, 200);
      expect(legitBody.contains('ledger_full'), isFalse);
      expect(h.executed, 1);
    } finally {
      client.close(force: true);
      await srv.stop().timeout(const Duration(seconds: 10));
    }
  });

  test(
    'requests without a client correlation id never enter the ledger',
    () async {
      final h = _Harness();
      final srv = _server(h);
      final port = await srv.start(preferredPort: 0);
      final client = _client();
      try {
        final (firstRes, firstBody) = await _send(client, port, body: 'ping');
        final (secondRes, secondBody) = await _send(client, port, body: 'ping');
        expect(firstRes.statusCode, 200);
        expect(secondRes.statusCode, 200);
        expect(
          h.executed,
          2,
          reason:
              'the generated ids are never the same - '
              'each request executes on its own, no ledger shares them',
        );
        expect(
          secondBody.contains('duplicate_in_flight'),
          isFalse,
          reason: 'a generated id never collides with the previous one',
        );
      } finally {
        client.close(force: true);
        await srv.stop().timeout(const Duration(seconds: 10));
      }
    },
  );

  test('ledger_full answers only while every entry in its share is still '
      'running', () async {
    final h = _Harness();
    final srv = _server(h, maxSeatsPerOrigin: 320, maxConcurrentRequests: 320);
    final port = await srv.start(preferredPort: 0);
    final client = _client(maxPerHost: 300);
    try {
      // الحصة 256 كلها جارية: أقدم منتهٍ لا يوجد فالفيض يرد 503 —
      // والجاري مثبّت لا يُطرد أبداً
      h.armGates(256);
      final flights = <Future<(HttpClientResponse, String)>>[
        for (var i = 1; i <= 256; i++)
          _send(client, port, cid: 'pinned$i', body: 'held-$i'),
      ];
      // حاجز حتمي: الـ256 كلها في المعالج ومداخلها جارية قبل الفيض
      await h.waitCaptured(256);
      final (fullRes, fullBody) = await _send(
        client,
        port,
        cid: 'overflow-1',
        body: 'overflow',
      );
      expect(fullRes.statusCode, 503);
      expect(fullBody.contains('ledger_full'), isTrue);
      expect(fullRes.headers.value('retry-after'), '1');
      final (fullRes2, fullBody2) = await _send(
        client,
        port,
        cid: 'overflow-2',
        body: 'overflow',
      );
      expect(fullRes2.statusCode, 503);
      expect(fullBody2.contains('ledger_full'), isTrue);
      // اكتمال الـ256: صار لكل مدخل منتهٍ أقدم — الفيض التالي يطرد
      // ويُقبل، فالرمز كان على «الكل جارٍ» لا على الامتلاء المجرد
      h.completeAllGates();
      for (final flight in flights) {
        final (res, _) = await flight;
        expect(res.statusCode, 200);
      }
      final (afterRes, afterBody) = await _send(
        client,
        port,
        cid: 'fresh-after-settle',
        body: 'fresh',
      );
      expect(
        afterRes.statusCode,
        200,
        reason:
            'the oldest settled entry '
            'was evicted to make room - the share never refuses a fresh id',
      );
      expect(afterBody.contains('ledger_full'), isFalse);
      expect(h.executed, 257);
    } finally {
      client.close(force: true);
      await srv.stop().timeout(const Duration(seconds: 15));
    }
  });

  test(
    'a full running share with settled strangers evicts ledger-wide and serves the new command',
    () async {
      final h = _Harness();
      // المقاعد مرفوعة كشاهد ledger_full القائم: بوابتا الانشغال والمقاعد
      // لا تحكمان، فالحاكم هو حصة السجل والمصدر الغريب مسموح القبول حتى
      // تدخل منتهياته السجل
      final protection = IntakeProtection(telemetry: SilentTelemetry())
        ..update(
          policy: const OriginPolicy(
            allowed: [_portal, _stranger],
            listedPerOriginPerMinute: 0,
          ),
          token: generateBridgeToken(),
        );
      final srv = LocalIntakeServer(
        telemetry: SilentTelemetry(),
        protection: protection,
        config: BridgeConfig(
          maxSeatsPerOrigin: 320,
          maxConcurrentRequests: 320,
        ),
        onCommand: (cmd) async {
          h.captured.add(cmd);
          h._pumpCaptureWatchers();
          // العدّ قبل فرع البوابات كما في حامل الشهود: النداء المعلّق
          // على بوابة بلغ المعالج فعلاً فهو تنفيذ واقع يُحصى كغيره
          h.executed++;
          h.executedCids.add(cmd.correlationId);
          if (h.gates.isNotEmpty) {
            return h.gates.removeAt(0).future;
          }
          return CommandOutcome(ok: true, data: {'cid': cmd.correlationId});
        },
      );
      final port = await srv.start(preferredPort: 0);
      final client = _client(maxPerHost: 300);
      try {
        // منتهيات الغريب: الأقدم منها ضحية الطرد الكلي المرتقبة والأحدث
        // يبقى شاهداً على بقاء من خلفه في الترتيب
        final (earlyRes, _) = await _send(
          client,
          port,
          cid: 'stranger-early',
          body: 'stranger-a',
          origin: _stranger,
        );
        expect(earlyRes.statusCode, 200);
        final (lateRes, _) = await _send(
          client,
          port,
          cid: 'stranger-late',
          body: 'stranger-b',
          origin: _stranger,
        );
        expect(lateRes.statusCode, 200);
        // حصة الأول كلها جارية: 256 بوابات مسلحة ومداخلها جارية في
        // السجل فلا منتهٍ من مصدره يُطرد
        h.armGates(256);
        final flights = <Future<(HttpClientResponse, String)>>[
          for (var i = 1; i <= 256; i++)
            _send(client, port, cid: 'pinned$i', body: 'held-$i'),
        ];
        // حاجز حتمي: الـ256 كلها في المعالج ومداخلها جارية قبل الأمر
        // الجديد — لا نوم ولا اعتماد على سرعة المشغل
        await h.waitCaptured(256);
        // الأمر الجديد من الأول: حصته كلها جارية والمنتهيات لغيره في
        // السجل — فرع الحصة يعجز فيطرد الفرعُ الكلي أقدم منتهٍ لغيره
        // ويُخدم الأمر، لا 503 ولا ledger_full
        final (freshRes, freshBody) = await _send(
          client,
          port,
          cid: 'fresh-corner',
          body: 'fresh',
        );
        expect(
          freshRes.statusCode,
          200,
          reason:
              'the share is all running yet the command is served - '
              'the ledger-wide pass evicts the oldest settled stranger',
        );
        expect(
          freshBody.contains('ledger_full'),
          isFalse,
          reason: 'settled strangers exist to evict - no refusal',
        );
        // الطرد فعلي لا مجرد سعة: إعادة أقدم منتهٍ للغريب تنفذ ثانية
        // لأن مدخله طُرد، وإعادة أحدث منتهٍ تقرأ المخزن بلا تنفيذ
        final (earlyRetryRes, _) = await _send(
          client,
          port,
          cid: 'stranger-early',
          body: 'stranger-a',
          origin: _stranger,
        );
        expect(earlyRetryRes.statusCode, 200);
        expect(
          h.executedCids.where((c) => c == 'stranger-early').length,
          2,
          reason:
              'the evicted oldest settled entry of another source '
              'runs again - the eviction really happened',
        );
        final (lateRetryRes, _) = await _send(
          client,
          port,
          cid: 'stranger-late',
          body: 'stranger-b',
          origin: _stranger,
        );
        expect(lateRetryRes.statusCode, 200);
        expect(
          h.executedCids.where((c) => c == 'stranger-late').length,
          1,
          reason:
              'the newer settled stranger stays stored and replays '
              'verbatim - the ledger-wide pass takes the oldest alone',
        );
        h.completeAllGates();
        for (final flight in flights) {
          final (res, _) = await flight;
          expect(res.statusCode, 200);
        }
        expect(
          h.executed,
          260,
          reason:
              'the two stranger runs + 256 pinned + the fresh command '
              '+ the evicted stranger retry',
        );
      } finally {
        client.close(force: true);
        await srv.stop().timeout(const Duration(seconds: 15));
      }
    },
  );
}
