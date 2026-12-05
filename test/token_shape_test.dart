// شاهد عقد شكل التوكن في update(): التوكن الممرَّر صراحةً لا يُقبل إلا
// بناتج generateBridgeToken نفسه (64 محرفاً hex صغيراً) — شكله هو عقد
// الطبقة كلها لأن مفتاح توقيع الإثبات المقترن يُشتق من بايتاته الـ32.
// التوكنات البشرية التي كانت تعبر حدود الطول والسقف والتنوع القديمة
// (32 و43 و64 محرفاً) تُرمى ArgumentError وقت الإعداد بلا أثر جانبي،
// والرسالة تسمي الطول والمولد ولا تحمل التوكن نفسه. والمضاد شرعي: كل
// ناتج المولد يعبر (ألف ناتج تُجرَّب كلها)، والحالة المحفوظة بتوكن بشري
// تبقى عاملة عند الإقلاع بتحذير تدوير واحد لا رمي — فلا يتعطل مضيف
// بعد الترقية — والمحفوظة بناتج المولد تُحمَّل بصمت تماماً.
import 'dart:convert' show utf8;

import 'package:test/test.dart';
import 'package:localhost_bridge/localhost_bridge.dart';

/// Telemetry recorder keeping every warn line so the boot contracts are
/// asserted on the seam the host actually reads.
class _ShapeRec extends BridgeTelemetry {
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

/// Human-chosen secrets at the three lengths the old bounds admitted:
/// each is 32+ UTF-8 bytes, under the header cap, and character-diverse,
/// so the old length floor, header cap, and diversity floor all passed
/// them - the shape check alone refuses them now.
const _human32 = 'k3y-M4st3r!vault#7xQ9zR2bT5wC8dN';
const _human43 = 'correct-horse-battery-staple-getting-worse-';
const _human64 =
    'The Old Bridge Secret v1: a human chose this, spaces and '
    'all!!!!';

void main() {
  test('update() throws for human-shaped tokens that passed the old bounds: '
      '32, 43, and 64 characters', () {
    for (final token in [_human32, _human43, _human64]) {
      // صحة الإسناد: التوكن كان يعبر الحدود القديمة كلها فرفضه الآن
      // قرار الشكل وحده لا باقي حدٍّ من حدود الطول أو السقف أو التنوع
      expect(
        utf8.encode(token).length,
        inInclusiveRange(32, IntakeProtection.maxBridgeTokenHeaderBytes),
        reason: 'the token passes the old length floor and header cap',
      );
      expect(
        token.runes.toSet().length,
        greaterThanOrEqualTo(8),
        reason: 'the token passes the old character-diversity floor',
      );
    }
    final p = IntakeProtection();
    expect(
      () => p.update(token: _human32),
      throwsArgumentError,
      reason: 'a 32-character human secret is not a generator output',
    );
    expect(
      () => p.update(token: _human43),
      throwsArgumentError,
      reason: 'a 43-character human secret is not a generator output',
    );
    expect(
      () => p.update(token: _human64),
      throwsArgumentError,
      reason: 'a 64-character human secret is not a generator output',
    );
    // والرمي بلا أثر: التقاطه يبقى على الحالة السابقة (لا طبقة نصف حية)
    expect(p.policy, const OriginPolicy());
  });

  test('the shape error names generateBridgeToken, never the token itself', () {
    final p = IntakeProtection(telemetry: _ShapeRec());
    Object? caught;
    try {
      p.update(token: _human43);
    } catch (e) {
      caught = e;
    }
    expect(caught, isArgumentError);
    expect(
      '$caught',
      contains('generateBridgeToken'),
      reason: 'the error names the replacement the host should reach for',
    );
    expect(
      '$caught',
      contains('43 bytes'),
      reason: 'the offending length carries the diagnosis instead',
    );
    expect(
      '$caught',
      isNot(contains(_human43)),
      reason:
          'a rejected secret must not surface in the exception text '
          'that hosts log',
    );
    // وطول التوكن الشاذ لا يطول الاسم: 64 محرفاً بشرياً غير hex يرمى
    // بالطول نفسه والرسالة ذاتها
    Object? caught64;
    try {
      p.update(token: _human64);
    } catch (e) {
      caught64 = e;
    }
    expect('$caught64', contains('64 bytes'));
    expect('$caught64', isNot(contains(_human64)));
  });

  test('one thousand outputs of generateBridgeToken all pass update()', () {
    final p = IntakeProtection();
    for (var i = 0; i < 1000; i++) {
      p.update(token: generateBridgeToken());
    }
    // والمضاد الشرعي لكل رمي شكلي: ناتج المولد وحده هو ما يعبر، ومئة
    // سحبة عشوائية لا تسقط في فخ التنوع (16 رمزاً و64 محرفاً عملياً لا
    // تنزل تحت خمسة عشر محارفاً مختلفاً)
    expect(p.policy, const OriginPolicy());
  });

  test('updateFromSaved loads a saved human-shaped token with a rotation '
      'warning and never throws', () async {
    final rec = _ShapeRec();
    final p = IntakeProtection(telemetry: rec);
    expect(
      () => p.updateFromSaved(savedMode: 'token', token: _human43),
      returnsNormally,
      reason: 'an upgrade must never crash-loop a host over its old key',
    );
    // وتحذير التدوير واحد يسمي المولد: لا صمت يوهم بالسلامة ولا
    // فيض تحذيرات عند كل إقلاع يعيد المدخل نفسه
    expect(rec.warns, hasLength(1));
    expect(
      rec.warns.single,
      contains('generateBridgeToken'),
      reason: 'the warning names the rotation path',
    );
    expect(rec.warns.single, contains('rotate'));
    // والطبقة باقية عاملة: التوكن البشري المحفوظ يعبر حتى يُدوَّر
    expect(
      p.check(origin: null, bridgeToken: _human43),
      completion(isNull),
      reason: 'the saved layer stays active until the host rotates',
    );
  });

  test('a saved generator-shaped token loads silently', () async {
    final rec = _ShapeRec();
    final token = generateBridgeToken();
    final p = IntakeProtection(telemetry: rec);
    p.updateFromSaved(savedMode: 'token', token: token);
    // لا تحذير ولا رمي: ناتج المولد هو الشكل الشرعي الوحيد فإقلاعه
    // لا يقول شيئاً
    expect(rec.warns, isEmpty);
    expect(
      p.check(origin: null, bridgeToken: token),
      completion(isNull),
      reason: 'the generator-shaped secret is active straight away',
    );
  });
}
