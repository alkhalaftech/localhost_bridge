// شاهد أرضية تنوع التوكن فوق فحص الشكل في update(): الشكل (64 محرفاً
// hex صغيراً) بوابة القبول الأولى، وفوقها باقية أرضية الثمانية محارف
// مختلفة — توكن مطابق للشكل ومرسوم من حفنة محارف (كأربعة وستين 'a'
// متتالية) يُرمى ArgumentError وقت الإعداد لا تحذيراً يمر، والرمي بلا
// أثر جانبي فمن يلتقطه يبقى على حالته السابق. ناتج المولد يعبر دائماً
// (سحبه العشوائي عملياً لا ينزل تحت خمسة عشر محارفاً مختلفاً)،
// والحالة المحفوظة الشرعية عند الترقية لا تُرفض في updateFromSaved —
// تحذير تدوير واحد يسمي المولد ويبقى التوكن عاملاً، والتوكن الموروث
// (استدعاء بلا token) معفى من الأرضية فلا يُحبس المضيف خارج كل تحديث
// سياسة.
import 'package:test/test.dart';
import 'package:localhost_bridge/localhost_bridge.dart';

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

void main() {
  test(
    'update() throws for a generator-shaped token below the diversity floor',
    () {
      final p = IntakeProtection();
      expect(
        () => p.update(token: 'a' * 64),
        throwsArgumentError,
        reason:
            'the token matches the 64-hex shape, yet a repeated-character '
            'secret is guessable at a glance',
      );
      // والرمي بلا أثر: التقاطه يبقى على الحالة السابقة (لا طبقة نصف حية)
      expect(p.policy, const OriginPolicy());
    },
  );

  test('the diversity error names the distinct-character floor', () {
    final p = IntakeProtection();
    Object? caught;
    try {
      p.update(token: 'a' * 64);
    } catch (e) {
      caught = e;
    }
    expect(caught, isArgumentError);
    expect('$caught', contains('distinct'));
    // والأرضية فوق الشكل لا قبله: توكن بغير الشكل يُرد برسالة الشكل
    // قبل أن تُحتسب محارفه أصلاً
    Object? shapeCaught;
    try {
      p.update(token: 'x' * 64);
    } catch (e) {
      shapeCaught = e;
    }
    expect('$shapeCaught', isNot(contains('distinct')));
    expect('$shapeCaught', contains('64-hex shape'));
  });

  test('seven distinct hex characters throw; exactly eight pass', () {
    final p = IntakeProtection();
    // سبعة محارف مختلفة داخل الشكل نفسه: 58 'a' ثم bcdef0 — مطابق
    // للشكل وفاق الأرضية بمحرف واحد
    expect(
      () => p.update(token: 'a' * 58 + 'bcdef0'),
      throwsArgumentError,
      reason: 'seven distinct characters sit below the floor',
    );
    final atFloor = IntakeProtection()..update(token: 'a' * 57 + 'bcdef01');
    // والطبقة الفعالة عند الأرضية بالضبط: التوكن الصحيح يعبر
    expect(atFloor.policy, const OriginPolicy());
    expect(
      atFloor.check(origin: null, bridgeToken: 'a' * 57 + 'bcdef01'),
      completion(isNull),
      reason: 'exactly eight distinct characters pass the floor',
    );
  });

  test('updateFromSaved keeps a legitimate saved low-diversity token active '
      'with one rotation warning', () {
    final rec = _Rec();
    final p = IntakeProtection(telemetry: rec)
      ..updateFromSaved(savedMode: 'token', token: 'a' * 64);
    // لا رفض لحالة محفوظة شرعية عند الترقية: التوكن باقٍ عاملاً
    expect(
      p.check(origin: null, bridgeToken: 'a' * 64),
      completion(isNull),
      reason: 'the upgrade must not switch the saved layer off',
    );
    // والتحذير واحد يسمي الضعف والتدوير
    final diversityWarns = rec.warns
        .where((w) => w.contains('distinct'))
        .toList();
    expect(diversityWarns, hasLength(1));
    expect(diversityWarns.single, contains('generateBridgeToken'));
  });

  test('a policy update on the same object keeps the inherited saved token '
      'working - the diversity floor never locks the host out of updates', () {
    // السلسلة الحية كاملة على الكائن نفسه: إقلاع من حالة محفوظة بتوكن
    // مطابق للشكل فقير التنوع (يُقبل بتحذير تدوير)، ثم update() سياسةً
    // بلا token — التوكن الموروث معفى من الأرضية فلا يرمي الخطأ،
    // والطبقة باقية فعالة بعده: من يعفي الإقلاع لا يحبس التحديث
    final rec = _Rec();
    final p = IntakeProtection(telemetry: rec)
      ..updateFromSaved(savedMode: 'token', token: 'a' * 64);
    // تحديث السياسة وحده على الكائن نفسه: لا ArgumentError مهما كان
    // تنوع التوكن الموروث
    p.update(policy: const OriginPolicy(allowed: ['https://portal.example']));
    // والطبقة باقية فعالة: التوكن المحفوظ نفسه يعبر بعد التحديث
    expect(
      p.admit(origin: null, bridgeToken: 'a' * 64).then((a) => a.acceptedPath),
      completion(IntakeAdmissionPath.token),
      reason: 'the inherited saved token stays the live secret',
    );
    // وupdate() بتوكن صريح فقير التنوع باقٍ يرفض — الإعفاء للموروث حصراً
    expect(
      () => p.update(token: 'a' * 64),
      throwsArgumentError,
      reason: 'an explicitly passed low-diversity token is still refused',
    );
    // والالتقاط يبقى على التوكن الموروث: الطبقة لم تُمس بالرمي
    expect(
      p.admit(origin: null, bridgeToken: 'a' * 64).then((a) => a.acceptedPath),
      completion(IntakeAdmissionPath.token),
    );
  });
}
