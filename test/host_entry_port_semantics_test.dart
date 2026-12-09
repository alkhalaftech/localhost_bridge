// شاهد دلالات المنفذ المقررة في قائمة السماح — توثيق صار اختباراً
// بلا تغيير سلوك. أشكال المداخل الأربعة تحرس اختلافاً وهذا هو
// العقد: مدخل الأصل الكامل يطابق نص الأصل الحرفي (المخطط والمضيف
// والمنفذ كما كُتبت بالضبط — والمدخل عديم المنفذ يطابق الصورة
// عديمة المنفذ وحدها، وهي ما يرسله المتصفح للمنافذ الافتراضية)؛
// ومدخل المضيف المجرد يطابق اسم المضيف على أي منفذ؛ ومدخل النجمة
// ‏(*.domain) يطابق نطاقاته الفرعية على أي منفذ. ومنفذ الصفحة
// يختاره من يخدمها، فشكلَي المجرد والنجمة يحرسان النطاق بينما
// الشكل الكامل يثبت الأصل.
import 'package:test/test.dart';
import 'package:localhost_bridge/localhost_bridge.dart';

IntakeProtection _policy() => IntakeProtection()
  ..update(
    policy: OriginPolicy(
      allowed: [
        'https://portal.example',
        'https://literal.example:8443',
        '*.sub.example',
        'bare.example',
      ],
    ),
  );

void main() {
  test(
    'a full origin entry without a port matches only the portless form',
    () async {
      final p = _policy();
      final portless = await p.admit(origin: 'https://portal.example');
      expect(portless.rejection, isNull);
      expect(portless.acceptedPath, IntakeAdmissionPath.listed);
      final ported = await p.admit(origin: 'https://portal.example:9443');
      expect(
        ported.rejection?.code,
        'origin_not_listed',
        reason:
            'the portless entry pins the exact origin - a page on a '
            'non-default port needs its own entry carrying that port',
      );
    },
  );

  test('a full origin entry with a port matches that port exactly', () async {
    final p = _policy();
    final exact = await p.admit(origin: 'https://literal.example:8443');
    expect(exact.rejection, isNull);
    expect(exact.acceptedPath, IntakeAdmissionPath.listed);
    final portless = await p.admit(origin: 'https://literal.example');
    expect(
      portless.rejection?.code,
      'origin_not_listed',
      reason: 'the ported entry never matches the portless form',
    );
    final otherPort = await p.admit(origin: 'https://literal.example:9443');
    expect(
      otherPort.rejection?.code,
      'origin_not_listed',
      reason: 'the ported entry never matches a different port',
    );
  });

  test('a bare-host entry admits the host on any port', () async {
    final p = _policy();
    final ported = await p.admit(origin: 'https://bare.example:60001');
    expect(
      ported.rejection,
      isNull,
      reason:
          'the bare entry gates on the domain - the page port is the '
          'serving party choice',
    );
    expect(ported.acceptedPath, IntakeAdmissionPath.listed);
  });

  test('a wildcard entry admits its subdomains on any port', () async {
    final p = _policy();
    final ported = await p.admit(origin: 'https://evil.sub.example:7777');
    expect(
      ported.rejection,
      isNull,
      reason: 'the wildcard gates on the domain, never on the port',
    );
    expect(ported.acceptedPath, IntakeAdmissionPath.listed);
    // والجذر لا يمر بالنمطي: النمطي للفروع حصراً والجذر يُدرج صريحاً
    final root = await p.admit(origin: 'https://sub.example:7777');
    expect(root.rejection?.code, 'origin_not_listed');
  });

  test(
    'every form keeps the scheme rule: http never passes outside local',
    () async {
      final p = _policy();
      final bareHttp = await p.admit(origin: 'http://bare.example:60001');
      expect(
        bareHttp.rejection?.code,
        'origin_not_listed',
        reason:
            'bare and wildcard entries admit https only - the port '
            'rule never widens the scheme rule',
      );
      final wildcardHttp = await p.admit(
        origin: 'http://evil.sub.example:7777',
      );
      expect(wildcardHttp.rejection?.code, 'origin_not_listed');
    },
  );
}
