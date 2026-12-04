// شاهد التقابل النصي بين دالات التوقيع في صفحات المختبر: صفحة
// مختبر المتصفح (test/browser_lab_test.dart) وصفحة المحاكي
// (tool/emulator_pairing_lab.dart) تحمل الدالة نفسها بايتاً بايتاً
// بين علامتَي PAGE-PROOF — انحراف واحدة عن أخرى يعني قصة اقتران
// توقّع بصيغة على صفحة وبتوقيت آخر على صفحتها التوأم، فيحمرّ هذا
// الشاهد قبل أن يصل أي متصفح.
import 'dart:io';

import 'package:test/test.dart';

void main() {
  test('the two lab pages carry byte-identical signing helpers', () {
    final browserLab = File('test/browser_lab_test.dart').readAsStringSync();
    final emulatorLab = File(
      'tool/emulator_pairing_lab.dart',
    ).readAsStringSync();
    String helperOf(String source, String name) {
      const begin = '// PAGE-PROOF-BEGIN';
      const end = '// PAGE-PROOF-END';
      final beginAt = source.indexOf(begin);
      expect(
        beginAt,
        isNot(-1),
        reason: '$name carries the PAGE-PROOF-BEGIN marker',
      );
      final endAt = source.indexOf(end, beginAt);
      expect(
        endAt,
        isNot(-1),
        reason: '$name carries the PAGE-PROOF-END marker',
      );
      return source.substring(beginAt, endAt + end.length);
    }

    final browserHelper = helperOf(browserLab, 'the browser lab page');
    final emulatorHelper = helperOf(emulatorLab, 'the emulator lab page');
    expect(
      browserHelper,
      equals(emulatorHelper),
      reason:
          'the two lab pages must carry the byte-identical signing '
          'helper between the PAGE-PROOF markers - a page that hashes '
          'the body differently from its twin signs a story the other '
          'page never tells',
    );
    // والدالة الموسومة توقّع الجسم فعلاً: الوسيط الأخير والتجزئة
    // بـWebCrypto — غياب أحدهما إعادة لثغرة الجسم غير الموقَّع
    expect(
      browserHelper,
      contains('correlationId, body'),
      reason: 'the helper takes the body it signs',
    );
    expect(
      browserHelper,
      contains('crypto.subtle.digest'),
      reason: 'the helper hashes the body with WebCrypto',
    );
  });
}
