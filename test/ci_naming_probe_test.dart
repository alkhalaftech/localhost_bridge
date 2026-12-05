// ملف شاهد تسمية مؤقت: ثمانية اختبارات تفشل عمداً لتُقرأ رؤوس فشلها من
// تعليقات CI فوق طلب الدمج المؤقت الذي يحمل هذا الفرع وحده. لا يدخل هذا
// الملف فرع الإصدار قط — يُغلق الطلب ويُحذف الفرع بعد قراءة البرهان.
import 'package:test/test.dart';

void main() {
  for (var i = 1; i <= 8; i++) {
    test('naming probe failure $i of 8', () {
      expect(
        i,
        lessThan(1),
        reason: 'a deliberate failure for the naming proof',
      );
    });
  }
}
