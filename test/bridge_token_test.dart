// شاهد مسار التوكن الموصى به: generateBridgeToken() هي الطريقة
// الموثقة لتجهيز التوكن، فشكله وفرادته مثبتان هنا أمام البوابتين
// اللتين تفرضهما الحزمة في مواضع أخرى — الحد الأدنى الذي يقبله
// update() وسقف الترويسة token_too_long.
import 'dart:convert';

import 'package:test/test.dart';
import 'package:localhost_bridge/localhost_bridge.dart';

void main() {
  test(
    'generateBridgeToken matches its documented shape: 64 hex characters',
    () {
      final token = generateBridgeToken();
      expect(token.length, 64, reason: '32 random bytes rendered in hex');
      expect(
        RegExp(r'^[0-9a-f]{64}$').hasMatch(token),
        isTrue,
        reason: 'lowercase hex only - the shape the token layer accepts',
      );
      expect(
        token.length,
        greaterThanOrEqualTo(32),
        reason: 'passes the minimum token length update() enforces',
      );
      expect(
        utf8.encode(token).length,
        lessThanOrEqualTo(1024),
        reason: 'fits under the token_too_long header byte cap',
      );
    },
  );

  test('one thousand generated tokens are pairwise distinct', () {
    final tokens = <String>{
      for (var i = 0; i < 1000; i++) generateBridgeToken(),
    };
    expect(
      tokens.length,
      1000,
      reason: 'the secure generator must never repeat a minted secret',
    );
  });
}
