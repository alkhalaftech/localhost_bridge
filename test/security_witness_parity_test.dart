// شاهد أسماء الشهود في SECURITY.md: جدول التهديدات يستشهد لكل
// صف بأسماء اختبارات بين علامتَي backtick يتبعها اسم ملفها بين قوسين
// (`file_test`). كل اسم مستشهد به يجب أن يوجد في ملفه حرفاً - بعد ضم
// الأجزاء النصية المتجاورة التي يلفّها dart format - والاسم المنتهي
// بـ «…» يُطابَق بادئةً. اسمان قديمان بقيا في :456 بعد تغيير
// الاختبارين، وهذا الشاهد يمسك أي انجراف مثله.
import 'dart:io';

import 'package:test/test.dart';

// يضم 'a ' 'b' إلى 'a b' ويطبّع الاقتباسات المهربة والمسافات
String _normalizedSource(String path) {
  var s = File(path).readAsStringSync();
  s = s.replaceAll(RegExp(r"'\s*\n\s*'"), '');
  s = s.replaceAll(RegExp(r'"\s*\n\s*"'), '');
  s = s.replaceAll(RegExp(r"'\s+'"), '');
  s = s.replaceAll(r"\'", "'").replaceAll(r'\$', r'$');
  return s.replaceAll(RegExp(r'\s+'), ' ');
}

void main() {
  test('every test name SECURITY.md cites exists in the file it names', () {
    final doc = File('SECURITY.md').readAsStringSync();
    final group = RegExp(r'\(`(\w+_test)`\)');
    final tick = RegExp(r'`([^`]+)`');
    final missing = <String>[];
    var checked = 0;
    for (final line in doc.split('\n')) {
      if (!line.startsWith('|')) continue;
      // آخر خلية في الصف هي خلية الشهود
      final cells = line.split(' | ');
      final witness = cells.last;
      var from = 0;
      for (final g in group.allMatches(witness)) {
        final file = 'test/${g[1]}.dart';
        final span = witness.substring(from, g.start);
        from = g.end;
        if (!File(file).existsSync()) {
          missing.add('$file (file absent)');
          continue;
        }
        final src = _normalizedSource(file);
        for (final t in tick.allMatches(span)) {
          var name = t[1]!.replaceAll(RegExp(r'\s+'), ' ');
          final prefix = name.endsWith('…');
          if (prefix) name = name.substring(0, name.length - 1).trimRight();
          if (name.endsWith('_test')) continue;
          checked++;
          if (!src.contains(prefix ? name : "$name'") &&
              !src.contains(prefix ? name : '$name"') &&
              !(prefix && src.contains(name))) {
            missing.add('${g[1]}: $name');
          }
        }
      }
    }
    // ignore: avoid_print
    print('SECURITY-WITNESS checked=$checked missing=${missing.length}');
    for (final m in missing) {
      // ignore: avoid_print
      print('SECURITY-WITNESS-MISSING $m');
    }
    expect(checked, greaterThan(50), reason: 'the parser found the table');
    expect(missing, isEmpty);
  });
}
