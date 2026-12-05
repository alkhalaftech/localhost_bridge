// خيار مجلد مقبس يونكس: الجسر يولد بنفسه مجلداً خاصاً باسم
// lb- داخل الأب الذي يسميه المضيف، ويضيقه إلى المالك
// وحده (0700) ويتحقق من الصلاحية الفعلية قبل أي ربط، ويخدم مقبس
// bridge.sock من داخله. بوابة الأب ترفض المسار الغائب والملف العادي
// والأب القابل للكتابة لغير مالكه بلا بت الالتصاق (S_ISVTX) — شكل
// ‎/tmp المشترك (1777) والأب للمالك وحده (0700) يُقبلان. والإيقاف
// والتوقيف المؤقت وفشل الربط ترفع المقبس والمجلد الخاص ولا تلمس مجلد
// المضيف، والمسار الحي يُقرأ من الـgetter المنشور unixSocketPath على
// الخادم أثناء الاستماع حصراً.
import 'dart:io';

import 'package:localhost_bridge/localhost_bridge.dart';
import 'package:test/test.dart';

// أب الشاهد: مجلد مؤقت فريد يمرر للحزمة أب للمقبس، مضيَّقاً إلى المالك
// وحده عند التوليد (المجلد المؤقت قد يولد 0755 باختلاف الإصدار) —
// والاختبارات تعيد ضبط صيغته الصلاحية بحسب مشهدها
Future<Directory> _parentDir(String prefix) async {
  final dir = await Directory.systemTemp.createTemp(prefix);
  await Process.run('/bin/chmod', <String>['700', dir.path]);
  return dir;
}

// خادم الشاهد بالحماية المسلحة بتوكن مولد الشكل: لا طلبات تُخدم هنا —
// الشواهد كلها على تخطيط المجلد والصلاحيات والبوابة ودورة الحياة
Future<LocalIntakeServer> _server(String cid, String parentPath) async {
  final srv = LocalIntakeServer(
    onCommand: (_) async => const CommandOutcome(ok: true),
    telemetry: const SilentTelemetry(),
    correlationIdGenerator: () => cid,
    protection: IntakeProtection(telemetry: const SilentTelemetry())
      ..update(token: generateBridgeToken()),
    config: BridgeConfig(unixSocketDir: parentPath),
  );
  return srv;
}

// بدء شاهد كامل: الخادم ثم الربط مع تسجيل الإيقاف في التنظيف
Future<LocalIntakeServer> _startServer(String cid, String parentPath) async {
  final srv = await _server(cid, parentPath);
  addTearDown(srv.stop);
  await srv.start(preferredPort: 0);
  return srv;
}

// أثر الحزمة داخل الأب: مدخلاته من مجلاته الخاصة — فارغٌ بعد كل رفع
// ناجح، ومجلد واحد أثناء الاستماع. والمطابقة باسم المدخل الأخير لا
// بالمسار الكامل: أب الشاهد نفسه يحمل سابقة تمهيد تبدأ بـlb- فلو مُطِق
// المسارُ كاملاً دخل كلُّ دخيل مطابقةً كاذبة — والمطابقة هنا ما يولده
// الجسر حصراً (lb- ثم لاحقة عشوائية)
List<FileSystemEntity> _packageEntries(Directory parent) => parent
    .listSync()
    .where((e) => e.path.split(Platform.pathSeparator).last.startsWith('lb-'))
    .toList();

void main() {
  group(
    'unix socket directory',
    () {
      test('the socket directory is 0700 after start', () async {
        final parent = await _parentDir('lb-ussd-mode-');
        addTearDown(() async {
          try {
            await parent.delete(recursive: true);
          } on Object {
            // التنظيف بالمحاولة الحسنة: شجرة المقبس من شغل الحزمة وحدها
          }
        });
        final srv = await _startServer('ussd-mode', parent.path);
        // المقبس في مجلد أنشأه الجسر داخل الأب لا في الأب نفسه: الأب
        // يحمل مجلد الحزمة الخاص حصراً ولا ملف مقبس فيه مباشرة
        final sockPath = srv.unixSocketPath!;
        final socketDir = File(sockPath).parent;
        expect(
          socketDir.parent.path,
          parent.path,
          reason:
              'the private socket directory sits directly inside the '
              'given parent',
        );
        expect(
          socketDir.path
              .split(Platform.pathSeparator)
              .where((s) => s.isNotEmpty)
              .last,
          startsWith('lb-'),
          reason: 'the private directory carries the package prefix',
        );
        expect(
          socketDir.path,
          isNot(parent.path),
          reason: 'the socket file is never placed in the parent itself',
        );
        expect(
          parent.listSync().whereType<File>(),
          isEmpty,
          reason:
              'the parent holds only the private directory - no socket '
              'file lands in it',
        );
        // صلاحيات مجلد المقبس بعد البدء: مجلد بأذونات المالك وحده —
        // 0x1FF = 0777 بصيغة posix و0x1C0 = 0700 ثلاثيتها
        final stat = socketDir.statSync();
        expect(stat.type, FileSystemEntityType.directory);
        expect(
          stat.mode & 0x1FF,
          0x1C0,
          reason:
              'the created directory reads exactly 0700 after start - '
              'the chmod-700-then-verify step holds whatever the SDK '
              'createTemp handed over (0700 on stable, 0755 on the '
              '3.8.0 floor)',
        );
      });

      test('nothing remains after stop', () async {
        final parent = await _parentDir('lb-ussd-gone-');
        addTearDown(() async {
          try {
            await parent.delete(recursive: true);
          } on Object {
            // التنظيف بالمحاولة الحسنة
          }
        });
        final srv = await _startServer('ussd-gone', parent.path);
        final sockPath = srv.unixSocketPath!;
        // المضاد أثناء الاستماع: الأثر موجود حتماً قبل الإيقاف
        expect(_packageEntries(parent), hasLength(1));
        expect(
          File(sockPath).statSync().type,
          FileSystemEntityType.unixDomainSock,
        );
        await srv.stop();
        expect(
          File(sockPath).statSync().type,
          FileSystemEntityType.notFound,
          reason: 'the socket file is lifted at stop',
        );
        expect(
          _packageEntries(parent),
          isEmpty,
          reason:
              'the private directory the package created is lifted with '
              'the socket - only package-made entries ever existed here, '
              'and the host directory itself is never touched',
        );
        expect(parent.statSync().type, FileSystemEntityType.directory);
      });

      test('a 0777 parent without the sticky bit is refused', () async {
        final parent = await _parentDir('lb-ussd-0777-');
        addTearDown(() async {
          try {
            await parent.delete(recursive: true);
          } on Object {
            // التنظيف بالمحاولة الحسنة
          }
        });
        await Process.run('/bin/chmod', <String>['777', parent.path]);
        // ضبط التمهيد بقناعي البوابة نفسهما: كتابة لغير المالك
        // (0x12 = 0022 بصيغة posix) وبلا التصاق (0x200 = 01000، S_ISVTX)
        expect(parent.statSync().mode & 0x12, isNot(0));
        expect(parent.statSync().mode & 0x200, 0);
        final srv = await _server('ussd-0777', parent.path);
        await expectLater(
          srv.start(preferredPort: 0),
          throwsA(
            isA<IntakeBindException>()
                .having((e) => e.message, 'message', contains(parent.path))
                .having((e) => e.message, 'reason', contains('sticky')),
          ),
          reason:
              'a parent writable by group or other and carrying no '
              'sticky bit fails the whole start naming the directory '
              'and the reason',
        );
        expect(srv.isListening, isFalse);
        expect(srv.port, 0);
        expect(
          _packageEntries(parent),
          isEmpty,
          reason: 'the refusal precedes any creation',
        );
        // الحالة المضادة بالشكل نفسه: الأب نفسه مضيَّقاً إلى المالك
        // وحده فيعبر البوابة والبدء يعمل
        await Process.run('/bin/chmod', <String>['700', parent.path]);
        final serving = await _startServer('ussd-0777-ok', parent.path);
        expect(serving.unixSocketPath, isNotNull);
      });

      test('a 1777 parent is accepted', () async {
        final parent = await _parentDir('lb-ussd-1777-');
        addTearDown(() async {
          try {
            await parent.delete(recursive: true);
          } on Object {
            // التنظيف بالمحاولة الحسنة
          }
        });
        // شكل ‎/tmp المشترك: كتابة للجميع مع بت الالتصاق
        await Process.run('/bin/chmod', <String>['1777', parent.path]);
        expect(parent.statSync().mode & 0x12, isNot(0));
        expect(parent.statSync().mode & 0x200, isNot(0));
        final srv = await _startServer('ussd-1777', parent.path);
        final sockPath = srv.unixSocketPath!;
        expect(
          File(sockPath).statSync().type,
          FileSystemEntityType.unixDomainSock,
        );
        // المجلد الخاص يتضيق إلى 0700 حصراً حتى داخل أب لاصق: بت
        // الالتصاق للأب لا يتسرب إلى المجلد المولد
        final dirStat = File(sockPath).parent.statSync();
        expect(
          dirStat.mode & 0x1FF,
          0x1C0,
          reason:
              'the private directory is exactly 0700 inside a sticky '
              'parent - the parent bit never leaks into it',
        );
        // الحالة المضادة بالشكل نفسه: الكتابة نفسها بلا اللاصق مرفوضة
        await srv.stop();
        expect(_packageEntries(parent), isEmpty);
        await Process.run('/bin/chmod', <String>['0777', parent.path]);
        final refused = await _server('ussd-1777-no', parent.path);
        await expectLater(
          refused.start(preferredPort: 0),
          throwsA(isA<IntakeBindException>()),
          reason:
              'the same writability without the sticky bit is refused - '
              'the bit is the exception, not the writability',
        );
        expect(refused.isListening, isFalse);
      });

      test('a 0700 parent is accepted', () async {
        final parent = await _parentDir('lb-ussd-0700-');
        addTearDown(() async {
          try {
            await parent.delete(recursive: true);
          } on Object {
            // التنظيف بالمحاولة الحسنة
          }
        });
        // عقد النشر الحقيقي: المالك وحده يعبر الأب
        await Process.run('/bin/chmod', <String>['700', parent.path]);
        expect(parent.statSync().mode & 0x12, 0);
        final srv = await _startServer('ussd-0700', parent.path);
        final sockPath = srv.unixSocketPath!;
        expect(
          File(sockPath).statSync().type,
          FileSystemEntityType.unixDomainSock,
        );
        // الحالة المضادة بالشكل نفسه: الأب نفسه قابلاً للكتابة لغير
        // المالك وبلا التصاق فيُرفض
        await srv.stop();
        expect(_packageEntries(parent), isEmpty);
        await Process.run('/bin/chmod', <String>['777', parent.path]);
        final refused = await _server('ussd-0700-no', parent.path);
        await expectLater(
          refused.start(preferredPort: 0),
          throwsA(
            isA<IntakeBindException>().having(
              (e) => e.message,
              'message',
              contains(parent.path),
            ),
          ),
        );
        expect(refused.isListening, isFalse);
      });

      test('a missing parent or a regular file is refused', () async {
        final holder = await _parentDir('lb-ussd-shape-');
        addTearDown(() async {
          try {
            await holder.delete(recursive: true);
          } on Object {
            // التنظيف بالمحاولة الحسنة
          }
        });
        // غائب: المسار الممرر لا وجود له تحت حامل موجود
        final missing = '${holder.path}/missing-child';
        final missingSrv = await _server('ussd-missing', missing);
        await expectLater(
          missingSrv.start(preferredPort: 0),
          throwsA(
            isA<IntakeBindException>().having(
              (e) => e.message,
              'message',
              contains(missing),
            ),
          ),
          reason: 'a parent that does not exist fails the start naming it',
        );
        expect(missingSrv.isListening, isFalse);
        expect(missingSrv.port, 0);
        // ملف عادي: المسار الممرر ملف لا مجلد
        final filePath = '${holder.path}/file-parent';
        File(filePath).writeAsStringSync('not a directory');
        final fileSrv = await _server('ussd-file', filePath);
        await expectLater(
          fileSrv.start(preferredPort: 0),
          throwsA(
            isA<IntakeBindException>().having(
              (e) => e.message,
              'message',
              contains(filePath),
            ),
          ),
          reason:
              'a parent that names a regular file fails the start '
              'naming it - the bridge creates its private directory '
              'inside a directory, not inside a file',
        );
        expect(fileSrv.isListening, isFalse);
        // الحالة المضادة بالشكل نفسه وعلى المسار نفسه: الملف يستبدل
        // بمجلد حقيقي للمالك وحده فيعبر البوابة والبدء يعمل — والتضييق
        // الصريح متعمّد: توليد المنصة يتبع umask البيئة فقد يولد 0777
        // فيرفضه البوابة مشروعاً فيسقط الشاهدُ المضادُ لا بسبب العلة
        File(filePath).deleteSync();
        await Directory(filePath).create();
        await Process.run('/bin/chmod', <String>['700', filePath]);
        final serving = await _startServer('ussd-shape-ok', filePath);
        final servingPath = serving.unixSocketPath!;
        expect(
          File(servingPath).parent.parent.path,
          filePath,
          reason:
              'the very path that refused as a file serves as a '
              'directory - only the shape is the verdict',
        );
      });

      test('unixSocketPath reads the live socket path while listening and '
          'null after stop', () async {
        final parent = await _parentDir('lb-ussd-live-');
        addTearDown(() async {
          try {
            await parent.delete(recursive: true);
          } on Object {
            // التنظيف بالمحاولة الحسنة
          }
        });
        final srv = await _server('ussd-live', parent.path);
        // مطفأً: null قبل أول ربط ناجح
        expect(srv.unixSocketPath, isNull);
        await srv.start(preferredPort: 0);
        // أثناء الاستماع: المسار الفعلي للملف المولد ومقبس يونكس حي
        final livePath = srv.unixSocketPath!;
        expect(
          File(livePath).statSync().type,
          FileSystemEntityType.unixDomainSock,
          reason: 'the getter names a live unix socket while listening',
        );
        // متوقفاً (موقتاً): pause يرفع المستمع والمجلد فيقرأ null —
        // والمسار القديم لا يبقى على القرص
        await srv.pause();
        expect(
          srv.unixSocketPath,
          isNull,
          reason: 'a paused server holds no live socket path',
        );
        expect(File(livePath).statSync().type, FileSystemEntityType.notFound);
        // الاستئناف يولد مجلداً ومقبساً جديدين فيقرأ مساراً حياً من
        // جديد، والقديم باق مرفوعاً
        await srv.resume();
        final resumedPath = srv.unixSocketPath!;
        expect(resumedPath, isNot(livePath));
        expect(
          File(resumedPath).statSync().type,
          FileSystemEntityType.unixDomainSock,
        );
        // وبعد stop: null والأثر مرفوع
        await srv.stop();
        expect(srv.unixSocketPath, isNull);
        expect(
          File(resumedPath).statSync().type,
          FileSystemEntityType.notFound,
        );
        expect(_packageEntries(parent), isEmpty);
      });
    },
    skip: Platform.isWindows
        ? 'unix domain sockets and the sticky bit are not part of dart:io '
              'on Windows - the live witness runs on Linux/macOS'
        : false,
  );
}
