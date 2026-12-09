// مُقارِنُ شاهدِ الأمن: يقرأُ ملفَّ أحداثِ JSON الذي يكتبه مُشغِّلُ
// الاختباراتِ بـ--file-reporter=json:<مسار>، ويحكمُ على التشغيلِ:
// يسمّيُ الاختباراتِ الحمراءَ برسائلِها كاملةً بأسطرِها الجديدةِ
// (تُهرَّبُ %0A في التعليقِ حتى تُقرأ Expected وActual وWhich) ومع
// كلِّ حمراءٍ أولُ إطارٍ من تتبعِها يخصُّ ملفَ الاختبارِ، ويقارنُ
// مجموعةَ الحمراءَ بالقائمةِ المتوقّعةِ إن حُملَت، ويحمرّ أيضًا عند
// عجزِ القراءةِ أو انقطاعِ التشغيلِ قبلَ نهايتِه أو تناقضِ حدثِ
// الإنهاءِ معِ الحمراءَ. والقائمةُ تقبلُ سطراً مقيَّداً برجلِ السيرِ
// ببادئة `@<leg> ` فيُحسَبُ على الرجلِ المسمَّى وحده ويتجاهله كلُّ
// رجلٍ آخر، والرجلُ يصلُ السكربتِ وسيطاً صريحاً `--leg=`. الاعتمادُ
// هنا dart:io وdart:convert حصرًا حتى يجري السكربتُ بـ`dart run` في
// سيرِ الشاهدِ دونَ أيِّ تبعيةٍ خارجية.
import 'dart:convert';
import 'dart:io';

/// The ceiling on workflow annotations one verdict prints, the final
/// verdict notice included.
const int _maxComments = 10;

/// How much of a message the log keeps.
const int _maxMessageLength = 2000;

/// How much of a message one annotation keeps: deep enough to carry the
/// Expected, Actual, and Which lines of a matcher failure whole, small
/// enough to stay well inside the annotation body limit once the
/// newlines and the stack frame join it.
const int _annotationMessageLength = 1200;

/// The separator between the suite path and the test name in a full
/// test name.
const String _nameSeparator = ' | ';

/// One red test as the report records it: which suite file it lives in,
/// its full name as the start event carried it, and the message and
/// stack trace the first error event for it bore.
class RedTest {
  /// Creates the record for one test the report marked red.
  RedTest({
    required this.suitePath,
    required this.testName,
    required this.message,
    required this.stackTrace,
  });

  /// The suite file path, made relative to the package root.
  final String suitePath;

  /// The full test name as the start event carried it.
  final String testName;

  /// The first error event's message, or the placeholder for a red
  /// whose error event never arrived.
  final String message;

  /// The first error event's stack trace, or the empty string when the
  /// event carried none.
  final String stackTrace;

  /// The composite name an expected file lists this test by.
  String get name => '$suitePath$_nameSeparator$testName';
}

/// One name read back out of an expected file, split again into its
/// path and title parts for the annotation properties.
class ExpectedName {
  /// Creates the record for one expected line.
  ExpectedName({required this.raw, required this.path, required this.testName});

  /// The line exactly as the expected file carried it.
  final String raw;

  /// The suite path part, used for the `file=` property.
  final String path;

  /// The test name part, used for the `title=` property.
  final String testName;
}

/// Everything the reader learned from one reporter file: the red tests
/// in the order their done events arrived, the file-level problems
/// (an unreadable file, a line that is not a JSON object, a run cut
/// before its end, a done event contradicting the reds), and what the
/// done event said.
class RunReport {
  /// Creates an empty report for one source path.
  RunReport(this.source);

  /// The reporter file this report was read from.
  final String source;

  /// The red tests, in the order their done events arrived.
  final List<RedTest> reds = <RedTest>[];

  /// File-level problems; any one of them turns the verdict red.
  final List<String> problems = <String>[];

  /// How many done events the report carried.
  int doneCount = 0;

  /// What the (last) done event reported as success: true when all
  /// tests passed, false when some failed, and null - including a
  /// success flag that was missing outright - when the engine was
  /// closed before the run completed. A null flag turns the verdict
  /// red: a run that never completed cannot stand as green, even when
  /// its red set happens to match the expected one.
  Object? doneSuccess;
}

/// The judged outcome of one run: green or red, and the three groups
/// the annotations name - unexpected reds, expected names that never
/// turned red, and expected names that did turn red.
class WitnessVerdict {
  /// Creates the verdict from the judged groups.
  WitnessVerdict({
    required this.green,
    required this.redCount,
    required this.expectedCount,
    required this.problems,
    required this.unexpectedReds,
    required this.expectedButPassed,
    required this.expectedAndRed,
  });

  /// Whether the run stands as green: no file-level problem, and the
  /// red set matching the expected set exactly (or being empty when no
  /// expected file exists).
  final bool green;

  /// How many red tests the report carried.
  final int redCount;

  /// How many names the expected file carried (zero when none exists).
  final int expectedCount;

  /// The file-level problems that forced a red verdict.
  final List<String> problems;

  /// Red tests the expected set does not name (all reds when no
  /// expected file exists).
  final List<RedTest> unexpectedReds;

  /// Expected names that did not turn red.
  final List<ExpectedName> expectedButPassed;

  /// Expected names that turned red - the run behaving as expected.
  final List<RedTest> expectedAndRed;
}

class _StartedTest {
  _StartedTest({required this.suitePath, required this.testName});

  final String? suitePath;
  final String testName;
}

/// Reads one reporter file line by line: blank lines are skipped, every
/// other line must be a JSON object or the verdict problem names the
/// parse error. A missing or unreadable file is itself a problem - a
/// verdict that cannot read must not pass.
RunReport _readReport(String path) {
  final report = RunReport(path);
  final file = File(path);
  if (!file.existsSync()) {
    report.problems.add('the reporter file does not exist: $path');
    return report;
  }
  final List<String> lines;
  try {
    lines = file.readAsLinesSync();
  } on FileSystemException catch (e) {
    report.problems.add('the reporter file could not be read: ${e.message}');
    return report;
  }

  final suitePaths = <int, String>{};
  final startedTests = <int, _StartedTest>{};
  final errorMessages = <int, String>{};
  final errorStackTraces = <int, String>{};
  var lineNumber = 0;
  for (final line in lines) {
    lineNumber++;
    if (line.trim().isEmpty) continue;
    final Object? decoded;
    try {
      decoded = jsonDecode(line);
    } on FormatException catch (e) {
      report.problems.add('invalid JSON on line $lineNumber: ${e.message}');
      continue;
    }
    if (decoded is! Map) {
      report.problems.add('line $lineNumber is not a JSON object');
      continue;
    }
    final Object? type = decoded['type'];
    if (type == 'suite') {
      final Object? suite = decoded['suite'];
      if (suite is Map) {
        final int? id = _asInt(suite['id']);
        final Object? pathValue = suite['path'];
        if (id != null && pathValue != null) {
          suitePaths[id] = _relativeSuitePath(pathValue.toString());
        }
      }
    } else if (type == 'testStart') {
      final Object? test = decoded['test'];
      if (test is Map) {
        final int? id = _asInt(test['id']);
        final Object? name = test['name'];
        final int? suiteId = _asInt(test['suiteID']);
        if (id != null && name != null) {
          startedTests[id] = _StartedTest(
            suitePath: suiteId != null ? suitePaths[suiteId] : null,
            testName: name.toString(),
          );
        }
      }
    } else if (type == 'error') {
      final int? id = _asInt(decoded['testID']);
      final Object? error = decoded['error'];
      if (id != null && error != null && !errorMessages.containsKey(id)) {
        errorMessages[id] = error.toString();
        final Object? stackTrace = decoded['stackTrace'];
        if (stackTrace != null) {
          errorStackTraces[id] = stackTrace.toString();
        }
      }
    } else if (type == 'testDone') {
      final int? id = _asInt(decoded['testID']);
      final Object? result = decoded['result'];
      final bool skipped = decoded['skipped'] == true;
      // الحمراءُ نتيجتُها failure أو error وليست متخطّاةً - ولا
      // استثناءَ للاختبارِ المخفيّ هنا: فشلُ تحميلِ ملفٍ فشلٌ
      // يحتسبُ كالحمراءِ سوى.
      if (id != null &&
          (result == 'failure' || result == 'error') &&
          !skipped) {
        final _StartedTest? started = startedTests[id];
        report.reds.add(
          RedTest(
            suitePath: started?.suitePath ?? '<unknown suite>',
            testName: started?.testName ?? 'test id $id',
            message: errorMessages[id] ?? '(no error event)',
            stackTrace: errorStackTraces[id] ?? '',
          ),
        );
      }
    } else if (type == 'done') {
      report.doneCount++;
      report.doneSuccess = decoded['success'];
    }
  }

  // الاتمامُ شرطُ حُكمٍ: تشغيلٌ بلا حدثِ إنهاءٍ قُطعَ قبلَ نهايتِه،
  // وحدثُ إنهاءٍ بلا علمِ نجاحٍ يعني أنّ المحركَ أُغلقَ قبلَ إتمامِ
  // التشغيلِ فيحمرّ الحُكمُ ولو صادفَ أنّ الحمراءَ تساوي المتوقّعَ،
  // وحدثُ إنهاءٍ يناقضُ الحمراءَ يجعلُ التقريرَ غيرَ قابلٍ للثقةِ
  // فيحمرّ الحُكمُ بتسميةِ التناقضِ.
  if (report.doneCount == 0) {
    report.problems.add(
      'no done event in the report - the run was cut before its end',
    );
  } else {
    if (report.doneSuccess is! bool) {
      report.problems.add(
        'the done event carries no success flag (success is null or absent) '
        '- the engine was closed before the run completed',
      );
    } else if (report.doneSuccess == true && report.reds.isNotEmpty) {
      report.problems.add(
        'the done event reports success:true while ${report.reds.length} red '
        'test(s) are recorded - the done event contradicts the reds',
      );
    } else if (report.doneSuccess == false && report.reds.isEmpty) {
      report.problems.add(
        'the done event reports success:false while no red test is recorded '
        '- the done event contradicts the absence of reds',
      );
    }
  }
  return report;
}

/// True when the line carries the leg restriction prefix: an at-sign,
/// a leg name, and a space before the test name. A bare at-sign or a
/// line with no space after it stays a plain line, exactly as the
/// standing lists spelled it.
bool _isLegRestricted(String line) {
  final int space = line.indexOf(' ');
  return line.startsWith('@') && space > 1;
}

/// Resolves one expected-file line against the run's leg: a restricted
/// line counts on its named leg alone and joins no set anywhere else,
/// and a plain line counts on every leg unchanged. Null means the line
/// does not join this run's expected set.
String? _expectedNameForLeg(String line, String? leg) {
  if (!_isLegRestricted(line)) return line;
  if (leg == null) return null;
  final int space = line.indexOf(' ');
  return line.substring(1, space) == leg
      ? line.substring(space + 1).trim()
      : null;
}

/// Reads the expected file: a line that is empty or starts with the
/// comment marker is ignored, every other line is one full test name,
/// and a line prefixed `@<leg> ` counts on that leg alone while every
/// other leg skips it. A missing expected file is a problem of the
/// run, not an empty set, and a restricted line read while the run
/// named no leg is a problem too: an unknown leg must not silently
/// swallow the restrictions.
Set<String> _readExpected(String path, List<String> problems, {String? leg}) {
  final file = File(path);
  if (!file.existsSync()) {
    problems.add('the expected file does not exist: $path');
    return <String>{};
  }
  final names = <String>{};
  final List<String> lines;
  try {
    lines = file.readAsLinesSync();
  } on FileSystemException catch (e) {
    problems.add('the expected file could not be read: ${e.message}');
    return names;
  }
  for (final raw in lines) {
    final line = raw.trim();
    if (line.isEmpty || line.startsWith('#')) continue;
    if (_isLegRestricted(line) && leg == null) {
      problems.add(
        'the expected file restricts a line to one leg but the run named '
        'no leg (pass --leg=<leg>): $line',
      );
      continue;
    }
    final String? name = _expectedNameForLeg(line, leg);
    if (name != null) names.add(name);
  }
  return names;
}

/// Splits one expected line back into its path and title parts.
ExpectedName _parseExpectedName(String line) {
  final int i = line.indexOf(_nameSeparator);
  if (i < 0) {
    return ExpectedName(raw: line, path: 'unknown', testName: line);
  }
  return ExpectedName(
    raw: line,
    path: line.substring(0, i),
    testName: line.substring(i + _nameSeparator.length),
  );
}

/// Judges one report against the expected set (null when no expected
/// file exists): green means no file-level problem and the red set
/// matching the expected set exactly - no extra red, no missing one -
/// or an empty red set when no expected file exists.
WitnessVerdict _judge(RunReport report, Set<String>? expected) {
  final Set<String> redNames = report.reds.map((RedTest r) => r.name).toSet();
  final List<RedTest> unexpectedReds;
  final List<ExpectedName> expectedButPassed;
  final List<RedTest> expectedAndRed;
  if (expected == null) {
    unexpectedReds = List<RedTest>.of(report.reds);
    expectedAndRed = <RedTest>[];
    expectedButPassed = <ExpectedName>[];
  } else {
    unexpectedReds = report.reds
        .where((RedTest r) => !expected.contains(r.name))
        .toList();
    expectedButPassed = expected
        .where((String name) => !redNames.contains(name))
        .map(_parseExpectedName)
        .toList();
    expectedAndRed = report.reds
        .where((RedTest r) => expected.contains(r.name))
        .toList();
  }
  final bool setsMatch = expected == null
      ? report.reds.isEmpty
      : redNames.length == expected.length && redNames.containsAll(expected);
  final bool green = report.problems.isEmpty && setsMatch;
  return WitnessVerdict(
    green: green,
    redCount: report.reds.length,
    expectedCount: expected?.length ?? 0,
    problems: report.problems,
    unexpectedReds: unexpectedReds,
    expectedButPassed: expectedButPassed,
    expectedAndRed: expectedAndRed,
  );
}

/// Prints the plain log lines (every red named with its message, every
/// file-level problem), then the workflow annotations: at most ten in
/// total, the final verdict notice always last, in the order unexpected
/// reds, expected names that passed, expected names that turned red.
void _emit(RunReport report, WitnessVerdict verdict) {
  for (final String problem in verdict.problems) {
    print('witness problem: $problem');
  }
  for (final RedTest red in report.reds) {
    print('red test: ${red.name} :: ${_truncate(red.message)}');
  }
  print(
    'reds: ${verdict.redCount}, expected: ${verdict.expectedCount}, '
    'verdict: ${verdict.green ? 'green' : 'red'}',
  );

  final comments = <String>[];
  for (final String problem in verdict.problems) {
    comments.add('::error::${_escape(_firstLine(_truncate(problem)))}');
  }
  for (final RedTest red in verdict.unexpectedReds) {
    comments.add(
      '::error file=${_sanitizeProperty(red.suitePath)},'
      'title=${_sanitizeProperty(red.testName)}::'
      '${_escape(_redAnnotationBody(red))}',
    );
  }
  for (final ExpectedName name in verdict.expectedButPassed) {
    comments.add(
      '::error file=${_sanitizeProperty(name.path)},'
      'title=${_sanitizeProperty(name.testName)}::'
      'expected red, but it passed',
    );
  }
  for (final RedTest red in verdict.expectedAndRed) {
    comments.add(
      '::notice file=${_sanitizeProperty(red.suitePath)},'
      'title=${_sanitizeProperty(red.testName)}::'
      '${_escape(_redAnnotationBody(red))}',
    );
  }
  if (comments.length > _maxComments - 1) {
    comments.removeRange(_maxComments - 1, comments.length);
  }
  comments.add(
    '::notice title=witness::${verdict.redCount} red, '
    '${verdict.expectedCount} expected, '
    'verdict ${verdict.green ? 'green' : 'red'}',
  );
  for (final String comment in comments) {
    print(comment);
  }
}

/// True when the path is absolute on either the POSIX or the Windows
/// spelling.
bool _isAbsolute(String path) =>
    path.startsWith('/') ||
    path.startsWith('\\') ||
    RegExp(r'^[A-Za-z]:[\\/]').hasMatch(path);

/// Makes a suite path relative to the package root when it was carried
/// absolute; a path outside the current directory stays whole, so
/// nothing is silently renamed. Separators are normalized to the
/// forward slash either way, so a red name matches the expected file's
/// spelling regardless of the platform's own separator - on the
/// workflow's Linux runners this changes nothing at all.
String _relativeSuitePath(String path) {
  final String normalized = path.replaceAll('\\', '/');
  if (!_isAbsolute(path)) return normalized;
  final String root = Directory.current.path.replaceAll('\\', '/');
  final String prefix = root.endsWith('/') ? root : '$root/';
  if (normalized.startsWith(prefix)) return normalized.substring(prefix.length);
  return normalized;
}

int? _asInt(Object? value) => value is int ? value : null;

String _truncate(String text) => text.length <= _maxMessageLength
    ? text
    : text.substring(0, _maxMessageLength);

String _firstLine(String text) {
  final int i = text.indexOf('\n');
  return i < 0 ? text : text.substring(0, i);
}

/// The first stack frame belonging to the red test's own suite file:
/// a `#`-prefixed frame line whose location names the suite path. The
/// first frame overall often lives in the matcher or the framework, so
/// belonging is the filter - and a trace with no frame in the suite
/// file contributes nothing rather than a frame that points elsewhere.
String? _suiteFrame(RedTest red) {
  for (final String rawLine in red.stackTrace.split('\n')) {
    final String line = rawLine.trim();
    if (!line.startsWith('#')) continue;
    if (line.replaceAll('\\', '/').contains(red.suitePath)) return line;
  }
  return null;
}

/// The annotation body for one red: the message kept whole up to the
/// annotation ceiling - newlines included, so a matcher failure reads
/// with its Expected, Actual, and Which lines instead of its first
/// line only - followed by the stack frame that belongs to the test
/// file when the trace carries one.
String _redAnnotationBody(RedTest red) {
  final String message = red.message.length <= _annotationMessageLength
      ? red.message
      : red.message.substring(0, _annotationMessageLength);
  final String? frame = _suiteFrame(red);
  return frame == null ? message : '$message\nframe: $frame';
}

/// Escapes an annotation body: a percent sign and a newline are the two
/// characters the workflow command syntax reserves.
String _escape(String body) =>
    body.replaceAll('%', '%25').replaceAll('\n', '%0A');

/// Strips the two characters an annotation property value may not carry,
/// so a test name or a path full of colons and commas stays a valid
/// property.
String _sanitizeProperty(String value) =>
    value.replaceAll(':', '').replaceAll(',', '');

/// Builds one synthetic reporter file body out of the events the real
/// runner emits: a suite, a test that passes or fails, the done event.
/// A [doneSuccess] of null writes a done event with no success flag -
/// what the runner emits when the engine is closed before the run
/// completes. [stackTrace] rides the error event the way the real one
/// carries a failure's trace.
String _ndjson({
  required String suitePath,
  required String testName,
  required bool passes,
  bool emitDone = true,
  bool? doneSuccess = true,
  String errorMessage = 'synthetic failure message',
  String stackTrace = '',
}) {
  final events = <Map<String, Object?>>[
    <String, Object?>{
      'type': 'start',
      'protocolVersion': '0.1.1',
      'runnerVersion': 'selftest',
      'pid': 1,
    },
    <String, Object?>{
      'type': 'suite',
      'suite': <String, Object?>{'id': 1, 'platform': 'vm', 'path': suitePath},
    },
    <String, Object?>{
      'type': 'testStart',
      'test': <String, Object?>{
        'id': 2,
        'name': testName,
        'suiteID': 1,
        'groupIDs': <int>[],
      },
    },
    if (!passes)
      <String, Object?>{
        'type': 'error',
        'testID': 2,
        'error': errorMessage,
        'stackTrace': stackTrace,
        'isFailure': true,
      },
    <String, Object?>{
      'type': 'testDone',
      'testID': 2,
      'result': passes ? 'success' : 'failure',
      'skipped': false,
      'hidden': false,
    },
    if (emitDone) <String, Object?>{'type': 'done', 'success': doneSuccess},
  ];
  return events.map(jsonEncode).join('\n');
}

/// Reports one selftest case and its verdict, and returns whether the
/// verdict matched the expectation.
bool _selftestCase(
  int number,
  String name,
  bool verdict,
  bool expected, {
  String detail = '',
}) {
  final bool ok = verdict == expected;
  print(
    'case $number $name: ${ok ? 'ok' : 'FAILED'} '
    '(verdict ${verdict ? 'green' : 'red'}, expected ${expected ? 'green' : 'red'})',
  );
  if (detail.isNotEmpty) print('  $detail');
  return ok;
}

/// The selftest: thirteen synthetic runs judged by the same reader and
/// judge the real verdict uses, covering a clean green, the exact
/// expected red whose annotation must carry the multi-line message and
/// the suite-owned stack frame, the bare red, the mismatch in both
/// directions, the cut run, the contradicting done event, the missing
/// file, a matching expected red under a done event whose success flag
/// is missing, and the leg-restricted expected lines: respected on
/// their own leg, ignored on the other leg, an unexpected red when the
/// restricted name turns red there, a prefix-free list judging the
/// same on both legs, and a restricted line read while the run named
/// no leg - a named problem that reddens the verdict.
bool _selftest() {
  final Directory dir = Directory.systemTemp.createTempSync(
    'witness-check-selftest-',
  );
  var allOk = true;
  try {
    String write(String name, String body) {
      final File file = File('${dir.path}${Platform.pathSeparator}$name');
      file.writeAsStringSync(body);
      return file.path;
    }

    // 1) تشغيلٌ نظيرٌ أخضرُ بلا ملفٍ متوقّعٍ - أخضر.
    final String cleanPath = write(
      'case1.ndjson',
      _ndjson(
        suitePath: 'test/example_test.dart',
        testName: 'example passes',
        passes: true,
      ),
    );
    final WitnessVerdict clean = _judge(_readReport(cleanPath), null);
    allOk &= _selftestCase(
      1,
      'a clean run without an expected file',
      clean.green,
      true,
    );

    // 2) حمراءٌ واحدةٌ يسمّيها المتوقّعُ بالضبط - أخضر. ورسالتها
    //    متعددةُ الأسطرِ وتتبعُها يحملُ إطارَ المُطابِقِ أولاً ثم
    //    إطارَ ملفِ الاختبارِ - فيثبتُ الحالُ أنّ تعليقَ الحمراءِ
    //    يحملُ الرسالةَ كاملةً بأسطرِها الجديدةِ مُهربةً بـ%0A والإطارَ
    //    الذي يخصُّ ملفَ الاختبارِ لا الإطارَ الأول.
    final String matchedPath = write(
      'case2.ndjson',
      _ndjson(
        suitePath: 'test/example_test.dart',
        testName: 'example fails',
        passes: false,
        doneSuccess: false,
        errorMessage: 'Expected: <403>\n  Actual: <429>\n  Which: the status',
        stackTrace:
            '#0      matcher (package:matcher/inside.dart:9:1)\n'
            '#1      main.<anonymous closure> '
            '(file:///runner/pkg/test/example_test.dart:57:11)',
      ),
    );
    final RunReport matchedReport = _readReport(matchedPath);
    final WitnessVerdict matched = _judge(matchedReport, <String>{
      'test/example_test.dart | example fails',
    });
    final RedTest matchedRed = matched.expectedAndRed.single;
    final String matchedBody = _redAnnotationBody(matchedRed);
    final String matchedEscaped = _escape(matchedBody);
    final String? matchedFrame = _suiteFrame(matchedRed);
    final bool multilineProof =
        matchedBody.contains('\n') &&
        matchedEscaped.contains('Expected: <403>%0A') &&
        matchedEscaped.contains('%0A') &&
        matchedEscaped.contains('Actual: <429>') &&
        matchedEscaped.contains('Which: the status') &&
        matchedFrame != null &&
        matchedFrame.contains('test/example_test.dart') &&
        !matchedFrame.contains('matcher');
    allOk &= _selftestCase(
      2,
      'one red exactly as expected, its annotation carrying the '
      'multi-line message and the suite frame',
      matched.green,
      true,
      detail:
          'multiline+frame proof: $multilineProof, frame: ${matchedFrame ?? '-'}',
    );
    if (!multilineProof) allOk = false;

    // 3) حمراءٌ بلا ملفٍ متوقّعٍ - أحمر.
    final WitnessVerdict bare = _judge(_readReport(matchedPath), null);
    allOk &= _selftestCase(
      3,
      'a red without an expected file',
      bare.green,
      false,
    );

    // 4) حمراءٌ واحدةٌ والمتوقّعُ يسمّي غيرَها - أحمرٌ بالسببينِ معًا.
    final WitnessVerdict mismatched = _judge(_readReport(matchedPath), <String>{
      'test/example_test.dart | a different test',
    });
    final bool namedBoth =
        mismatched.unexpectedReds.any(
          (RedTest r) => r.testName == 'example fails',
        ) &&
        mismatched.expectedButPassed.any(
          (ExpectedName e) => e.testName == 'a different test',
        );
    allOk &= _selftestCase(
      4,
      'one red while the expected file names another',
      mismatched.green,
      false,
      detail:
          'unexpected red named: ${mismatched.unexpectedReds.isNotEmpty}, '
          'expected-not-red named: ${mismatched.expectedButPassed.isNotEmpty} '
          '(both required: $namedBoth)',
    );
    if (!namedBoth) allOk = false;

    // 5) تقريرٌ بلا حدثِ إنهاءٍ - أحمر.
    final String cutPath = write(
      'case5.ndjson',
      _ndjson(
        suitePath: 'test/example_test.dart',
        testName: 'example passes',
        passes: true,
        emitDone: false,
      ),
    );
    final WitnessVerdict cut = _judge(_readReport(cutPath), null);
    allOk &= _selftestCase(
      5,
      'a report without a done event',
      cut.green,
      false,
    );

    // 6) حدثُ إنهاءٍ يعلنُ النجاحَ معَ حمراءٍ - أحمر.
    final String contradictingPath = write(
      'case6.ndjson',
      _ndjson(
        suitePath: 'test/example_test.dart',
        testName: 'example fails',
        passes: false,
        doneSuccess: true,
      ),
    );
    final WitnessVerdict contradicting = _judge(
      _readReport(contradictingPath),
      <String>{'test/example_test.dart | example fails'},
    );
    allOk &= _selftestCase(
      6,
      'a done event claiming success with a red recorded',
      contradicting.green,
      false,
    );

    // 7) مسارُ ملفٍ غيرِ موجودٍ - أحمر.
    final WitnessVerdict missing = _judge(
      _readReport('${dir.path}${Platform.pathSeparator}never-created.ndjson'),
      null,
    );
    allOk &= _selftestCase(7, 'a missing reporter file', missing.green, false);

    // 8) تشغيلٌ سليمٌ بِالحمراءِ المتوقّعةِ بالضبطِ لكنّ حدثَ إنهائِه
    //    بلا علمِ نجاحٍ - أحمر: المحركُ أُغلقَ قبلَ إتمامِ التشغيلِ.
    final String closedPath = write(
      'case8.ndjson',
      _ndjson(
        suitePath: 'test/example_test.dart',
        testName: 'example fails',
        passes: false,
        doneSuccess: null,
      ),
    );
    final WitnessVerdict closed = _judge(_readReport(closedPath), <String>{
      'test/example_test.dart | example fails',
    });
    final bool namedCut = closed.problems.any(
      (String problem) =>
          problem.contains('the engine was closed before the run completed'),
    );
    allOk &= _selftestCase(
      8,
      'a matching expected red under a done event with no success flag',
      closed.green,
      false,
      detail: 'cut-run problem named: $namedCut',
    );
    if (!namedCut) allOk = false;

    // 9) سطرٌ مقيَّدٌ برجلٍ يُحترَمُ على رجلِه: القائمةُ تسمّي الحمراءَ
    //    على الرجلِ المسمَّى وحده فيكونُ الحكمُ أخضرَ عليها، بلا مشكلةٍ
    //    مسمّاةٍ وباسمٍ واحدٍ في المجموعة.
    const String restrictedLine =
        '@stable test/channel_lab_test.dart | the channel scene refuses';
    final String restrictedExpectedPath = write(
      'case9-expected.txt',
      '$restrictedLine\n',
    );
    final String restrictedRedPath = write(
      'case9.ndjson',
      _ndjson(
        suitePath: 'test/channel_lab_test.dart',
        testName: 'the channel scene refuses',
        passes: false,
        doneSuccess: false,
      ),
    );
    final List<String> problems9 = <String>[];
    final Set<String> stableSet = _readExpected(
      restrictedExpectedPath,
      problems9,
      leg: 'stable',
    );
    final WitnessVerdict onItsLeg = _judge(
      _readReport(restrictedRedPath),
      stableSet,
    );
    allOk &= _selftestCase(
      9,
      'a leg-restricted line is the expected red on its own leg',
      onItsLeg.green,
      true,
      detail:
          'problems: ${problems9.length}, expected names: ${stableSet.length}',
    );
    if (problems9.isNotEmpty || stableSet.length != 1) allOk = false;

    // 10) السطرُ المقيَّدُ يُتجاهَلُ على الرجلِ الآخر: قائمةُ الرجلِ
    //     الآخرِ لا تحويه، فتشغيلٌ نظيرٌ بلا تلك الحمراءَ أخضرٌ بلا
    //     «متوقّعٌ ولم يحمرّ» ولا مشكلةٍ مسمّاة.
    final List<String> problems10 = <String>[];
    final Set<String> floorSet = _readExpected(
      restrictedExpectedPath,
      problems10,
      leg: '3.8.0',
    );
    final WitnessVerdict ignoredElsewhere = _judge(
      _readReport(cleanPath),
      floorSet,
    );
    allOk &= _selftestCase(
      10,
      'a leg-restricted line is ignored on the other leg',
      ignoredElsewhere.green,
      true,
      detail: 'expected names on the other leg: ${floorSet.length}',
    );
    if (floorSet.isNotEmpty || problems10.isNotEmpty) allOk = false;

    // 11) الاسمُ المقيَّدُ أحمرُ على الرجلِ الآخر = أحمرٌ غيرُ متوقَّع:
    //     القائمةُ هناك لا تحويه فيحمرّ الحكمُ وتُسمّى الحمراءُ بالاسم.
    final WitnessVerdict unexpectedElsewhere = _judge(
      _readReport(restrictedRedPath),
      floorSet,
    );
    final bool namedUnexpected = unexpectedElsewhere.unexpectedReds.any(
      (RedTest r) => r.testName == 'the channel scene refuses',
    );
    allOk &= _selftestCase(
      11,
      'a restricted name red on the other leg is an unexpected red',
      unexpectedElsewhere.green,
      false,
      detail: 'unexpected red named: $namedUnexpected',
    );
    if (!namedUnexpected) allOk = false;

    // 12) قائمةٌ قديمةٌ بلا بادئةٍ تعطي الحكمَ نفسَه على الرجلين: السطرُ
    //     العالميُّ يدخل المجموعتينِ معاً فالحمراءُ المتوقّعَةُ متوقّعَةٌ
    //     على الرجلينِ معاً — سلوكُ القوائمِ القائمةِ بلا تغيير.
    final String globalExpectedPath = write(
      'case12-expected.txt',
      'test/example_test.dart | example fails\n',
    );
    final List<String> problemsStable = <String>[];
    final List<String> problemsFloor = <String>[];
    final Set<String> globalStable = _readExpected(
      globalExpectedPath,
      problemsStable,
      leg: 'stable',
    );
    final Set<String> globalFloor = _readExpected(
      globalExpectedPath,
      problemsFloor,
      leg: '3.8.0',
    );
    final WitnessVerdict globalOnStable = _judge(
      _readReport(matchedPath),
      globalStable,
    );
    final WitnessVerdict globalOnFloor = _judge(
      _readReport(matchedPath),
      globalFloor,
    );
    final bool sameGreen =
        globalOnStable.green &&
        globalOnFloor.green &&
        globalStable.length == 1 &&
        globalFloor.length == 1 &&
        problemsStable.isEmpty &&
        problemsFloor.isEmpty;
    allOk &= _selftestCase(
      12,
      'a prefix-free list judges the same on both legs',
      sameGreen,
      true,
      detail:
          'stable green: ${globalOnStable.green}, '
          'floor green: ${globalOnFloor.green}',
    );
    if (!sameGreen) allOk = false;

    // 13) السطرُ المقيَّدُ بلا رجلٍ (‏--leg غائبة) مشكلةٌ مسمّاةٌ
    //     تُحمرُّ الحكمَ لا تجاهلٌ صامتٌ للقيد: القارئُ نفسُهُ الذي
    //     يستعملُهُ الحكمُ الحقيقيُّ (_readExpected بلا رجلٍ، ثم
    //     مشكلاتُها على التقرير كما يجمعُها main) يسمّي المشكلةَ
    //     ويُرجعُ مجموعةً فارغةً، والمشكلةُ على تقريرٍ نظيرٍ تجعلَ
    //     الحكمَ أحمرَ.
    final List<String> problems13 = <String>[];
    final Set<String> noLegSet = _readExpected(
      restrictedExpectedPath,
      problems13,
    );
    final RunReport noLegReport = _readReport(cleanPath);
    noLegReport.problems.addAll(problems13);
    final WitnessVerdict noLegVerdict = _judge(noLegReport, noLegSet);
    final bool namedRestriction = problems13.any(
      (String problem) => problem.contains('the run named no leg'),
    );
    allOk &= _selftestCase(
      13,
      'a leg-restricted line with no named leg is a named problem that '
      'reddens the verdict',
      noLegVerdict.green,
      false,
      detail:
          'problem named: $namedRestriction, '
          'expected names: ${noLegSet.length}',
    );
    if (!namedRestriction || noLegSet.isNotEmpty) allOk = false;
  } finally {
    try {
      dir.deleteSync(recursive: true);
    } on FileSystemException {
      // بقايا النظام المؤقت مقصودة إن فشل الحذف - لا يفسد الحكم
    }
  }
  return allOk;
}

void main(List<String> arguments) {
  if (arguments.length == 1 && arguments.first == '--selftest') {
    exit(_selftest() ? 0 : 1);
  }
  // الرجلُ وسيطٌ مسمَّى صريحٌ لا استيفاءٌ في النص: سيرُ الشاهدِ يمرّرُ
  // رجلَ المصفوفةِ عبرَ متغيرِ البيئةِ فيقرأه الحكمُ من هنا، وغيابُه
  // مع قائمةٍ فيها سطرٌ مقيَّدٌ مشكلةٌ مسمّاةٌ لا تجاهلٌ صامت.
  String? leg;
  final positional = <String>[];
  for (final String argument in arguments) {
    if (argument.startsWith('--leg=')) {
      leg = argument.substring('--leg='.length);
    } else {
      positional.add(argument);
    }
  }
  if (leg != null && leg.isEmpty) leg = null;
  if (positional.isEmpty || positional.length > 2) {
    stderr.writeln(
      'usage: dart run .github/witness/witness_check.dart <reporter-file> '
      '[expected-file] [--leg=<leg>]',
    );
    stderr.writeln(
      '       dart run .github/witness/witness_check.dart --selftest',
    );
    exit(1);
  }
  final RunReport report = _readReport(positional.first);
  Set<String>? expected;
  if (positional.length == 2) {
    final problems = <String>[];
    expected = _readExpected(positional[1], problems, leg: leg);
    report.problems.addAll(problems);
  }
  final WitnessVerdict verdict = _judge(report, expected);
  _emit(report, verdict);
  exit(verdict.green ? 0 : 1);
}
