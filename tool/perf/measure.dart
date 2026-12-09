// ABBA driver for the performance harness.
//
// Pairs two compiled AOT hosts (the driver never compiles anything) and
// alternates them in an ABBA order per round - AB, BA, BA, AB, ... - so
// slow drift over time lands on both sides equally. Every (round, side)
// gets a fresh server process and, per size kind, one client run with the
// warmup requests excluded from the measured sample. Per-round ratios
// (B/A) for p50 and p99 are stored raw in summary.json; verdicts are
// analyze.dart's job, and no number here can fail the run.
//
// usage: dart run tool/perf/measure.dart --client-exe PATH --a-exe PATH
//   --a-header NAME --a-label LABEL --b-exe PATH --b-header NAME
//   --b-label LABEL --out-dir DIR [--rounds N] [--warmup N]
//   [--requests N] [--kinds hdr512,hdr16k]
//
// The run fails only on instrument trouble: an argument the driver
// cannot act on, a host that never announces its port, a client that
// exits nonzero or sees a non-200 answer, or a sample file that lost
// requests. The exit code never depends on any latency value.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'client.dart' show kindTargets;

const int minRounds = 20;
const int defaultRounds = 24;
const int defaultWarmup = 300;
const int defaultRequests = 3000;
const String defaultKinds = 'hdr512,hdr16k';
const Duration hostStartTimeout = Duration(seconds: 30);
const Duration clientRunTimeout = Duration(minutes: 4);
const Duration stopGrace = Duration(seconds: 5);
const Duration settleBetweenServers = Duration(milliseconds: 200);

const String usage =
    'usage: dart run tool/perf/measure.dart '
    '--client-exe PATH --a-exe PATH --a-header NAME --a-label LABEL '
    '--b-exe PATH --b-header NAME --b-label LABEL --out-dir DIR '
    '[--rounds N] [--warmup N] [--requests N] [--kinds K1,K2]';

Never fail(String message) {
  stderr.writeln('measure: $message');
  exit(3);
}

Map<String, String> parseArgs(List<String> raw) {
  final parsed = <String, String>{};
  for (var i = 0; i < raw.length; i++) {
    final flag = raw[i];
    if (!flag.startsWith('--') || i + 1 >= raw.length) {
      fail('$usage\nunparseable argument "$flag"');
    }
    parsed[flag.substring(2)] = raw[++i];
  }
  return parsed;
}

// Where the two processes may overlap each other they get disjoint core
// sets; where the runner is too small or lacks the tool, nobody is
// pinned. The driver runs on its own, its jitter shared by both sides.
Future<({String? server, String? client})> detectPins() async {
  if (!Platform.isLinux) return (server: null, client: null);
  final probe = await Process.run('nproc', const []);
  final cpus = int.tryParse((probe.stdout as String).trim());
  if (cpus == null || cpus < 4) return (server: null, client: null);
  return (server: '0,1', client: '2,3');
}

List<String> pinnedCommand(String? pin, String exe, List<String> args) =>
    pin == null ? [exe, ...args] : ['taskset', '-c', pin, exe, ...args];

String safeName(String raw) => raw.replaceAll(RegExp(r'[^A-Za-z0-9._-]'), '_');

Future<IOSink> openLog(String outDirPath) async {
  final file = File('$outDirPath/run.log');
  await file.parent.create(recursive: true);
  final sink = file.openWrite(mode: FileMode.append);
  sink.writeln('--- ${DateTime.now().toUtc().toIso8601String()} ---');
  await sink.flush();
  return sink;
}

Future<void> logLine(IOSink sink, String message) async {
  final stamped = '${DateTime.now().toUtc().toIso8601String()} $message';
  stdout.writeln(stamped);
  sink.writeln(stamped);
  await sink.flush();
}

Future<(Process, int)> startHost({
  required String exe,
  required String? pin,
}) async {
  final command = pinnedCommand(pin, exe, const []);
  final process = await Process.start(command.first, command.sublist(1));
  try {
    final line = await process.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .first
        .timeout(hostStartTimeout);
    final fields = line.split(' ');
    if (fields.length < 2 || fields.first != 'PORT') {
      process.kill(ProcessSignal.sigkill);
      fail('host printed an unexpected first line: "$line"');
    }
    final port = int.tryParse(fields[1]);
    if (port == null) {
      process.kill(ProcessSignal.sigkill);
      fail('host announced an unparsable port: "$line"');
    }
    return (process, port);
  } on TimeoutException {
    process.kill(ProcessSignal.sigkill);
    fail('host did not announce a port within ${hostStartTimeout.inSeconds}s');
  } on StateError {
    fail('host closed stdout before announcing a port');
  }
}

Future<void> stopHost(Process process) async {
  process.kill(ProcessSignal.sigterm);
  try {
    await process.exitCode.timeout(stopGrace);
  } on TimeoutException {
    process.kill(ProcessSignal.sigkill);
    await process.exitCode;
  }
}

Future<String> runClient({
  required String exe,
  required String? pin,
  required int port,
  required String tokenHeader,
  required String kind,
  required int warmup,
  required int requests,
  required String outPath,
}) async {
  final command = pinnedCommand(pin, exe, [
    '$port',
    tokenHeader,
    kind,
    '$warmup',
    '$requests',
    outPath,
  ]);
  final process = await Process.start(command.first, command.sublist(1));
  final captured = Future.wait<String>([
    process.stdout.transform(utf8.decoder).join(),
    process.stderr.transform(utf8.decoder).join(),
  ]);
  final exitCode = await process.exitCode.timeout(
    clientRunTimeout,
    onTimeout: () {
      process.kill(ProcessSignal.sigkill);
      return -9;
    },
  );
  final outputs = await captured;
  if (exitCode == -9) {
    fail('client timed out after ${clientRunTimeout.inMinutes} minutes');
  }
  if (exitCode != 0) {
    fail('client exited with code $exitCode\n${outputs[1]}');
  }
  return outputs[0];
}

int percentile(List<int> sortedAscending, double fraction) =>
    sortedAscending[min(
      sortedAscending.length - 1,
      (sortedAscending.length * fraction).floor(),
    )];

Future<void> main(List<String> rawArgs) async {
  final args = parseArgs(rawArgs);
  String required(String key) {
    final value = args[key];
    if (value == null) fail('missing --$key\n$usage');
    return value;
  }

  int number(String key, int fallback) {
    final raw = args[key];
    if (raw == null) return fallback;
    final value = int.tryParse(raw);
    if (value == null || value < 1) {
      fail('--$key must be a positive integer, got "$raw"');
    }
    return value;
  }

  final clientExe = required('client-exe');
  final aExe = required('a-exe');
  final aHeader = required('a-header');
  final aLabel = required('a-label');
  final bExe = required('b-exe');
  final bHeader = required('b-header');
  final bLabel = required('b-label');
  final outDir = Directory(required('out-dir'));
  final rounds = number('rounds', defaultRounds);
  final warmup = number('warmup', defaultWarmup);
  final requests = number('requests', defaultRequests);
  if (rounds < minRounds) {
    fail(
      'rounds must stay at or above $minRounds for the ABBA pairing to '
      'mean anything (got $rounds)',
    );
  }
  final kinds = (args['kinds'] ?? defaultKinds)
      .split(',')
      .map((kind) => kind.trim())
      .toList();
  if (kinds.isEmpty) fail('--kinds must name at least one size kind');
  for (final kind in kinds) {
    if (!kindTargets.containsKey(kind)) {
      fail(
        'unknown size kind "$kind" - expected one of '
        '${kindTargets.keys.join(', ')}',
      );
    }
  }
  for (final label in [aLabel, bLabel]) {
    if (label != safeName(label)) {
      fail('label "$label" must stay filename-safe on its own');
    }
  }
  for (final exe in [clientExe, aExe, bExe]) {
    if (!File(exe).existsSync()) fail('executable missing: $exe');
  }
  await outDir.create(recursive: true);
  final samplesDir = Directory('${outDir.path}/samples');
  await samplesDir.create(recursive: true);
  final sink = await openLog(outDir.path);
  final startedAt = DateTime.now().toUtc().toIso8601String();

  final pins = await detectPins();
  await logLine(
    sink,
    'START a=$aLabel($aHeader) b=$bLabel($bHeader) rounds=$rounds '
    'warmup=$warmup requests=$requests kinds=${kinds.join(',')} '
    'pins=${pins.server}/${pins.client}',
  );

  final roundValues = <String, Map<String, (int, int)>>{
    for (final kind in kinds) kind: <String, (int, int)>{},
  };
  final ratioLists = <String, Map<String, List<double>>>{
    for (final kind in kinds)
      kind: <String, List<double>>{'p50': <double>[], 'p99': <double>[]},
  };
  final rows = <Map<String, Object>>[];

  for (var round = 0; round < rounds; round++) {
    // ABBA: rounds 0 and 3 run A first, rounds 1 and 2 run B first, so
    // first-in-round and last-in-round positions balance across sides.
    final order = (round % 4 == 0 || round % 4 == 3) ? ['a', 'b'] : ['b', 'a'];
    for (final side in order) {
      final exe = side == 'a' ? aExe : bExe;
      final header = side == 'a' ? aHeader : bHeader;
      final label = side == 'a' ? aLabel : bLabel;
      final (host, port) = await startHost(exe: exe, pin: pins.server);
      try {
        for (final kind in kinds) {
          final samplePath =
              '${samplesDir.path}/r${round.toString().padLeft(2, '0')}'
              '-$side-${safeName(label)}-$kind.txt';
          final clientOutput = await runClient(
            exe: clientExe,
            pin: pins.client,
            port: port,
            tokenHeader: header,
            kind: kind,
            warmup: warmup,
            requests: requests,
            outPath: samplePath,
          );
          final statusMatch = RegExp(
            r'statuses=\{([^}]*)\}',
          ).firstMatch(clientOutput);
          if (statusMatch == null) {
            fail('client output carries no status line: "$clientOutput"');
          }
          final statusCounts = <String, int>{};
          for (final pair in statusMatch.group(1)!.split(', ')) {
            final parts = pair.split(': ');
            statusCounts[parts.first] = int.parse(parts.last);
          }
          final nonOk = statusCounts.keys
              .where((status) => status != '200')
              .toList();
          if (nonOk.isNotEmpty) {
            fail(
              'client saw non-200 answers on $kind round $round side $side: '
              '$statusCounts - the harness is miswired, not slow',
            );
          }
          final samples = File(
            samplePath,
          ).readAsLinesSync().map((line) => int.parse(line)).toList();
          if (samples.length != requests) {
            fail(
              'client wrote ${samples.length} samples, expected $requests '
              '($samplePath)',
            );
          }
          final sorted = [...samples]..sort();
          final p50 = percentile(sorted, 0.5);
          final p99 = percentile(sorted, 0.99);
          roundValues[kind]![side] = (p50, p99);
          rows.add(<String, Object>{
            'round': round,
            'order': order.join(''),
            'side': side,
            'label': label,
            'kind': kind,
            'n': samples.length,
            'p50_us': p50,
            'p99_us': p99,
            'mean_us': samples.reduce((x, y) => x + y) / samples.length,
            'statuses': statusCounts,
          });
          await logLine(
            sink,
            'round=$round order=${order.join('')} side=$side($label) '
            'kind=$kind n=${samples.length} p50=$p50 p99=$p99 '
            'statuses=$statusCounts',
          );
        }
      } finally {
        await stopHost(host);
      }
      await Future<void>.delayed(settleBetweenServers);
    }
    for (final kind in kinds) {
      final aValues = roundValues[kind]!['a'];
      final bValues = roundValues[kind]!['b'];
      if (aValues == null || bValues == null) {
        fail('round $round missed a side for $kind - ABBA pairing broken');
      }
      if (aValues.$1 <= 0 || aValues.$2 <= 0) {
        fail(
          'baseline percentile is zero for $kind in round $round - '
          'a ratio cannot be formed from it',
        );
      }
      ratioLists[kind]!['p50']!.add(bValues.$1 / aValues.$1);
      ratioLists[kind]!['p99']!.add(bValues.$2 / aValues.$2);
    }
  }

  final summary = <String, Object>{
    'schema': 'perf-abba-summary/1',
    'a': {'label': aLabel, 'token_header': aHeader, 'exe': aExe},
    'b': {'label': bLabel, 'token_header': bHeader, 'exe': bExe},
    'rounds': rounds,
    'warmup': warmup,
    'requests': requests,
    'kinds': kinds,
    'target_bytes': {for (final kind in kinds) kind: kindTargets[kind]},
    'pinning': {'server': pins.server, 'client': pins.client},
    'started_at': startedAt,
    'finished_at': DateTime.now().toUtc().toIso8601String(),
    'rows': rows,
    'ratios': ratioLists,
  };
  final summaryPath = '${outDir.path}/summary.json';
  await File(summaryPath).writeAsString('${jsonEncode(summary)}\n');
  await logLine(sink, 'DONE summary=$summaryPath');
  await sink.close();
  stdout.writeln('measure: done -> $summaryPath');
}
