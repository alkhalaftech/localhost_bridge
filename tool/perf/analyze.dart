// Report-only analysis for the performance harness: reads the summary a
// measure run wrote and, per size kind, reduces the per-round p50 and
// p99 ratios (B/A) to a geometric mean with a 95% percentile bootstrap
// interval over rounds. The paired per-round ratios already cancel the
// round-to-round drift the ABBA order balanced; the interval says how
// much sampling noise is left.
//
// The analysis never turns a ratio into an exit code: the numbers are
// printed for people, the run stays green, and a broken summary file is
// the only thing that can fail it.
//
// usage: dart run tool/perf/analyze.dart <out-dir>
import 'dart:convert';
import 'dart:io';
import 'dart:math';

const int bootstrapResamples = 10000;
const int bootstrapSeed = 2026;
const double ciLowQuantile = 0.025;
const double ciHighQuantile = 0.975;

const String usage = 'usage: dart run tool/perf/analyze.dart <out-dir>';

Never fail(String message) {
  stderr.writeln('analyze: $message');
  exit(3);
}

double geometricMean(List<double> values) =>
    exp(values.map(log).reduce((sum, value) => sum + value) / values.length);

// Percentile bootstrap: resample the rounds with replacement, aggregate
// each resample the same way as the point estimate, and read the
// interval off the 2.5% and 97.5% percentiles of the resampled means.
// The fixed seed keeps a given summary reproducible across reruns.
List<double> bootstrapInterval(List<double> ratios, Random random) {
  final count = ratios.length;
  final resamples = <double>[
    for (var i = 0; i < bootstrapResamples; i++)
      geometricMean(
        List<double>.generate(count, (_) => ratios[random.nextInt(count)]),
      ),
  ]..sort();
  final low = resamples[(bootstrapResamples * ciLowQuantile).floor()];
  final high = resamples[(bootstrapResamples * ciHighQuantile).ceil() - 1];
  return [low, high];
}

String fixed(double value) => value.toStringAsFixed(3);

void notice(String title, String message) {
  stdout.writeln('::notice title=$title::$message');
}

Future<void> main(List<String> args) async {
  if (args.length != 1) fail(usage);
  final outDir = Directory(args.single);
  final summaryFile = File('${outDir.path}/summary.json');
  if (!summaryFile.existsSync()) fail('no summary at ${summaryFile.path}');
  final summary =
      jsonDecode(summaryFile.readAsStringSync()) as Map<String, dynamic>;
  final aLabel = (summary['a'] as Map<String, dynamic>)['label'] as String;
  final bLabel = (summary['b'] as Map<String, dynamic>)['label'] as String;
  final ratios = summary['ratios'] as Map<String, dynamic>;
  if (ratios.isEmpty) fail('the summary carries no ratio lists');

  final lines = <String>[
    'paired ratios, $bLabel over $aLabel: geometric mean of per-round '
        'ratios with a 95% percentile bootstrap interval '
        '($bootstrapResamples resamples, seed $bootstrapSeed)',
  ];
  for (final entry in ratios.entries) {
    final kind = entry.key;
    final pair = entry.value as Map<String, dynamic>;
    final p50 = (pair['p50'] as List).cast<double>();
    final p99 = (pair['p99'] as List).cast<double>();
    if (p50.length < 2 || p99.length < 2) {
      fail('kind $kind carries fewer than two rounds - no interval exists');
    }
    final random = Random(bootstrapSeed);
    final p50Interval = bootstrapInterval(p50, random);
    final p99Interval = bootstrapInterval(p99, random);
    final message =
        '$kind: p50 ratio ${fixed(geometricMean(p50))} '
        '95%CI[${fixed(p50Interval[0])}-${fixed(p50Interval[1])}] | '
        'p99 ratio ${fixed(geometricMean(p99))} '
        '95%CI[${fixed(p99Interval[0])}-${fixed(p99Interval[1])}] | '
        'rounds=${p50.length}';
    lines.add(message);
    lines.add('$kind raw p50 ratios: ${p50.map(fixed).join(', ')}');
    lines.add('$kind raw p99 ratios: ${p99.map(fixed).join(', ')}');
    notice('perf $bLabel over $aLabel $kind', message);
  }
  final analysisFile = File('${outDir.path}/analysis.txt');
  await analysisFile.writeAsString('${lines.join('\n')}\n');
  stdout.writeln('analyze: wrote ${analysisFile.path}');
}
