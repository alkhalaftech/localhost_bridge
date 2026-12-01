// Keep-alive raw-socket latency client for the performance harness.
//
// One TCP connection, one in-flight request at a time. A sample covers
// the write through the full-response parse; warmup requests are sent
// and parsed like the rest, only left out of the sample file.
//
// usage: client <port> <tokenHeader> <kind> <warmup> <requests> <outPath>
//   <kind> picks the wire size: the X-Pad filler line is sized so the
//   whole request (request line + headers + blank line + body) reaches
//   the kind's byte target exactly.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

// Measurement fixture shared with the compiled host: guards nothing,
// never leaves this harness, and satisfies the intake's minimum token
// length on both measured versions of the library.
const String fixtureToken =
    '7c1d94e2a8b05f36c4e19d72ba580f4136c9e2d5a1b7f084c6e3d95f2b8a0417';

// Total request bytes per size kind. Both stay under the token header
// cap by wide margins: the pad rides in its own X-Pad header, the token
// header keeps its normal size.
const Map<String, int> kindTargets = <String, int>{
  'hdr512': 512,
  'hdr16k': 16384,
};

// Bytes spent by the pad line itself: 'X-Pad: ' plus the closing CRLF.
const int padLineOverhead = 9;

Future<void> main(List<String> args) async {
  final port = int.parse(args[0]);
  final tokenHeader = args[1];
  final kind = args[2];
  final warmup = int.parse(args[3]);
  final requests = int.parse(args[4]);
  final outPath = args[5];
  final target = kindTargets[kind];
  if (target == null) {
    stderr.writeln(
      'unknown size kind "$kind" - expected one of '
      '${kindTargets.keys.join(', ')}',
    );
    exit(2);
  }

  const body = '{"data":["ping"]}';
  final bodyBytes = utf8.encode(body);
  final lineStart = 'POST / HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n';
  final lineRest =
      'Content-Type: application/json\r\n'
      '$tokenHeader: $fixtureToken\r\n'
      'Content-Length: ${bodyBytes.length}\r\n\r\n';
  final baseLength =
      utf8.encode(lineStart + lineRest).length + bodyBytes.length;
  final padLength = target - baseLength - padLineOverhead;
  if (padLength < 0) {
    stderr.writeln(
      'target of $target bytes is below the unpadded request '
      '($baseLength bytes) - pick a larger kind target',
    );
    exit(2);
  }
  final request = <int>[
    ...utf8.encode(
      '$lineStart'
      'X-Pad: ${'a' * padLength}\r\n$lineRest',
    ),
    ...bodyBytes,
  ];

  final socket = await Socket.connect(InternetAddress.loopbackIPv4, port);
  socket.setOption(SocketOption.tcpNoDelay, true);

  // One response is complete when its head ends and its framing says so:
  // chunked bodies end on the zero chunk, everything else on the declared
  // content length. Without framing, the head alone decides.
  bool responseComplete(BytesBuilder received) {
    final bytes = received.toBytes();
    final text = latin1.decode(bytes);
    final headEnd = text.indexOf('\r\n\r\n');
    if (headEnd < 0) return false;
    final head = text.substring(0, headEnd).toLowerCase();
    if (head.contains('transfer-encoding: chunked')) {
      return text.indexOf('\r\n0\r\n\r\n', headEnd) >= 0;
    }
    final length = RegExp(r'content-length: *(\d+)').firstMatch(head);
    if (length == null) return true;
    return bytes.length >= headEnd + 4 + int.parse(length.group(1)!);
  }

  final received = BytesBuilder(copy: false);
  Completer<void>? waiting;
  socket.listen(
    (chunk) {
      received.add(chunk);
      final waiter = waiting;
      if (waiter != null && responseComplete(received)) {
        waiting = null;
        waiter.complete();
      }
    },
    onError: (Object error) {
      final waiter = waiting;
      if (waiter != null) {
        waiting = null;
        waiter.completeError(error);
      }
    },
    onDone: () {
      final waiter = waiting;
      if (waiter != null) {
        waiting = null;
        waiter.completeError(
          StateError('the server closed the connection mid-request'),
        );
      }
    },
  );

  final clock = Stopwatch()..start();
  final samples = <int>[];
  final statusCounts = <String, int>{};
  try {
    for (var i = 0; i < warmup + requests; i++) {
      final done = Completer<void>();
      waiting = done;
      final sentAt = clock.elapsedMicroseconds;
      socket.add(request);
      await done.future;
      final settledAt = clock.elapsedMicroseconds;
      final response = latin1.decode(received.takeBytes());
      final status = response.substring(9, 12);
      statusCounts[status] = (statusCounts[status] ?? 0) + 1;
      if (i >= warmup) samples.add(settledAt - sentAt);
    }
  } on Object catch (error) {
    stderr.writeln(
      'request loop failed after ${samples.length} samples: $error',
    );
    exit(3);
  }
  await socket.close();
  socket.destroy();

  File(outPath)
    ..parent.createSync(recursive: true)
    ..writeAsStringSync(samples.join('\n'));

  // A non-200 answer means the harness itself is miswired (wrong header
  // name, wrong token, a cap tripping): that is instrument trouble, not a
  // performance number, and it fails the run on purpose.
  final rejected = statusCounts.keys
      .where((status) => status != '200')
      .toList();
  stdout.writeln(
    'statuses=$statusCounts n=${samples.length}'
    '${rejected.isEmpty ? '' : ' rejected=$rejected'}',
  );
  if (rejected.isNotEmpty) exit(4);
  exit(0);
}
