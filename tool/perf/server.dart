// Measurement host for the performance harness: a token-client door that
// answers every admitted command instantly, so the harness times the
// intake path itself and nothing behind it.
//
// This exact file is compiled AOT against two checkouts of this
// repository (the release tag and the working head), so it sticks to the
// API surface both versions share: the constructor parameters the older
// surface requires, start(preferredPort:), and an untyped await on stop().
// The driver reads the listening port from stdout before it sends
// anything.
import 'dart:io';

import 'package:localhost_bridge/localhost_bridge.dart';

// Throwaway measurement fixture, mirrored in client.dart: guards nothing
// and never leaves this harness.
const String fixtureToken =
    '7c1d94e2a8b05f36c4e19d72ba580f4136c9e2d5a1b7f084c6e3d95f2b8a0417';

Future<void> main() async {
  var seq = 0;
  final server = LocalIntakeServer(
    onCommand: (_) async => const CommandOutcome(ok: true),
    telemetry: const SilentTelemetry(),
    correlationIdGenerator: () => 'perf-${seq++}',
    protection: IntakeProtection(telemetry: const SilentTelemetry())
      ..update(token: fixtureToken),
  );
  final port = await server.start(preferredPort: 0);
  // stdout to a pipe is buffered: the port line must land before the
  // driver's read window closes, so it is flushed explicitly.
  stdout.writeln('PORT $port');
  await stdout.flush();
  await ProcessSignal.sigterm.watch().first;
  await server.stop();
}
