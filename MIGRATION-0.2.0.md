# Migrating to localhost_bridge 0.2.0

Every breaking change in 0.2.0 has exactly one section here, in the
CHANGELOG's order: what was, what is now, and what you change in your
code, each with a short example. What sits outside these eight is
either additive, off by default, or a default-on change the CHANGELOG
documents in its own entries - the token failure window is one such
default-on change: the previous release checked the lock before the
comparison, so a correct token inside a locked window was never
compared - it crossed only where the origin policy admitted it
tokenless, and read `429 token_locked` everywhere else - while 0.2.0
compares first and the correct token crosses immediately whatever the
window.

## Accepted commands with a client correlation id are deduplicated server-side

**What was:** every accepted command executed on arrival. A retried
command - a lost reply, a page resending - ran again, and nothing on
the wire distinguished a retry from a fresh command.

**What is now:** the server runs a dedup ledger by default. An accepted
command whose client sent a contract-valid `X-Correlation-Id` is
entered keyed by the command's derived dedup source and that id, with a
fingerprint over the request path and the exact body bytes. A retry
with the same id and fingerprint reads the stored reply and executes
nothing; a retry racing a still-running command reads `409
duplicate_in_flight` with `Retry-After: 1`; the same id over a
different fingerprint (a different path or one body byte changed)
refuses `409 correlation_id_reused` and leaves the stored entry
untouched; a reply over the 4 KiB storage bound settles as a verdict
alone and its retry reads `409 duplicate_settled` - the command never
runs twice in any of these cases. `Retry-After` comes from the ledger
itself: one second for `duplicate_in_flight` and for the capacity
refusals, and - for the pairing replay memory - the time to the
governing oldest entry's expiry.

**The stated cost of eviction, plainly:** entries live ten minutes on
the ledger's own monotonic clock - independent of the wall clock.
When a source's share fills (256 entries), its own oldest settled entry
is evicted to make room - so a retry of that evicted command executes
it again; from one source that happens only after it sent 256 newer
commands before retrying. When that pass finds no settled entry in the
share - its entries all still running, or the global cap the full bound
(4,096 entries) with the share below its cap - the ledger-wide pass
evicts the oldest settled entry anywhere, so retries of other sources'
old commands can execute again whenever that pass reaches their
settled entries.
Both bounds refuse (`503 ledger_full`) only while room was needed and
no settled entry exists anywhere in the ledger to evict - a share
whose entries are all still running does not refuse on its own: the
ledger-wide pass evicts the oldest settled entry of another source and
serves the new command.

**What you change in your code:** usually nothing - retries become
harmless reads of the stored reply. A workflow that intentionally
re-runs the same command under the same correlation id (for example
"send the same command text twice and get two executions") must now
either send distinct ids per execution or opt out. To restore the
previous behavior letter for letter:

```dart
final srv = LocalIntakeServer(
  // the dedup ledger is off - every accepted command executes on arrival
  config: const BridgeConfig(commandDedup: false),
  ...
);
```

Requests without a client id keep their generated id and never enter
the ledger, the pairing channel's signed envelope is untouched, and the
host-side `DedupLedger`/`idempotentCommand` helper stays exactly as it
was - a host that disabled the ledger can still wrap `onCommand` with
it.

## One sender can no longer monopolize the seats

**What was:** 0.1.x let one origin hold all sixteen concurrency seats:
a listed page - or one allow-all page - firing slow requests answered
every other sender `503 server_busy`.

**What is now:** each origin's share is bounded by
`BridgeConfig.maxSeatsPerOrigin` (default 4 of the 16). Past its share
the sender reads `503 origin_seat_limit` while the server still has
room for others. Requests without an `Origin` header (the token
layer's clients) share one originless bucket under the same cap, and
an `OPTIONS` preflight counts into its origin's share exactly like a
command. The gate lives inside the global seats: the full server
still answers `server_busy` first, a value at or above
`maxConcurrentRequests` never binds, and one origin filling its share
never deducts from another origin's.

**What you change:** nothing, if no sender legitimately holds more
than four concurrent commands. A dashboard firing batches raises the
share - and a value at or above `maxConcurrentRequests` restores the
0.1.x shape exactly:

```dart
import 'package:localhost_bridge/localhost_bridge.dart';

const config = BridgeConfig(
  // A dashboard that legitimately holds eight concurrent commands.
  // A value at or above maxConcurrentRequests never binds, which is
  // the 0.1.x shape.
  maxSeatsPerOrigin: 8,
);
```

## Listed origins ship with a rate budget

**What was:** 0.1.x left listed origins unquotaed
(`listedPerOriginPerMinute` was 0), so one compromised listed page
could flood the shared seats without a budget.

**What is now:** it defaults to 120 requests/minute per listed origin.
Over the budget the page reads `429 origin_rate_limited` with the
honest `Retry-After` - the code the allow-all path already answers, so
a page that handles it there handles it here. Watch mode
(`reportOnly`) still covers the quota before you commit to it.

**What you change:** nothing, unless a listed page legitimately bursts
past 120 commands a minute. Raise the value, or write `0` explicitly
to restore the 0.1.x unquotaed shape:

```dart
import 'package:localhost_bridge/localhost_bridge.dart';

const policy = OriginPolicy(
  // The explicit documented opt-out: listed origins stay unquotaed,
  // as in 0.1.x.
  listedPerOriginPerMinute: 0,
);
```

## The handler budget is on by default

**What was:** in 0.1.x `handlerTimeout` was null by default and null
meant "no deadline": a stuck handler held its seat forever, `stop()`
waited for it without a bound, and orphaned handlers kept counting
across a restart - after sixteen of them, every command was answered
`503 server_busy`.

**What is now:** leaving `handlerTimeout` at null selects the
configured default budget: `BridgeConfig.handlerTimeout`, 30 seconds
shipped. A handler running past the budget is answered `504
handler_timeout` (the reply and the "outcome unknown" contract are
unchanged), its seat is freed, and the still-running work becomes a
counted orphan; `stop()` awaits orphans up to the same budget and
retires whatever remains at its return.

**What you change:** nothing, if 30 seconds suits every handler. To
keep the old unbounded behavior, pass the named constant - its value
is `Duration.zero`, which used to throw `ArgumentError` and is now the
constant's value; a negative duration still throws at construction:

```dart
import 'package:localhost_bridge/localhost_bridge.dart';

final server = LocalIntakeServer(
  onCommand: (command) async => const CommandOutcome(ok: true),
  // The 0.1.x unbounded behavior: Duration.zero, no deadline at all.
  handlerTimeout: LocalIntakeServer.noHandlerTimeout,
);
```

## The three intake names are renamed, the old ones removed with no deprecation window

| 0.1.x | 0.2.0 | Where it shows |
|---|---|---|
| `X-Portal-Token` | `X-Bridge-Token` | the token header a client sends |
| `generatePortalToken()` | `generateBridgeToken()` | the token generator (a library export of the package) |
| `'unknown-portal'` | `'unknown-origin'` | the value of `TrustedCommand.source` when the request carried no `Origin` header |

**What you change:** send and compare the new names only - the old
header is not accepted, the old generator does not exist, and the
marker carries the new value.

The header: send the token in `X-Bridge-Token`:

```bash
curl -X POST http://127.0.0.1:9100/ \
  -H 'Content-Type: application/json' \
  -H "X-Bridge-Token: $BRIDGE_TOKEN" \
  -d '{"data": ["your-command"]}'
```

A request that still carries `X-Portal-Token` is treated as a request
without a token: the token layer ignores the value entirely, so a
closed or unqualified origin policy answers the same rejection it
would answer a tokenless request. The bridge writes one muted security
warning per second naming `X-Bridge-Token`, so the log tells the
developer why the token did not authenticate; a flood of legacy-header
requests produces one line per second with the suppressed count on the
next line, never a log flood. If both headers travel in one request,
the new header is the token and the warning still fires while the
legacy header remains. Browser pages see the new name in the
preflight: the `Access-Control-Allow-Headers` list carries
`X-Bridge-Token` alone, so a page still sending the old name gets a
preflight that does not allow it and the request never leaves the
browser. The token length cap answers `400 token_too_long` over an
`X-Bridge-Token` header longer than 1,024 UTF-8 bytes (the message
names the new header), and the single-value header gate refuses a
duplicated `X-Bridge-Token` with `400 duplicate_header`.

The generator and the source marker:

```dart
import 'package:localhost_bridge/localhost_bridge.dart';

void main() {
  // 0.1.x called generatePortalToken(); 0.2.0:
  final token = generateBridgeToken();
  assert(token.length == 64);
  // A host that branches on the command source compares
  // 'unknown-origin' (was 'unknown-portal'):
  //   if (command.source == 'unknown-origin') { ... }
}
```

The generator's shape is unchanged: 64 hex characters from a secure
random source.

## The WebSocket channel refuses to arm below Dart 3.13

**What was:** 0.1.x had no channel, and 0.2.0's channel has a hard SDK
floor: `WebSocketTransformer.upgrade` carries the `maxPayloadLength`
transport ceiling from Dart 3.13 onward, and the channel never runs
without a frame memory limit.

**What is now:** arming `BridgeConfig.wsPath` on an older SDK throws
`ArgumentError` at server construction with the reason named. The
package's declared 3.8 floor still compiles, and every non-channel
path works unchanged there - the message says so. On Dart 3.13+ the
channel works exactly as documented, with the ceiling enforced at the
upgrade and no fallback upgrade without a memory limit.

**What you change:** arm the channel only where the host runs Dart
3.13 or newer; on an older host, leave `wsPath` unset and every other
path keeps working:

```dart
import 'package:localhost_bridge/localhost_bridge.dart';

// Throws ArgumentError at server construction on a dart:io older
// than 3.13; arms the channel on 3.13+.
final config = BridgeConfig(wsPath: '/bridge');
```

## Pairing now asks the host, and `pair()` is asynchronous

**What was:** through the 0.2.0 development line, pairing answered a
correct code with the origin-bound token in the same call - the host
was never asked, the wrong-code budget was shared across every live
session (five wrong codes from any page burned the displayed code's
budget), and `pair()` returned `PairingOutcome` directly.

**What is now:** every pairing passes the host's own confirmation.
`enablePairing` takes a required `onPairingRequest` callback, asked
once per pairing session with a `PairingRequest` - the origin exactly
as it arrived (punycode preserved, never decoded; the token binds to
this exact string), and `decideBy`, the moment the prompt window must
close. Return a `bool` and the verdict rides the same call; return a
`Future<bool>` and the door answers `202 {"ok":true,"pending":true}` -
`pair()` returns `Future<PairingOutcome>` and `PairingOutcome.pending()`
(read `isPending`) is the parked state - and the page re-sends the same
code until the token or the refusal is ready. An answer completing past
`decideBy` is ignored (no token, no trace), a question left unanswered
past its one-minute window reads `403 pair_denied`, and a callback that
throws is a denial too. The wrong-code budget is per origin: five wrong
codes from one origin answer that origin alone `429
pair_budget_exceeded`, other origins keep their own budget, and the
session dies at its fifty-wrong-attempt total. A machine-approved
pairing is the host's decision and the host's responsibility: the
callback shows the origin and asks the human - "if you did not start
pairing from this site just now, refuse" - and closes its window at
`request.decideBy` so no prompt outlives its question.

**What you change:** pass the callback (it is required now, on
`enablePairing` and on `BridgePresets.mobile` alike), await `pair()`,
and handle the pending state:

```dart
import 'package:localhost_bridge/localhost_bridge.dart';

final protection = BridgePresets.mobile(
  token: generateBridgeToken(),
  // The host's confirmation: asked once per pairing session.
  onPairingRequest: (request) async {
    final approved = await askTheHuman(
      origin: request.origin,
      closesAt: request.decideBy, // close the prompt at this moment
    );
    return approved;
  },
);
final outcome = await protection.pair(origin: pageOrigin, code: offer.code);
if (outcome.isPending) {
  // 202 {"ok":true,"pending":true} - re-send the same code later.
} else if (outcome.rejection != null) {
  // 403 pair_denied (or the standing codes).
} else {
  // outcome.token bound to request.origin, outcome.pairingId beside it.
}
```

### How the page verifies a reply signature

Every paired reply now carries `X-Bridge-Signature: <pairingId>.<hmac>` -
an HMAC-SHA-256 by the decoded token bytes (the same derivation the proof
builder above uses) over the string `r1\n<pairingId>\n<correlationId>\n
<status>\n<sha256 of the reply body bytes>` - and the header is exposed to
the page through `Access-Control-Expose-Headers`. The page verifies with
WebCrypto and treats a reply without a correct signature as a failure, not
a result: a forged answer from an impersonating server on the loopback
never passes.

Streamed frames are signed individually over the string `r1-frame\n
<pairingId>\n<correlationId>\n<frameNumber>\n<sha256 of the frame bytes>`
with the frame number starting at 1 and no gaps per correlation id, the
frame bytes being the frame's `event:` and `data:` lines exactly as sent,
each with its closing `\n`. The signature rides an SSE comment line
(`: xbs <pairingId>.<signature>`) inside the frame, after those lines, so
a page that verifies reads the stream with `fetch` and a streamed body
reader - the browser's `EventSource` drops comment lines and never hands
the signature over (README shows one signed frame as the wire carries
it). The final frame carries its own number, and a stream that ends
without its final signed frame is treated as a failure, never a result -
truncation cannot pass for completion.

Rejections fired before a proof has been verified stay unsigned by
design - signing them would hand an impersonator a signature channel with
no identity - so the page builds no decision on an unsigned rejection; a
rejection after verification (and a stored replay) is signed like the
reply and verifies the same way.

```js
// The page-side verification, over the reply text and its status:
const sigHeader = res.headers.get('x-bridge-signature');
const ok = sigHeader && await verifyReplySig(
    token, sigHeader, pairingId, correlationId, res.status, replyText);
if (!ok) mark('reply failed signature verification - no decision');
```

## The unix-socket option names a parent directory, and the bridge builds the private directory itself

**What was:** `BridgeConfig.unixSocketPath` named the socket file's
full path, and the host had to prepare the parent directory itself as
owner-only (mode 0700) before starting - a permissive parent failed
the start.

**What is now:** `BridgeConfig.unixSocketDir` names a parent
directory, and the bridge builds the boundary itself: it creates a
private subdirectory inside the parent (`lb-…`, via
`Directory.createTemp`), tightens it to mode 0700 with the system
`/bin/chmod` and verifies the actual mode before anything binds, and
binds `bridge.sock` inside it under the standing owner-only guard
(mode 0600, verified the same way). The parent is judged once, before
any port is tried, through `start()`'s returned future: it must be an
existing directory; one writable by group or other is refused unless
it carries the sticky bit (S_ISVTX) - `/tmp` (mode 1777) is accepted
by design; a missing parent or a regular file is refused. The live
socket path reads as the new `server.unixSocketPath` getter (null
before the first start and after `stop`/`pause`), and at `stop`,
`pause`, and a failed bind the socket file is removed and then the
directory the package created.

**What you change:** name a parent directory instead of a socket file
path, and drop the hand-made parent preparation - the bridge makes its
own private directory inside whatever you name:

```dart
import 'package:localhost_bridge/localhost_bridge.dart';

// Was: BridgeConfig(unixSocketPath: '/run/myapp/bridge.sock'), with a
// hand-prepared owner-only parent. Now:
const config = BridgeConfig(unixSocketDir: '/run/myapp');
// A shared machine's /tmp is acceptable by design: it carries the
// sticky bit (S_ISVTX), so the created 0700 directory stays private.
```

## `update()` admits only the generator token shape

**What was:** `update()` checked a token passed explicitly against a
32-byte floor, a header-cap ceiling, and a character-diversity floor -
a token of any other shape (a passphrase, a base64 string, a shorter
hex string) was accepted if it cleared those bounds.

**What is now:** the shape is one: exactly 64 lowercase hex
characters, the shape `generateBridgeToken` produces
(`^[0-9a-f]{64}$`), still above the standing diversity floor.
Anything else throws `ArgumentError` at set time naming the byte
length and `generateBridgeToken` - never the token itself. The shape
is not cosmetic: the pairing proofs derive their HMAC key from the
token's raw bytes decoded from that hex, so a token of any other shape
could never match a request.

**And the rule that keeps an upgrade safe, stated plainly: a token
saved from 0.1.x that does not match the generator shape keeps working
until it is rotated.** `updateFromSaved` refuses no legitimate saved
state: a saved short token and a saved over-cap token boot the layer
inert with their standing warnings as before, and every other saved
non-generator shape loads active with one rotation warning - so a host
that upgrades and boots does not lock its pages or its clients out.
Rotating that token with `generateBridgeToken()` is the upgrade duty:
generate, persist it over the old secret, and hand the new value to
the clients that carry it:

```dart
import 'package:localhost_bridge/localhost_bridge.dart';

// The upgrade rotation: the only shape update() admits, persisted over
// the 0.1.x token and handed to the clients out-of-band.
final token = generateBridgeToken();
protection.update(token: token);
```

## The bridge listens on the IPv6 loopback `::1` by default

**What was:** `::1` was dark by default - the bridge bound `127.0.0.1`
alone, its Host authority set carried the IPv4 forms only, and a request
whose Host named `::1` read `403 blocked_by_protection`. Pages naming
`localhost` worked only when the browser's `localhost` resolved to
`127.0.0.1`, and the unbound `::1` address stayed free for another local
process to claim - a squatter holding `::1` accepts the connections the
page sends to the `localhost` name and the bridge never sees them.

**What is now:** `start` binds a second listener on `::1` at the same
port (IPv6-only, never dual-stack: the IPv4 side keeps its own listener)
and serves on it - the same transport, the same wire - and the Host
authorities widen with the `[::1]:port` and bare `::1` spellings in the
same start. The listener is the real serving door, never an
accept-then-close decoy: a browser that tries `::1` first reads a
connection error when a door accepts and immediately drops it and does
not fall back to `127.0.0.1`, while a refused connection falls back and
succeeds - so the squatter and the legitimate page are served by the
bridge itself. A host that cannot bind `::1` warns once and continues on
`127.0.0.1` alone.

**The opt-out, plainly:** pass `listenIPv6Loopback: false` and the
previous default is restored letter for letter - nothing binds `::1`,
the authority set keeps the IPv4 forms, and a request whose Host names
`::1` reads the standing `403 blocked_by_protection`. Turning the
listener off re-opens the squatter window this default closes: an
unbound `::1` is again free for another local process to claim first.
Local pages, listeners, and pause/resume rebind both doors together.

```dart
final srv = LocalIntakeServer(
  // keep ::1 dark - the 0.1.x default, with the squatter window above
  config: const BridgeConfig(listenIPv6Loopback: false),
  ...
);
```
