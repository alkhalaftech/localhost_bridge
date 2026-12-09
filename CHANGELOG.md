## 0.2.0

- **Breaking (Behavior): accepted commands with a client correlation id are
  deduplicated server-side** - by default the server now runs a dedup
  ledger: an accepted command whose client sent a contract-valid
  `X-Correlation-Id` is entered keyed by its derived dedup source and
  that id, with a fingerprint over the request path and the exact body
  bytes. A retry with the same id and fingerprint reads the stored reply
  and executes nothing; the same id over a different fingerprint refuses
  `409 correlation_id_reused`; a retry racing a still-running command
  reads `409 duplicate_in_flight`; a reply over the 4 KiB storage bound
  settles as a verdict alone and its retry reads `409 duplicate_settled`.
  The ledger is bounded by eviction, not refusal: when a bound needs room
  - the source's share (256 entries) full or the global cap (4,096) full -
  the eviction passes run in order: a full share evicts its own oldest
  settled entry first, and when no settled entry was found in the share -
  its entries all still running, or the global cap the full bound with the
  share below its cap - the ledger-wide pass evicts the oldest settled
  entry anywhere, another source's included. A running entry is never
  evicted, and the stated cost is real - a retry of a command whose entry
  was evicted executes it again (from the same source after 256 newer
  commands; from other sources whenever the ledger-wide pass reaches
  their settled entries). Entries live ten minutes on the
  ledger's own monotonic clock - independent of the wall clock - and
  the pairing
  replay memory is a separate memory that refuses past its own cap
  (`503 replay_memory_full`). Requests without a client id keep their
  generated id and never enter the ledger, and the pairing channel's
  signed envelope is untouched. Turn it off with
  `BridgeConfig.commandDedup: false` to restore the previous wire letter
  for letter. See MIGRATION-0.2.0.md.
- **Breaking (Behavior): one sender can no longer monopolize the seats** -
  `BridgeConfig.maxSeatsPerOrigin` (default 4 of the 16) bounds the
  seats a single origin holds at once; requests without an `Origin`
  header share one originless bucket under the same cap, and an
  `OPTIONS` preflight counts into its origin's share exactly like a
  command. Past the share the sender reads `503 origin_seat_limit`
  while the server still has room for others - one listed page or one
  allow-all page holding every seat with slow requests used to answer
  every other sender `503`. The gate lives inside the global seats
  (the full server still answers `server_busy` first, a value at or
  above `maxConcurrentRequests` never binds, and one origin filling
  its share never deducts from another origin's). See
  MIGRATION-0.2.0.md.
- **Breaking (Behavior): listed origins ship with a rate budget** -
  `OriginPolicy.listedPerOriginPerMinute` defaults to 120/minute
  instead of unquotaed, so a compromised listed origin cannot flood
  the shared seats faster than two sustained commands a second; over
  it the page reads `429 origin_rate_limited` with the honest
  `Retry-After`. `0` remains the explicit documented opt-out keeping
  listed origins unquotaed. See MIGRATION-0.2.0.md for both default
  changes.
- **Breaking (Behavior): the handler budget is on by default** -
  `handlerTimeout` left at null no longer means "no deadline"; it
  selects the configured default budget (`BridgeConfig.handlerTimeout`,
  30 seconds shipped). A handler running past the budget is answered
  `504 handler_timeout`, its seat is freed, and the still-running work
  becomes a counted orphan; `stop()` awaits orphans up to the same
  budget and retires whatever remains at its return. To ask for no
  handler deadline at all, pass the named constant
  `LocalIntakeServer.noHandlerTimeout` (its value is `Duration.zero`,
  which is no longer an error - a negative budget still throws
  `ArgumentError` at construction). See MIGRATION-0.2.0.md.
- **Breaking (API): the three intake names are renamed, the old ones
  removed with no deprecation window** - the token header
  `X-Portal-Token` becomes `X-Bridge-Token`, the generator
  `generatePortalToken()` becomes `generateBridgeToken()`, and the
  originless command source marker `'unknown-portal'` becomes
  `'unknown-origin'`. A request carrying `X-Portal-Token` is treated
  as a request without a token (the bridge writes one muted warning
  per second naming `X-Bridge-Token`, so the developer sees why the
  token did not authenticate), the allowed CORS headers list carries
  `X-Bridge-Token` alone, and the token length cap (`400
  token_too_long`) and the single-value header gate now guard the new
  name. See MIGRATION-0.2.0.md for the three renames and the
  migration paths.
- **Breaking (Compatibility): the WebSocket channel refuses to arm
  below Dart 3.13** - `WebSocketTransformer.upgrade` carries the
  `maxPayloadLength` transport ceiling from Dart 3.13 onward, and the
  channel never runs without it: arming `BridgeConfig.wsPath` on an
  older SDK throws `ArgumentError` at server construction with the
  reason named (the package's declared 3.8 floor still compiles, and
  every non-channel path works unchanged there - the message says
  so). On Dart 3.13+ the channel works exactly as before, with the
  ceiling enforced at the upgrade and no fallback upgrade without a
  memory limit. See MIGRATION-0.2.0.md.
- **Breaking (API): pairing now asks the host, and `pair()` is
  asynchronous** - `enablePairing` takes a required `onPairingRequest`
  callback (`BridgePresets.mobile` takes it too), asked once per
  pairing session with a `PairingRequest` carrying the origin exactly
  as it arrived (punycode preserved) and `decideBy`, the moment the
  prompt window must close - a machine-approved pairing is the host's
  decision and the host's responsibility, and the prompt window closes
  at `decideBy`. `pair()` returns `Future<PairingOutcome>`: a
  synchronous `true`/`false` decides in the call (the token, or `403
  pair_denied`), a `Future<bool>` parks the attempt and the door
  answers `202 {"ok":true,"pending":true}` while the question is open -
  the page re-sends the same code until the token or the refusal is
  ready; an answer completing past `decideBy` is ignored (no token and
  no trace), so is a question left unanswered past its one-minute
  window (also `pair_denied`), and a callback that throws is a denial.
  The wrong-code budget is per origin: five wrong codes from one origin
  answer that origin alone `429 pair_budget_exceeded` (the honest
  `Retry-After` carries the session's remaining life) and never stop
  another origin; the session dies outright at its fifty-wrong-attempt
  total, so the fifty-first wrong code reads `pair_code_invalid`
  against a fresh session. Before: a correct code alone issued the
  token in the same call, and the budget was shared across every live
  session. See MIGRATION-0.2.0.md.
- **Breaking (API): the unix-socket option names a parent directory,
  and the bridge builds the private directory itself** -
  `BridgeConfig.unixSocketPath` (a full socket file path the host
  prepared) is replaced by `BridgeConfig.unixSocketDir`: the bridge
  creates a private subdirectory inside the named parent
  (`lb-…`, via `Directory.createTemp`), tightens it to
  mode 0700 with the system `/bin/chmod` and verifies the actual mode
  before anything binds, then binds `bridge.sock` inside it under the
  standing owner-only guard. The live socket path reads as the new
  `LocalIntakeServer.unixSocketPath` getter (null before the first
  start and after `stop`/`pause`). The parent is judged once, before
  any port is tried, through `start()`'s returned future: it must be an
  existing directory, and one writable by group or other is refused
  **unless it carries the sticky bit** (S_ISVTX, mode bit 0o1000) -
  `/tmp` (mode 1777) is accepted by design; a missing parent or a
  regular file is refused. At `stop` and `pause`, and when the bind
  fails, the socket file is removed and then the directory the package
  created; a removal that cannot complete warns once, muted, and never
  breaks the stop. See MIGRATION-0.2.0.md.
- **Breaking (Behavior): `update()` admits only the generator token
  shape** - a token passed explicitly must match the one shape
  `generateBridgeToken` produces (exactly 64 lowercase hex characters,
  `^[0-9a-f]{64}$`) on top of the standing character-diversity floor;
  anything else throws `ArgumentError` at set time naming the byte
  length and `generateBridgeToken`, never the token itself (the old
  length floor and header-cap bounds for explicit tokens are subsumed
  by the shape). A saved token of any other shape keeps loading with
  one rotation warning - a host never locks itself out at upgrade - and
  rotating it with `generateBridgeToken` is the upgrade duty: the
  pairing proofs derive their HMAC key from the token's raw bytes, so
  only the generator shape can ever match a request. See
  MIGRATION-0.2.0.md for the kept-working rule and the rotation line.
- **Breaking (Behavior): the bridge listens on the IPv6 loopback `::1` by
  default** - `start` binds a second IPv6-only listener on `::1` at the
  same port and serves on it (the same transport, the same wire), and the
  Host authorities widen with the `[::1]:port` and bare `::1` spellings in
  the same start, so pages naming `localhost` work over either loopback.
  The listener is the real serving door, never an accept-then-close decoy:
  a browser that tries `::1` first reads a connection error when a door
  accepts and immediately drops it and does not fall back to `127.0.0.1`,
  while a refused connection falls back and succeeds. A host that cannot
  bind `::1` warns once and continues on `127.0.0.1` alone. Turn it off
  with `BridgeConfig(listenIPv6Loopback: false)` - nothing binds `::1`,
  the authority set keeps the IPv4 forms, and a request whose Host names
  it reads the standing `403 blocked_by_protection`, leaving the address
  free for a squatter to claim first. See MIGRATION-0.2.0.md for the
  opt-out and what changes on the wire.
- Security: paired replies and streamed frames are signed. Every paired
  HTTP reply carries `X-Bridge-Signature: <pairingId>.<hmac>` - an HMAC
  by the decoded token bytes over the string `r1\n<pairingId>\n<correlationId>\n<status>\n<sha256
  of the reply body bytes>` - and the header joins
  `Access-Control-Expose-Headers`. Streamed frames sign `r1-frame` over
  their own bytes with a sequence number from 1 (no gaps per correlation
  id) and the final frame carries its own number: a stream ending without
  its final signed frame is a failure, never a result. Rejections before
  a proof has been verified stay unsigned by design; rejections after
  verification are signed like replies, and a stored reply replays byte
  for byte, signed like the original. The page verifies the signature
  with WebCrypto (the lab pages and the example show it) - a page that
  never verifies is not protected by the feature.
- Security: a WebSocket channel holds no command seat before its
  credential. Credential-less channels wait in a small internal pool -
  8 channels in total, `maxSeatsPerOrigin` (default 4) per origin - and
  a handshake over either pool cap is refused before the upgrade with
  the standing `503 server_busy` / `503 origin_seat_limit` codes, so a
  flood of channels that never authenticates (origin rotation included)
  never occupies the command seats or turns every POST into a `503`:
  the worst case is channels refused temporarily while commands stay
  served. At credential acceptance the channel takes its seat and its
  origin share at the same moment and keeps them for its lifetime; a
  channel whose seat or share is gone by its acceptance closes with the
  same standing code in the rejection frame. `stop` closes pooled
  channels with the live ones and waits for the pool to empty.
- API: two counters on `counters` - `wsChannels` (WebSocket channel
  connections open right now, pooled and authenticated alike) and
  `wsPreauthPool` (credential-less channels sitting in the internal
  pre-auth pool right now) - so a host dashboard can watch the pool and
  a stop's harvest of it; a fully drained stop reads zero on both.
- API: `BridgeStopReport.wsPreauthPoolStillHeld` - the credential-less
  channels still holding a pool slot when a stop returned - counted
  into `stillRunning` beside the seats and the orphans, with no channel
  counted twice: an authenticated channel is counted by its seat alone.
  A stop bounded by its timeout that returns before the pool drained
  reports the remainder and reads `fullyDrained` false instead of a
  silent true.
- API: `BridgeConfig.bodyTimeout` - the deadline over reading one
  request body (10 seconds by default). A body that has not completed
  within it is refused `408 request_timeout` and its seat is freed, so a
  sender that drips a body one byte at a time holds a seat for at most
  that long, while the total `requestTimeout` (30 seconds) still bounds
  everything before the handler. `null` - the default - selects the
  shorter of ten seconds and `requestTimeout`: a host that lowered
  `requestTimeout` below ten seconds keeps its behaviour, the body limit
  following it down. An explicit value must be positive and no longer
  than `requestTimeout`, else `ArgumentError` at server construction,
  and the limit in force reads as `server.effectiveBodyTimeout`.
- API: `BridgeConfig.headerTimeout` - the deadline over completing one
  request's headers (10 seconds by default), the acceptance phase before
  any request object exists: a client that connects and stalls inside
  its headers is cut on the wire at the deadline with no reply, on every
  listener. On a fresh connection the deadline starts at accept; on a
  kept-alive connection it starts at the first byte of the next request,
  and a connection that sends nothing after its reply stays under
  `idleTimeout` - nothing is ever cut for silence. On the TLS transport
  the deadline starts at the handshake delivery; the path before it
  stays `tlsHandshakeTimeout`'s. `null` - the default - selects the
  shorter of ten seconds and `requestTimeout`, following a lowered
  request timeout down. An explicit value must be positive and no
  longer than `requestTimeout`, else `ArgumentError` at server
  construction, and the deadline in force reads as
  `server.effectiveHeaderTimeout`. Every request shape keeps its
  clock until its headers end - a long or space-padded header line, a
  folded (obs-fold) header, a lone `Upgrade` header, a chunked body, a
  long header block - so a request never disarms the deadline for the
  one after it. The scanner frames each request exactly as the running
  SDK's own parser does (its `Content-Length`, `Transfer-Encoding` and
  `Connection` rules differ between Dart 3.8-3.11, 3.12 and 3.13+, and
  each generation is mirrored), so a legitimate request whose framing
  line is padded past any length is never cut mid-body and its
  kept-alive connection is never cut for silence; the scanner keeps
  fixed-size state per connection and buffers no header text.
  Each cut is counted in `BridgeCounters.headerDeadlineCuts` (new,
  additive) and reported by one throttled `network` warning line - a
  connection that closes on its own or is closed by the server for any
  other reason is never counted. A chunked body is followed with
  `dart:io`'s exact chunk grammar (an empty size line reads as zero, no
  trailers after the zero chunk).
  On the TLS transport the deadline rides inside the delivered socket,
  which stays a `SecureSocket`: a handler reads `requestedUri.scheme`
  as `https`. The SDK generations differ on `Transfer-Encoding`: on
  Dart 3.8-3.11 a value that is not exactly `chunked` is not refused -
  the request is framed by a `Content-Length` that precedes the
  `Transfer-Encoding` line (or carries no body) and the bytes after it
  are read as the next request; Dart 3.12 treats
  the request as chunked when any comma piece is `chunked`; Dart 3.13
  and later reads the last comma piece and refuses (closes) a request
  whose last piece is not `chunked`.
- Behavior: a host telemetry sink that throws no longer breaks the
  wire. Every call into `BridgeTelemetry` is now made through an
  internal guard: a throwing `info`/`warn`/`error` line is dropped, a
  failing `measure` still runs its body exactly once and returns the
  body's own result, and each contained throw is counted in the new
  additive `BridgeCounters.telemetrySinkFailures`. Before this, a
  request whose path emitted a warning (a non-root path, a malformed
  correlation id) was left without any reply until the client gave up,
  the safety net's own error line threw into the zone, and `start()`
  failed with no listener when the sink threw on the listening line or
  in `measure`; now `start()` binds and every request is answered. The
  `IntakeProtection` security lines are guarded the same way.
- Security: dead allowlist and `extraHosts` entries are said by name. An
  `OriginPolicy.allowed` entry that can never match a browser Origin -
  blank, with whitespace, a scheme other than http/https, an invalid
  port, the default port written out (`https://host:443`), or a bare
  host with a port - draws one `security` warning naming it when the
  policy is set; a blank, scheme-carrying, malformed or invalid-port
  `BridgeConfig.extraHosts` entry draws one at `start()`. Nothing is
  rejected: the lists stay fail-closed and a dead entry still admits
  nothing, so no saved configuration stops loading.
- API: `BridgeConfig.maxOpenConnections` - an optional hard
  ceiling on open connections (`dart:io` never bounds them): a request
  arriving while more sockets than the cap are open answers `503`, and
  once the count drops the next request is served. `0` - the default -
  keeps it off, and the wire never refuses for open sockets alone.
- API: `CommandOutcome.data` - optional JSON-encodable data the page
  reads back on success, sent as the `data` field of the success reply.
  Data over the internal page cap (64 KiB after JSON encoding) refuses
  the whole result with `413 reply_data_too_large` - never truncated,
  and the command stays executed; a failed reply carries the error
  contract and never data. Without `data` the success reply is
  byte-identical to previous releases.
- API: the correlation-id dedup helper as package surface -
  `DedupLedger` and `idempotentCommand` (moved out of
  `example/idempotent_handler.dart`, which is now a wiring demo on top
  of them). The ledger registers a command under its correlation id
  before the work runs, stores the settled reply, and replays it for
  every repeat - a retry after `504 handler_timeout` returns the first
  result and never executes the command twice. The memory is bounded by
  size (`maxEntries` - a full ledger answers `ledger_full` and never
  evicts a live entry) and by time (`ttl`, swept on the next look). A
  non-positive `ttl` or `maxEntries` throws `ArgumentError` at
  construction - release builds included - and the default clock is
  monotonic, so a wall-clock jump never ends an entry before its ttl.
- API: an optional `::1` listener - `BridgeConfig.listenIPv6Loopback`
  (default off) binds a second loopback-IPv6 listener (`::1`,
  IPv6-only) at the same port, and the local host authorities widen in
  the same start with the `[::1]:port` and bare `::1` spellings; a host
  that cannot bind `::1` warns once and stays on `127.0.0.1` alone.
  Off, the authority set keeps exactly its IPv4 loopback forms.
- API: an optional unix-socket listener - `BridgeConfig.unixSocketDir`
  (default off; Linux and macOS) also serves HTTP for local CLI
  clients: the bridge creates a private socket directory inside the
  named parent (`lb-…`, via `Directory.createTemp`) and
  binds `bridge.sock` there. The socket file's owner-only permissions
  (mode 0600, enforced by the system `/bin/chmod` at its full path and
  verified by reading the actual file mode before anything is served)
  are the transport boundary, and the private directory around it is
  tightened to mode 0700 by the same tool and verified the same way,
  so the socket is only ever created where no other user can traverse.
  The named parent is judged once, before any port is tried, through
  `start()`'s returned future: it must be an existing directory, and
  one writable by group or other is refused unless it carries the
  sticky bit (S_ISVTX) - `/tmp` (mode 1777) is accepted by design; a
  missing parent or a regular file fails the whole start naming the
  directory, and a chmod or verification failure fails it - the
  failure message names `/bin/chmod` at its fixed path - so no
  unguarded socket ever serves. The request rides the same single
  admission step with no
  Origin (token alone; a headerless CLI needs
  `OriginPolicy.requireFetchMetadata: false`, the standing switch)
  behind the same Host gate. The live socket path reads as
  `server.unixSocketPath` while a listener is bound; the socket file
  and the private directory the package itself created are removed at
  `stop` and `pause` - and when the bind fails - so a restart rebinds
  cleanly. The open-connection cap
  counts this listener too.
- API: an optional TLS transport - `BridgeConfig.securityContext`
  (default off) binds the bridge's TCP listeners as plain sockets fed
  through the package's TLS handshake gate with a ready
  `SecurityContext` the host
  passes, so the page URL becomes `https://127.0.0.1:<port>` (and
  `wss://` for the WebSocket channel) and a served local page's own
  origin arms as its `https://` spelling. The package never generates,
  installs, or trusts a certificate and never reads or writes any file
  for TLS - the host supplies the context and owns the device trust in
  the certificate. Off by default the wire stays letter identical plain
  HTTP; setting `securityContext` together with `unixSocketDir` throws
  `ArgumentError` at construction.
- API: the mobile lifecycle pair - `pause()` closes every bound
  listener under the same graceful drain `stop()` runs and remembers the
  bound port; `resume()` rebinds on that exact port with no fallbacks,
  and when another process took the port meanwhile it refuses with
  `IntakeBindException` naming the remembered port as taken while the
  pause state survives for a retry. The instance identity carries
  across: `BridgeInstanceInfo` (read via `server.instanceInfo`) names
  the actually bound port, a stable secure-random `instanceId` (32 hex,
  constant across pause/resume and restarts - the pinning identity),
  and the `protocolVersion` wire-contract constant
  (`BridgeInstanceInfo.bridgeProtocolVersion`). `start()` while paused
  supersedes the pause.
- API: the health page - `BridgeConfig.healthPath` (default off) arms
  a `GET` route that passes the standing gate (origin and Host gates,
  seat caps, the one admission step with its settle) and answers the
  accepted origin alone with literally `{"ok":true}` - no version
  number, no counters, no details, so the page can never be used to
  fingerprint the host; a non-accepted origin reads the standing
  refusal with no CORS echo. The page answers on the bridge's own
  listener only; disarmed, the path keeps its standing `405`.
- API: a bounded stop - `stop({Duration? timeout})` returns a
  `BridgeStopReport` (seats and orphan handlers still running at the
  return); with a timeout the whole drain - the graceful close, the
  seat wait, the orphan grace - is bounded by it, and a listener that
  misses the graceful close inside the deadline is force-closed. The
  live WebSocket channels close in parallel, each bounded by the
  deadline's remainder: a channel that misses its close inside the
  deadline never stretches the stop past it and is announced by count
  at the return. Every
  still-working orphan is retired at the stop's return: a restart never
  inherits the previous generation's orphans into its live-work budget,
  and they stay visible in the orphan counter until they settle.
- API: read-only counters - `LocalIntakeServer.counters` answers a
  `BridgeCounters` snapshot: active seats, working orphans across
  generations with the retired ones named, every rejection by wire code
  (counted at the single reply exit), and two overlapping tallies -
  protocol-shape rejections (the pre-admission gates the protection
  counter never sees) and pairing rejections (the pairing route plus
  the pairing-family codes off it).
- API: `onOrphanSettled` on the server - fired once per orphaned
  handler settlement, current-generation or retired alike; a throwing
  callback is contained with one telemetry error line and never breaks
  the wire or the drain.
- API: the cooperative cancel signal - `TrustedCommand.cancellation`
  carries a per-command `CommandCancelSignal` the handler may read; the
  intake fires it at the handler-budget expiry (the 504 moment) and at
  stop. A command built outside the intake carries the const
  never-cancelled instance. No client-disconnect detection is wired.
- Behavior: the periodic idle sweeps cover the three pairing maps -
  expired sessions, paired records (their id-index mirror leaving with
  them), and replay-cache entries leave on ordinary request traffic, at
  most once a second. A session swept by idleness answers
  `pair_code_invalid` for its code, while `pair_code_expired` stays the
  answer for a code past its 120-second life (both 403, both telling
  the page to pair again); records and replay are wire-invisible.
- Behavior: the token failure window is a signal about wrong guesses,
  never a refusal of the verified sender - the correct token is compared
  and accepted whatever the failure history, from any sender, with or
  without an `Origin` header, and a match clears the window. The
  wrong-guess budget is 5 wrong token attempts per 60-second window,
  per origin (originless attempts share one window): above it, further
  wrong tokens answer `429 token_locked` with the honest remaining wait,
  stamp nothing, and write one muted security line per second carrying
  the attempt count. `token_locked` is never produced for the correct
  token.
- API: `update()` refuses a configured token below the
  character-diversity floor (fewer than 8 distinct characters - a
  repeated-character token is guessable at a glance);
  `generateBridgeToken()` output always passes.
- Compatibility: a saved token below the diversity floor keeps loading
  and stays active at startup with one rotation warning -
  `updateFromSaved` refuses no legitimate saved state at upgrade; the
  refusal lives in `update()` at set time alone.
- API: a single admission step - `IntakeProtection.admit` answers one
  request with one `IntakeAdmission` record that carries the accepted
  route, the CORS echo decision, and the verbose-error decision,
  `TrustedCommand.admission` delivers that record to the host, and
  `intakeRejectionRegistry` is the single table behind every rejection
  code on the wire.
- API: the dedup surface - `TrustedCommand.dedupSource` derives the
  replay identity from the admission record (a paired proof names its
  pairing id, a matched token names a 16-hex fingerprint of itself -
  never the token, a trusted unix door names its socket, an
  origin-admitted request names its normalized origin; a hand-built
  command keeps its `source`), `BridgeConfig.commandDedup` arms or
  disarms the server-side ledger (`true` by default; `false` restores
  the previous wire letter for letter), and
  `IntakeAdmission.awaitsBodyProof` reports that a record holds a
  pairing proof whose signature half is still deferred - true before
  settle for a record built with `proofBodySha256` null after the
  pre-body checks cleared (staying true on a proven body), false after
  settle and for every verdict that needs no body. `IntakeProtection`
  also takes a `wallMs` clock: the pairing stamp freshness check and
  the replay entry age read ONE wall clock, injectable so a test drives
  clock jumps deterministically (the default stays the real wall
  clock; the command-dedup ledger keeps its own monotonic clock - it
  never compares a client stamp).
- Security: the dedup ledger's five codes are registry rows - the
  replay discipline answers `409 duplicate_in_flight` (a retry racing a
  running command), `409 duplicate_settled` (the command ran and
  settled; its reply was over the 4 KiB storage bound so only the
  verdict is kept - it never runs twice), and `409
  correlation_id_reused` (the same id arrived with a different request
  fingerprint - nothing runs and the stored entry stays), the saturating
  shares answer `503 ledger_full` (every entry in the source's 256
  share still running - the cap never evicts) and `503
  replay_memory_full` (the pairing replay memory is past its 4,096 cap
  with no eviction and a 1,024-per-pairing share refusing that pairing
  alone); `duplicate_in_flight` and `ledger_full` carry `Retry-After:
  1`, the pairing replay refusal carries the time to its governing
  oldest entry, and the flood never opens a replay window - a stamp
  outside the skew window refuses whatever its cache fate was.
- API: three public readers over the new facts -
  `IntakeProtection.pairingQualified(origin)` (the same qualification the
  pairing door reads: the list with its remembered always-allow consents,
  the bridge's own served origin while the local-pages option is armed,
  or the hardened allow-all shape - discovery deliberately absent) so a
  host can judge a page's pairing eligibility before it opens the door,
  `IntakeAdmission.provesBody(bodyBytes)` (true when the record's
  deferred pairing proof verifies over exactly these body bytes; false
  settles nothing, and a success is sticky for the record's life) so
  deferred-proof hosts verify at the moment the body is in hand, and
  `IntakeAdmission.awaitsBodyProof` (true from admission until the record
  settles when its pairing proof was built with `proofBodySha256` null
  after the pre-body checks cleared - it stays true on a proven body,
  and it is false after settle and for every verdict that needs no body:
  a token admission, a rejection, a proof verified in place) so a host
  driving `admit()` on its own server knows it owes the record a
  `provesBody` before `settle` - settle throws `StateError` on a record
  still awaiting its body proof.
- Behavior: a `413` over an unread body writes the reply and flushes
  before the write side closes - the sender reads the code even when it
  never stops sending, the seat frees at the reply, and the remaining
  body drains in the background within the existing discard limits.
- API: `update()` refuses a configured token the wire could never
  carry - a token over the header cap, like every token outside the
  generator shape above, throws at set time (a request carrying it
  could never pass `token_too_long`).
- Compatibility: a saved token over the cap boots the token layer inert
  with one loud rotation warning instead of silently never matching.
- Behavior: a `HEAD` response carries headers only - no JSON body on
  the wire.
- API: the allowlist port semantics are stated and pinned by a witness
  - an entry with an explicit port matches that port alone; a bare or
  wildcard entry matches the host on any port.
- API: the pairing route - `POST /pair` (only while pairing is armed)
  exchanges the displayed one-time code for the origin-bound token; its
  replies echo CORS for an origin the pairing policy qualifies, and for
  no one else - an unqualified requester gets no echo at all, so the
  browser blocks reading whatever the door answered (the code is the
  gate, and a vouched-for origin is what makes the door readable);
  while the host's confirmation question is open the door answers `202
  {"ok":true,"pending":true}` and the page re-sends the same code (see
  the breaking entry above); disarmed the path rides the ordinary
  non-root behavior, wire letter unchanged. The allowed CORS header
  list extends with
  `X-Bridge-Pairing` only while pairing is armed, and the single-value
  gate and the 256-byte length gate guard it there (`400
  duplicate_header`, `400 pairing_too_long`).
- API: the real-browser lab pairs a page end to end - a desktop
  Chrome/Chromium headlessly pairs with the displayed code, signs its
  command with WebCrypto (the same HMAC construction the server
  verifies), reads the reply, and sees the replay and the proofless
  page refused; `dart run tool/emulator_pairing_lab.dart` runs the same
  story against an emulator's browser over adb reverse, reading the
  verdicts from the page's report collector.
- Security: proof-of-possession for paired pages - under
  `requireOriginWithToken`, a page signs every request with HMAC-SHA-256
  (the package's internal digest primitives) over the pairing id, a
  millisecond wall-clock stamp, the method, the path, the
  correlation id, and the SHA-256 of the exact request body bytes
  (the canonical string's final line), and presents the proof in
  `X-Bridge-Pairing`: the raw
  paired token never travels after pairing day. On the HTTP door the
  proof verifies only after the body has been read, so a proof proves
  one body and nothing else and a failed verification answers the
  standing `403 token_required` leaving no trace - no replay stamp, no
  quota seat, no security line. The stamp accepts one
  minute of clock skew; a reused proof or a stale stamp answers `403
  pair_signature_replay` (the replay cache keys the full proof, so two
  different commands signed within the same millisecond never collide);
  verification compares constant-time, the
  origin binding is checked before any token verdict, and an unqualified
  origin never learns whether its proof was valid.
- Security: a command on a channel admitted by a pairing proof is
  signed one by one, and the door's echo is for the qualified alone.
  Every such command travels as a signed envelope -
  `{"pairing": "id.stamp.sig", "correlationId": "...", "body": "..."}`:
  the command text exactly as the HTTP bodies carry it, the correlation
  id mandatory because the proof signs it, and the proof signed over
  `WS`, the channel path, the correlation id, and the SHA-256 of the
  command bytes. Each message passes the full admission-and-settle step
  on its own: it counts into its origin's seat share and rate budget
  exactly like an HTTP command, a quota refusal arrives as one
  rejection frame and the channel stays open, a malformed envelope or a
  correlation id outside the allowed shape reads `bad_request`, a
  missing or wrong proof `token_required`, a replayed proof
  `pair_signature_replay`. The token-authenticated channel keeps its
  raw message wire unchanged.
- API: the pairing entrances refuse a disposed protection -
  `startPairing` and `pair` throw `StateError` after `dispose`, and
  `restorePairedOrigin` throws `ArgumentError` for a remainder above
  the paired-token age (24 hours) - a pairing never outlives the token
  age it was issued with, so a bigger remainder is a corrupt host
  timestamp rather than a binding; the exact age still restores.
- Compatibility: the per-question protection probes (`check`,
  `echoesCorsFor`, `verboseErrorsFor`, `noteRejection`, `logRejection`,
  and `normalize`) are deprecated in favor of the admission record;
  removal is planned for 0.3.0.
- Security: `OriginPolicy.requireOriginWithToken` (off by default - the
  default wire is unchanged) requires an admitted origin AND a token
  bound to it: a qualified origin without a valid token answers `403
  token_required`, and the token alone never admits - from an
  unqualified origin it is answered with the origin rejection alone, so
  a wrong-origin sender learns nothing about its token.
- Security: one site rotating subdomains of a single parent at any depth
  can no longer spend the whole new-question budget -
  `OriginPolicy.askFiresPerParentPerWindow` (off by default) bounds each
  parent domain's new questions - the parent is the host's last two
  labels - beside the global 10-per-10-minutes
  ceiling, its suppressed questions fire nothing and spend nothing from
  the global budget, so an unrelated origin keeps its question. A
  parent-budget-suppressed question reads its own code - `429
  origin_parent_rate_limited` with the honest `Retry-After` (the
  remainder of the parent's window) - so a page can tell "your site
  asked too much" from "a consent window is open"; the global ceiling
  still answers `origin_pending`, and with the option off (the default)
  the wire is unchanged. The code sits in `intakeRejectionRegistry` and
  the README wire tables, walked on the live wire like every other
  code. And at the 1,000-decision cap the oldest remembered deny is
  evicted before any always-allow decision, so a session full of denied
  origins never washes out the pages the user approved (a cap with no
  deny still evicts the oldest entry).
- API: `IntakeProtection.onQuestionClosed` - fired exactly once when a
  consent question window ends (the answer arrived, the host future
  threw, or the ask timeout closed it) with the normalized origin, so
  the host dialog closes without racing `askTimeout`;
  `onUnknownOrigin`'s signature is unchanged, budget-suppressed
  questions never signal, and `dispose()` closes the rest silently.
- API: the payload-contract options - seven `BridgeConfig` switches,
  **every one off by default, so the default wire is byte-identical to
  previous releases**; each carries enabled and disabled witnesses:
  - `strictPayloadItems` - a JSON command list (top-level or under a
    wrapper key) carrying a non-string or empty-string element refuses
    `400 invalid_payload_item` instead of the default silent drop of
    that element.
  - `requireValidJsonShape` - a body whose leading shape claims a JSON
    container (`{`/`[`) must scan structurally complete (every opener
    closed, every string terminated) or it answers `400
    malformed_json_shape` before decoding; quote-leading raw text is
    never scanned, so textual gateways are untouched.
  - `rejectInvalidJson` - a body sent as `application/json` that fails
    JSON decoding answers `400 invalid_json` instead of the default
    raw-text fallthrough; other content types keep the raw path.
  - `requireJsonBodies` (JSON-only mode) - the raw-text fallback refuses
    `400 non_json_body` whole: raw command text and JSON scalar bodies
    (number, boolean, null) alike; a JSON string body still serves. With
    `rejectInvalidJson` also on, a broken `application/json` body reads
    the more specific `invalid_json`.
  - `acceptHandlerRefusal` - a failed `CommandOutcome` carrying the new
    `refusalStatus` field (400..499) answers that client-error status
    with its code instead of the standing `500`; null keeps `500`, an
    out-of-range marker is ignored with one throttled warning, and with
    the option off the field is inert - the default stays `500`.
  - `maxErrorMessageLength` (0 = off, negative throws at construction) -
    the host error text echoed to trusted origins is capped on the wire
    to at most this many UTF-8 bytes, cut at a whole-character boundary
    (a multi-byte character is dropped whole, never split); the code and
    the reply shape are never touched.
  - `acceptBinaryBodies` - `application/octet-stream` joins the admitted
    media types and the raw bytes reach the handler as the new
    `TrustedCommand.binaryPayload` (`payloads` stays empty - a binary
    body is never JSON-parsed), with the command name riding the
    `X-Command` header into `TrustedCommand.headers` and joining the
    CORS allowed-header list while the option is on. The bytes sit under
    an internal named ceiling - 256 KiB, a fixed constant deliberately
    not an option - and a binary body over it answers `413
    payload_too_large` naming the binary cap; a binary body without its
    `X-Command` name - absent, blank, or with an empty body - answers
    `400 command_required` (the bridge delivers only named binary
    commands); below the ceiling a named file (image or PDF) travels
    with its command. Off, the type refuses `415` and the header list
    never offers `X-Command`.
- API: the four refusal codes (`invalid_payload_item`,
  `malformed_json_shape`, `invalid_json`, `non_json_body`) sit in
  `intakeRejectionRegistry` and the README wire tables, walked on the
  live wire like every other code; the handler-refusal statuses are
  handler-chosen outcomes and stay outside the registry by its contract,
  and `command_required` (the unnamed binary body) joins the same
  registry and tables with its own walk.
- API: the streaming reply - `BridgeConfig.allowStreamingReplies`
  (off by default) plus the request header `X-Bridge-Stream: events`
  turn one command into a `text/event-stream` reply: every handler
  progress report travels as one `event: progress` frame the page
  reads from the streamed body in call order (the sink is
  `TrustedCommand.progress`, non-null only for opted-in commands),
  and the handler's outcome travels as the final `event: result`
  frame carrying the standing reply contract - the same error codes,
  the same host-text verbosity and byte cap, and the same 64 KiB
  reply-data cap (`reply_data_too_large` refuses whole, never
  truncated). A progress report over the internal 64 KiB event cap
  ends the stream with `progress_data_too_large`, fires the command's
  cancel signal, and turns the sink inert. The page closing mid-stream
  reaches the handler as cancellation and leaves no seat nor socket.
  The header joins the CORS allowed-header list only while the option
  is on; the disarmed wire is letter identical to previous releases. A
  streamed command carries the same admission record the single-reply
  path delivers - `TrustedCommand.admission` on a streaming handler
  names the accepted route and the origin trust grade.
- API: the WebSocket channel - `BridgeConfig.wsPath` (null, off by
  default) opens a `dart:io` WebSocket on the host-chosen path. The
  handshake passes the same single admission step every request
  passes: origin, fetch metadata (the accepted shape is the browser's
  own websocket handshake - `Sec-Fetch-Mode: websocket` with
  `Sec-Fetch-Dest: websocket` or `Sec-Fetch-Dest: empty` - a real
  send method), host authority, and the seat caps - every refusal
  answers its standing wire code BEFORE the upgrade. The connection
  opens only
  after its first message carries a verified credential - the shared
  token or a paired origin-bound signature (`token_required` /
  `token_locked` / `pair_signature_replay` close with their literal
  codes) - within the auth deadline (10 seconds); an admitted origin
  without a credential in time is closed (`ws_auth_timeout`). Inbound
  messages are commands passing the same payload checks; replies are
  events shaped by the standing reply contract. The message cap
  (256 KiB) and transport ceiling (2 MiB) are fixed named constants:
  a message between them reads `ws_message_too_large` in a refusal
  frame, a frame over the ceiling is refused by `dart:io`'s own
  transformer before any payload byte buffers; silence past
  `BridgeConfig.idleTimeout` closes `ws_idle_timeout`; a heartbeat
  keeps NAT paths alive and cuts dead peers. One open connection
  holds one concurrency seat - the seat caps bound the live
  connections per origin exactly like the live commands; a stop
  closes the live channels inside its drain. The four channel codes
  (`ws_auth_timeout`, `ws_auth_invalid`, `ws_message_too_large`,
  `ws_idle_timeout`) and `progress_data_too_large` sit in
  `intakeRejectionRegistry` and both README wire tables, walked on
  their own wire like every other code. Every channel refusal counts
  exactly once in the per-code counters - the payload-shape paths and
  `server_busy` alike - the same contract the HTTP replies have.
- API: the host feed - `LocalIntakeServer.acceptHostFeed(...)` hands
  a message from a non-HTTP channel (an Android `WebMessageListener`
  callback, an iOS `WKScriptMessage`, a native client) to the same
  single admission step and the same payload checks, and returns an
  accepted `TrustedCommand` or the rejection with the standing wire
  codes. The origin travels with a required trust grade
  (`OriginTrustLevel`: `browserHeader`, `platformVerified` - the
  platform verified the origin itself - or `none`, an originless native
  client crossing by its token); the grade is recorded on the admission
  record (`IntakeAdmission.originTrust`) and never appears on any
  reply, and an origin with the `none` grade is refused loudly instead
  of posing as a browser header. A platform-verified origin carries no
  Fetch Metadata headers, so only the absence gates do not fire for
  that grade; every other check - origin form, policy, quotas, token
  layer, body limit, payload checks, the live-work budget - applies
  unchanged, and every rejection counts through the same rejection
  counter. The HTTP wire is letter identical to previous releases.
- API: `tool/native_messaging_adapter.dart` - a dependency-free
  reference native-messaging host for browser extensions: four
  little-endian length bytes then JSON on stdin, and the standing
  reply contract framed the same way on stdout. The extension origin
  comes from the adapter's own configuration (never from the message)
  and feeds the same admission step as a platform-verified origin; a
  frame declaring a length over the body cap is refused from the
  header alone and its body is never read.
- API: `LocalIntakeServer.handleHostRequest(request, hostPort: ...)`
  - the mount on an existing `dart:io` server: the host keeps its own
  `HttpServer` and its routing and forwards the requests the bridge
  owns to this entry, which processes each one through the full
  standing protection - the same gates in the same order, the same
  wire codes, and the reply written and cut over the detached socket
  exactly as the private listener does - and the local host
  authorities are computed from the host server's own port
  (`hostPort`), so a forwarded request's `Host` header passes the
  authority gate as it would on the private server. The default wire
  is letter identical to previous releases; the entry is called only
  where the host chooses to call it.
- Security: the mounted entry checks the remote peer itself, so a host
  bound to `0.0.0.0` does not break the package's loopback guarantee -
  a request whose remote address is not loopback is refused with the
  standing `403 blocked_by_protection` (no new wire code) by the first
  gate: no header is read, no log line is written, and no warning
  budget is spent; the rejection is counted only in the
  rejection-codes counter, an in-memory number that helps the host see
  the attempts, so a remote party cannot write into the bridge's
  security log; the denial is silent, the refusal carries a generated
  correlation id only, and the reply is cut over the detached socket;
  an IPv4-mapped IPv6 peer
  (`::ffff:127.0.0.1`, what a dual-stack host bind delivers for an
  IPv4 loopback caller) counts as loopback, and an unreadable peer
  fact refuses. The open-connection cap guards the bridge's own
  listener and has no fact to read on the mount; the seat budget binds
  there, and a mounted request mid-flight holds its seat inside
  `stop`'s drain exactly as on the private server.
- Security: the local page is readable by every program on the device
  - a plain `GET` with no browser headers reads it - so no pairing
  code, no token, and no secret belong in a local page; the pairing
  code is shown through the host's own channel (its screen, or its
  terminal), and the local-page documentation and example serve a
  status page, never a pairing-code page.
- API: `BridgeConfig.localPages` - the local pages, an optional
  page from memory for the host without a UI (a CLI tool, a service
  showing a status readout or its settings): pass the pages (a path,
  the content, the content type) and a `GET` on exactly those paths
  answers the page, while every other `GET` keeps its standing
  `405 method_not_allowed`. `null` - the default - keeps the option
  off with the wire letter identical, and nothing is ever read from
  the filesystem: the pages live in the host's memory, and serving a
  folder from disk is not part of this package. The pages answer on
  the bridge's own listener only.
- Security: the page reply carries a strict CSP (nothing loads from
  anywhere except the page's own inline script and style, and
  connections stay on the bridge's own origin via
  `connect-src 'self'`), `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`,
  and no CORS echo, so a foreign page cannot read it cross-origin.
  The page's own origin (the bound loopback origin in its
  `127.0.0.1` and `localhost` spellings) crosses the admission on
  its own explicit path (`IntakeAdmissionPath.bridgeOrigin`) - never
  through the allow-all mode - behind the same host-authority gate,
  browser send-method checks, listed quota, and seat caps as a
  listed origin, while any other loopback origin (another port
  included) stays refused exactly as before.
- API: the four protection presets - `BridgePresets.closed()`,
  `allowList(origins:)`, `tokenOnly(token:)`, and
  `mobile(token:, onPairingRequest:, origins:)` (the paired-host shape:
  the token plus `requireOriginWithToken` and pairing armed under the
  host's confirmation callback, which the preset requires). Each preset returns an `IntakeProtection` whose policy is
  exactly the shape its documentation names, none of them opens
  allow-all and none arms discovery, and the standing token validation
  runs at build time - a preset never arms a token the wire would
  refuse.
- API: `LocalIntakeServer.telemetry` and
  `LocalIntakeServer.correlationIdGenerator` are optional - the host
  passes nothing to get sensible defaults. Telemetry defaults to the
  line-writing `PrintTelemetry` (security warnings reach stderr;
  pass `SilentTelemetry` to hide them), and correlation ids default to
  an internal secure-random generator; an incoming `X-Correlation-Id`
  is still honored verbatim and never passes through the generator.
- API: `bin/bridge_demo.dart` - a token-only bridge a host can try
  from the command line in a minute (`dart bin/bridge_demo.dart`, or
  `dart run localhost_bridge:bridge_demo` from a depending project).
  It generates and prints its own token with the bound port, a ready
  `curl` carrying that token, and the stop method; it serves real
  commands with that token and refuses every argument beyond
  `--port <n>` loudly before anything binds - an allow-all or
  discovery opener cannot be passed to it.
- Compatibility: `IntakeProtection.updateFromSaved` is deprecated -
  build the `OriginPolicy` from your own saved settings and call
  `update(policy:, token:)`, which validates at set time instead of
  landing an unknown mode string on the closed default in silence; and
  `IntakeProtection.onRejected` is deprecated - refresh from the
  admission records you settle (a record with a non-null `rejection` is
  a rejection; the outside ones ride `IntakeAdmission.noteAuthorityReject`),
  or read the `rejectedCount` getter. Both keep working unchanged;
  removal is planned for 0.3.0.
- API: `ArrivalGuard` settles as an experimental host-side tool -
  it stays in the public API as a standalone meter you record arrival
  facts into and stays deliberately unwired from the server's admission
  path (the intake never calls it; the wire enforces its per-origin
  budgets without it).
- Security: the settle step re-checks the consumable admission facts on
  the live state - a one-time grant still present, a pairing proof's
  replay key still unused, the per-origin quota window and the token
  guess budget not yet full. A request admitted and then held before
  its acceptance gate (the host-owned telemetry measure is such a
  holder) settles into the standing refusal for the live state
  (`origin_pending`, `pair_signature_replay`, `origin_rate_limited`,
  or `token_locked`), so one allow-once grant accepts one request and
  one pairing proof passes once, whatever the concurrency. Records
  whose facts are unchanged settle exactly as before.
- Security: the TLS handshake window is closed at both ends - the
  whole handshake from accept to delivery is bounded by the transport
  deadline, so a client that completes its first record and then goes
  silent is cut on the wire at the deadline exactly like the never-
  started and the slow-dripping client, and `stop` reaps every socket
  still completing its handshake - pre-arming and armed alike - so the
  in-flight count returns to zero at the stop's return and every
  reaped socket is a counted cut.
- API: `BridgeConfig.tlsHandshakeTimeout` (default five seconds,
  bounds one to sixty seconds, `ArgumentError` outside at
  construction) bounds the TLS transport's whole-handshake window; the
  three TLS counters on `server.counters` are named
  `tlsHandshakesInFlight`, `tlsSocketsCut`, and
  `tlsHandshakesDelivered`; and while `maxOpenConnections` is on it
  counts in-flight TLS handshakes too.

## 0.1.3

- Security: an early rejection (405, a Host, shape or policy reject,
  415, a payload-shape reject, an OPTIONS preflight) no longer holds a
  concurrency seat: the connection is cut after the reply, and no
  request holds a seat past the request timeout before its handler
  starts.
- Security: the per-origin quota and token-failure window maps have an
  internal size cap.
- Security: a body carrying more than one payload wrapper key is refused
  with `400 unsupported_payload_shape` instead of running the first key
  alone.
- Security: an `Origin` that is not `scheme://host[:port]` is refused
  with `400 origin_malformed`, and the consent callback receives the
  normalized origin.
- Security: a listed origin sending a mismatched `Sec-Fetch-Mode` or
  `Sec-Fetch-Dest` is refused with `403 cross_site_blocked`.
- Security: an `X-Portal-Token` longer than 1,024 bytes is refused with
  `400 token_too_long`.
- Security: the `Origin` value in telemetry contexts is sanitized like
  the rejection log lines.
- A body the HTTP parser rejects is answered `400 bad_request` instead
  of `500 internal`.
- A POST to a path other than `/` logs a throttled warning; the request
  is still served.
- Intake warning lines are throttled to one per second, with the muted
  count on the next line.
- `ArrivalGuard` queues are bounded by their per-minute limits.
- Documentation: the token path and the availability model, re-verified
  browser and platform tables, a consent example page, two domain
  examples, and an attack-to-test index.

## 0.1.2

- Security: a long run of `/` characters in the `Origin` header no
  longer freezes the intake.
- Security: while the token failure window is locked, a failing
  handler's reply no longer carries the host's message, and no new
  consent question opens.
- An `Origin` header longer than 1,024 characters is refused with
  `400 origin_too_long`.
- `start()` called while `stop()` is still draining waits for it;
  after a failed start, `port` is `0`.
- Minimum Dart SDK lowered to 3.8.0 (Flutter 3.32.0).
- The protection log is no longer silent in the documented setup: the
  server builds its default protection with the server's own telemetry,
  and `start()` logs a warning when a protection passed in has no
  telemetry of its own, so the allow-all warning and the rejection
  lines reach the host log as documented.
- A late answer to an expired consent question can no longer override a
  newer decision for the same origin: answers apply only when they
  answer that origin's most recent question.
- Updating only the token no longer drops a pending consent answer: the
  consent generation advances only when origin decisions change, so an
  `allowAlways` answer given after a token update is still remembered.
- The per-origin rate-limit window no longer counts rejected attempts,
  so the window stays at quota length and `Retry-After` is computed
  from the real oldest entry. A client that honors `Retry-After` and
  waits it out is accepted on its next attempt.
- The request-body deadline is absolute: a single timer starts when the
  body read begins, and a body that completes after the limit answers
  `408` with the handler never invoked (the inter-chunk silence timeout
  is unchanged).
- Rejection log lines no longer carry the raw `Origin` value: the
  unlisted-origin reason is a fixed sentence and the origin stays in
  the sanitized `origin=` field, watch-mode lines included.
- A `TimeoutException` thrown by your handler reports as a plain `500`
  again: only the bridge's own handler budget produces `504`, so a
  deliberate handler timeout no longer counts the command as orphaned.
- The token path echoes CORS headers only for origins the origin policy
  would echo for, as the contract states; non-browser clients are
  unaffected.
- The example dedup ledger no longer drops a live entry when full:
  expired entries are swept first, and a ledger still at capacity
  refuses new commands with a `ledger_full` outcome (the work never
  starts) instead of repeating old work on a retry.
- Every non-loopback `extraHosts` entry now logs the DNS-rebinding
  opt-out warning at startup, dotless names and non-loopback IPv6
  addresses included; the loopback literals stay silent.
- A listener bound before a startup-step failure is closed instead of
  leaking past the fallback: `start()` closes the bound server and
  resets its state before trying the next port, so a failed startup
  leaves no live listener without a reference.
- The example's failure reply carries a fixed sentence - `The command
  failed; see the host log` - instead of the thrown error text, so
  environment detail from an exception never reaches the page.
- Documentation: platform tables are dated and sourced; what a
  browser page can use in this release, and accuracy fixes in the
  README and SECURITY.md.

## 0.1.1

- `429` replies that carry `Retry-After` (`origin_rate_limited`,
  `token_locked`) now echo the CORS headers of admitted origins, so the
  retrying page can read its rejection code and the honest wait instead
  of an opaque network error.
- `start()` rejects a double start through its returned future (the same
  `StateError` on every path), so `.catchError`, `then(onError:)`, and
  `await` inside `try/catch` all observe the rejection identically.
- `update()` validates the origin policy numbers up front: a non-positive
  `perOriginPerMinute` or `askTimeout` throws `ArgumentError` before
  anything is applied, so a failed update keeps the previous protection
  state intact.
- Rejection logs sanitize the logged `Origin` value: control characters
  are stripped and the value is capped, so a hostile header cannot forge
  log lines or bloat every throttled line.
- `413` now reaches the client on Linux and macOS: after the early
  rejection the reply is written to the raw socket and the unread
  remainder of the body is drained within bounded patience (about two
  seconds or four bodies, whichever comes first) before the connection
  closes, instead of closing over unread data - which those kernels
  answer with a reset that discarded the reply. A sender past the bounds
  keeps the immediate cut. The busy `503` reply stays an immediate cut
  on purpose: a saturated server spends no drain windows, so a dropped
  busy reply reads to the page as the retryable network error it already
  looks like.
- The 413 limit label reads `1 MiB`.
- Documentation honesty: lib docs describe a host logger, plain
  commands, and a local Dart app (no original-product vocabulary), test
  headers reference no repository tooling, two protection comments match
  the code and `SECURITY.md`, and the README dependency claims are
  exact.
- Documentation surface: browser support and host platform tables
  (reviewed 2026-11) — Safari and every iOS browser are unsupported
  (mixed content blocks `http://127.0.0.1` from `https` pages), Android
  reaches the bridge behind the Local Network Access prompt with the
  token layer as the practical requirement against forged local
  origins; a page-side JavaScript reference shows
  `targetAddressSpace: 'loopback'`, the `origin_pending` retry honoring
  the seconds-based `Retry-After`, 504 treated as an unknown outcome
  reconciled on `X-Correlation-Id`, a bounded
  `navigator.permissions.query({name: 'loopback-network'})`, and
  `allow="loopback-network"` (plus `allow-same-origin` under `sandbox`)
  for iframes; a 504 unknown-outcome callout opens the wire contract;
  the Arabic guide is now an explicit Arabic summary instead of
  claiming a full mirror; the allowlist contract states bare hosts
  match the host name on any port, the fourteen wire cases are one test
  replaying a corpus across three protection modes, and "trusted"
  commands mean admitted by the origin decision, never a validated
  payload; and `ArrivalGuard` is documented as a standalone host-side
  tool the server never calls, with its keep-or-remove decision
  deferred to a later release.
- Reporting: `SECURITY.md` now reflects reality — the package is
  published on pub.dev, the public repository is the single source of
  truth, and its private vulnerability reporting channel is the way to
  reach the maintainer.
- Packaging: the placeholder `homepage` is removed from `pubspec.yaml`
  so pub.dev shows the repository link, and the READMEs open with CI
  and pub.dev badges.
- Packaging: CI workflow files are excluded from the published archive
  via `.pubignore`, so the pub.dev archive lists package files only.

## 0.1.0

- Initial release. A localhost HTTP intake server on `127.0.0.1` that lets
  admitted web pages deliver origin-trusted, payload-untrusted commands to
  a local Dart app.
- CORS echo for admitted origins only (`Vary: Origin`, never `*`), DNS
  rebinding defense (Host must textually match the bound port's
  authorities), and duplicate-header rejection.
- Unified origin policy: closed by default; an allowlist of exact origins,
  bare hosts, and `*.domain` patterns; hardened allow-all (valid HTTPS
  origin + fetch-mode checks + per-origin rate limit); first-use consent
  through a host callback (`allowAlways`, `allowOnce`, `reject`,
  `dismissed`); an independent token layer for non-browser integrations;
  and a watch mode (`reportOnly`) that observes both per-origin quotas
  without rejecting.
- Resource limits: 1 MiB body cap, JSON structural-element cap (default
  10,000) and nesting-depth cap (default 32) counted in one pre-decode
  pass, concurrency seats with `503` (seats plus timed-out handlers are
  one live-work budget), per-request and idle timeouts, optional
  `handlerTimeout` freeing a seat with `504` (the command may still have
  run — deduplicate on `X-Correlation-Id` before retrying).
- Content types: POST bodies must carry `application/json` or `text/plain`
  (`BridgeConfig.allowedContentTypes`); hidden-HTML-form types are refused
  with `415 unsupported_media_type`. The browser-facing form defense is
  the fetch-mode hardening (`Sec-Fetch-Mode: cors`, `Sec-Fetch-Dest:
  empty`) — the content-type gate raises the floor for non-browser
  clients, and `OriginPolicy.requireFetchMetadata` (on by default)
  extends the shape checks to headerless requests from legacy browsers.
- Configuration honesty: `update()` changes only what you pass — updating
  the policy keeps the token, updating the token keeps the policy.
  Remembered consent answers are cleared only when the origin policy
  actually changes. A rejected token never appears in error messages.
  Stable error codes throughout; `SECURITY.md` documents the threat
  model, the residuals, and how to report a vulnerability.
