# Lesson — pairing_page.dart

What this example shows
-----------------------

Pairing is the door where the page's credential is its own proof of
possession, not a shared string - and no page pairs without the host's
own confirmation. The host arms pairing
(`IntakeProtection.enablePairing`, which now takes the required
`onPairingRequest` callback), opens a one-time session (`startPairing()`
at `example/pairing_page.dart:344`), and shows the six-digit code on
**its own channel** — the terminal print right below it in `main()`
(`example/pairing_page.dart:533`). The page sends that code with its
origin to `POST /pair`; the bridge asks the host exactly once with a
`PairingRequest` — the origin exactly as it arrived, plus `decideBy`,
the moment the prompt window must close. While the question is open the
page reads `202 {"ok":true,"pending":true}` and re-sends the same code
until the answer is ready: the host approves and the re-send delivers a
token bound to that origin plus a public pairing id, or the host
refuses (or the window closes unanswered) and the code reads
`403 pair_denied`. The example's prompt closes at `request.decideBy`,
so no window outlives its question. From then on the page never sends
the token raw again: every command carries an `X-Bridge-Pairing` proof —
HMAC-SHA-256 over `v1 / pairingId / stamp / METHOD / path /
correlationId / sha256(body)` (`pairProof` at
`example/pairing_page.dart:235`, the Dart translation of the WebCrypto
snippet in the README's pairing section) - the final line binds the
signature to the exact body bytes the request sends, so a proof proves
one body and nothing else.

The policy shape is the whole idea in one line: `allowed: [...],
requireOriginWithToken: true` (`example/pairing_page.dart:298`) — a
qualified origin without a proof reads `403 token_required`, and no
shared token exists in this example at all. The approval itself is the
host's decision and the host's responsibility: the callback shows the
origin and the sentence "if you did not start pairing from this site
just now, refuse".

How to run it
-------------

Self-check (no user, no fixed ports):

    dart run example/pairing_page.dart --self-check

Six wire checks from a real client: a wrong code reads
`pair_code_invalid`; the qualified origin without a proof reads
`token_required`; the correct code first reads `202 pending` with
`{"ok":true,"pending":true}` and no token; after the simulated host
approval the same code re-delivers a 64-hex token with a 16-hex pairing
id; the signed request crosses with `{"ok":true}`; the same proof
replayed reads `pair_signature_replay`. Each check prints a PASS line
and the run ends with `SELF-CHECK PASSED (6 checks)` and exit 0.

Interactive:

    dart run example/pairing_page.dart

It listens on `http://127.0.0.1:9340`, prints the pairing code on the
terminal, and waits for your page on `https://desk.example` (swap in
your real origin). A pairing attempt prints the confirmation question
on the terminal — the origin, the refusal sentence, and the moment the
window closes (`request.decideBy`) — and reads your y/N answer; no
answer by the deadline is a refusal. Ctrl+C stops it.

Where to look
-------------

- `example/pairing_page.dart:235` — `pairProof`: the canonical string
  (its final line is the body hash) and the exact header value the
  bridge verifies.
- `example/pairing_page.dart:276` — `_runSelfCheck`: the pairing
  journey over the wire, one check per step, through the real
  `202 pending` route.
- `example/pairing_page.dart:298` — the policy that makes a proof
  mandatory on the listed origin.
- `example/pairing_page.dart:306` — the `onPairingRequest` callback:
  the host question, its prompt window closing at `request.decideBy`.
- `example/pairing_page.dart:344` — `startPairing()`: the host shows
  the code where only the human reads it.
- `example/pairing_page.dart:35` — `_readApproval`: the interactive
  answer reader, a y/N line against the window deadline.

What it deliberately does not do
--------------------------------

- It does not show the pairing code on any served page. A local page is
  readable by every program on the device (a plain GET with no browser
  headers), so the code lives on the host's screen or terminal only.
- It does not share a static token. The paired token travels through
  the pairing door once and is never sent raw again — only its HMAC
  signature is.
- It does not accept a second command with a replayed proof; the
  self-check proves the refusal instead of assuming it.
- It does not keep a prompt open past its question: every window closes
  at the `PairingRequest.decideBy` the bridge names, and an answer that
  would arrive later is ignored by the bridge itself.
- It is not a browser page. The client here is a Dart HTTP client that
  plays the page's role, including carrying the page's proof math;
  the real page-side snippet lives in the README's pairing section.
- No TLS, no real credentials — abstract demo origin and
  demo commands only.
