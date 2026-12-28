# From one read to a spoken quantity

A caller asks how many pieces are available. A service returns **one row** containing **20 EA**. Speech should start with the measured value. The row count is useful for validation only.

## Run the synthetic example

Run from the extracted release root. No account, service or network is needed. Choose one runtime.

```sh
python -I -B python/agent_cli_voice.py answer --params-file examples/voice/answer.json
python -I -B python/agent_cli_voice.py plan --params-file examples/voice/plan.json
python -I -B python/agent_cli_voice.py score --params-file examples/voice/score.json
```

```sh
node bin/agent-cli-kit.mjs voice answer --params-file examples/voice/answer.json
node bin/agent-cli-kit.mjs voice plan --params-file examples/voice/plan.json
node bin/agent-cli-kit.mjs voice score --params-file examples/voice/score.json
```

Both runtimes accept one UTF-8 JSON document through `--params-file` or `--params-stdin`. Exit `0` indicates a valid result, `64` a usage error and `65` an invalid input or withheld quantity. Check `speakable` before reading text. A valid score may report zero successes.

The answer fixture returns the following compact result.

```json
{"contract":"agent-cli-kit/voice/answer/v1","ok":true,"speakable":true,"status":"ok","value":"20","unit":"EA","asOf":"2026-03-10","text":"이십 개입니다."}
```

An empty result with status `no_rows` produces the following output and exit `65`.

```json
{"contract":"agent-cli-kit/voice/answer/v1","ok":false,"speakable":false,"status":"no_rows"}
```

The wire format permits at most 4 MiB and 64 nested containers. Send fractions as quoted decimal strings and other numbers as safe integer literals. Duplicate object keys, exponent notation and unquoted decimals are rejected before use. For custom readers, decode original bytes with `parseVoiceJson` or `parse_voice_json`. An already parsed object cannot reveal discarded duplicate keys or a number rounded by another parser.

## Establish the expected answer

Build `spec` in trusted host code using the authenticated scope and a resolved question. Treat every source row and transcript as untrusted. The operator must supply the expected source date independently. A syntactically correct date alone cannot establish freshness. Check any finer-grained load timestamp and authorization at the adapter boundary. When a question has multiple possible subjects, ask for clarification before issuing a read.

| Input | Rule |
|---|---|
| `spec` | Exact `site`, `command`, `screen`, `id`, `asOf` (YYYY-MM-DD) and `unit`. Optional `locale` is `ko` or `en` (default). |
| `spec.fields` | Map `id`, `value` and `unit` to three distinct row keys. Defaults are the three literal names. Choose the correct quantity column in advance. |
| `response` | Require matching `site`, `command`, `screen` and `asOf`, `status: "ok"`, `count: 1` and one matching entry in `rows`. |
| Completeness | Reject nonempty notes, another page, truncation, partial results, stale data, an unsuccessful status and mismatched identity or unit. Map all service-specific warnings to these fields before projection. |
| Quantity | Use safe whole numbers or decimal strings with up to 12 integer and 6 fractional digits. Optional comma groups must contain three digits. Preserve fractions as strings on the wire. Zero is explicit. Missing, ambiguous and malformed values have no speech text. |
| Units | `EA`, `kg`, `g`, `m`, `mm`, `L`, `BOX` and `SET`. No conversions occur. |

[Inspect the complete input](../examples/voice/answer.json). Only validated number and unit templates enter speech. Never read labels, error details, notes or a row count as a quantity. When the result is withheld, give a nonnumeric explanation or ask for clarification and record the failed attempt.

## Plan from the end of speech

Carry one time origin through the entire turn. Set `elapsedMs` to the rounded-up time already spent on input transport, speech endpointing, recognition, intent resolution and queueing. Use a trusted monotonic clock. The defaults below are an example, to be calibrated on the actual audio path.

| Default reservation | Milliseconds |
|---|---:|
| Target from last spoken sound to first audible correct value | 1000 |
| Synthesis to first useful audio | 200 |
| Output transport and player buffering | 100 |
| Uncertainty and scheduling reserve | 150 |
| Projection and validation | 10 |
| Maximum lookup | 250 |

With `elapsedMs=380`, start synthesis by 550 ms and submit the audio for playback by 750 ms. Lookup can consume at most `min(250, 550 - 380 - 10) = 160` ms. At 540 ms there is no lookup time left. `canStart: false` prevents a new request. A timeout, acknowledgement or filler phrase earns no credit.

## Keep a resident worker

Start a worker outside the call path. Create a session per conversation. Start a turn once the subject is resolved. On interruption, immediately cancel the session and stop any queued or playing audio at the host. Each turn dispatches at most one lookup. Use the original accepted result for both checks. Recheck after every asynchronous step, especially before submitting audio.

### Python 3.12

From the source or release root the standard-library modules can be imported directly. The example exercises a resident worker using the same local fixture.

```python
import json
from pathlib import Path
from python.agent_cli_voice import VoiceSession

demo = json.loads(Path("examples/voice/answer.json").read_text(encoding="utf-8"))
session = VoiceSession()
turn = session.begin(380)
answer = turn.query(demo["spec"], lambda ms, current: demo["response"])
if turn.can_synthesize(answer):
    text = answer["text"]  # Hand this exact string to the synthesizer.
    if turn.can_start_playback(answer):  # Check again when audio is ready.
        print(text)
session.cancel()
```

A custom reader receives the remaining milliseconds and a revision check. Use both. The synchronous callback must enforce its own I/O timeout. A late result is discarded. A Python callback cannot forcibly stop a blocked resolver.

The optional `python.voice_reader.QuantityReader` is for a trusted, persistent host that already has a server-enforced read endpoint. It is independent of the generic GET/HEAD proxy. The following configuration is illustrative and contains no credential.

```python
from python.voice_reader import CallBudget, QuantityReader

def make_reader(read_secret, shared_budget):
    return QuantityReader(host="records.example.test", route="/readonly/query",
                          command="inventory", site="demo", screen="summary",
                          argument="part", credential=read_secret, budget=shared_budget)

budget = CallBudget(limit=10, window_seconds=60)
# In the trusted worker, initialize once with a local secret-store callback.
# reader = make_reader(read_secret, budget)
# answer = reader.read(session.begin(elapsed_ms), spec)
# reader.close()  # Worker shutdown, outside the time-critical path.
```

- Operator configuration fixes one hostname, HTTPS port 443, path, site, screen, command (`inventory`, `stock` or `item`) and identifier field. The only variable query argument is a validated identifier. No URL, header or credential comes from speech. Keep the callback in the trusted process and supply a short-lived read-scoped token.
- The wire request is a JSON POST such as `{"site":"demo","cmd":"inventory","args":{"part":"PART-007"}}`. The server must enforce read-only semantics and return the exact response envelope above. For a different service contract use a trusted adapter. Never turn this reader into a generic forwarding endpoint.
- Verify TLS, reuse one connection, reject redirects, enforce JSON and a response cap (default 4 MiB), and never retry automatically. One reader processes one request at a time. A busy reader refuses additional work. A timed-out worker can finish later and holds its slot until done. Socket cancellation cannot undo a request that reached the service.
- Reuse one local `CallBudget` per credential. Rate limits remain authoritative at the service. Numeric `Retry-After` on 429 and 503 pauses this local budget. Coordinate externally across processes. Shut down the reader when the scope or credential changes.

### Node.js 22.16 or later

```js
import { readFileSync } from 'node:fs'
import { createVoiceSession, createCallBudget, startVoiceDaemon } from './lib/index.mjs'

const { spec, response } = JSON.parse(readFileSync('examples/voice/answer.json', 'utf8'))
const daemon = await startVoiceDaemon({
  answerSpec: key => key === 'slot-a' ? spec : null,
  upstream: async () => response,
  callBudget: createCallBudget({ limit: 10, windowSec: 60 }),
  reserveCalls: 2,
  freshSec: 15
})
const session = createVoiceSession()
try {
  const turn = session.begin(380)
  const answer = await turn.queryDaemon(spec, {
    key: 'slot-a', port: daemon.port, token: daemon.token
  })
  if (turn.canSynthesize(answer) && turn.canStartPlayback(answer)) console.log(answer.text)
} finally {
  session.cancel()
  await daemon.close()
}
```

For a direct read use `await turn.query(spec, ({signal, budgetMs}) => read({signal, budgetMs}))`. Propagate cancellation and enforce the remaining time on every I/O step. Do not block the event loop. A synchronous overrun can be detected only once control returns.

Use a separate daemon per authenticated conversation. Keep its local token private and keys opaque. The trusted `answerSpec` resolver runs on each access. Unknown keys fail closed. The turn and daemon check the same item, unit, field mapping, site, command, screen, date and locale. That binding is a consistency check. Authentication still requires the per-session token. The session assigns each lookup an opaque turn ID so a correction cannot join an earlier in-flight read. On revocation invalidate affected keys, close the daemon, and purge pending audio.

Strict mode caches only projected quantities and refuses stale entries. The generic [brief mode](voice-agent.md) retains its snapshot behavior. Concurrent identical cold reads share one upstream request and the first dispatch deadline. A caller can shorten its own wait. When the last caller leaves, the daemon signals cancellation. Pass the same budget to the daemon and prewarmer to avoid double counting. Reserve capacity for foreground reads with `reserveCalls`. Rotate or limit prewarm keys to avoid starving less common queries.

## Score real calls separately

[The sample](../examples/voice/score.json) contains one on-time turn, one late turn and one failed turn. Its values are synthetic. Record one entry per attempt with no raw audio, transcript, identifier, quantity or credential in the timing file.

- Measure `firstValueMs` from the caller's last spoken sound to the audible onset of the first correct value. Measure `completeMs` through the end of the correct unit. Supply a nonnegative `uncertaintyMs`. Use one synchronized observation path and whole milliseconds.
- Require `status: "ok"`, `valueOk`, `unitOk`, `scopeOk` and `freshnessOk` all true, and `cancelled` and `previousSpeech` both false. Mark stale audio from a superseded turn as previous speech. Represent missing measurements and errors as failed records.
- An attempt meets the target when `firstValueMs + uncertaintyMs <= targetMs` and all correctness checks pass. `completeP95Ms` separately describes when callers hear the whole answer. For each percentile, the nearest rank uses **all attempts**. Invalid observations occupy the tail. Insufficient valid observations produce `null`. Report attempts, met, late and invalid alongside both percentiles.
- Test cold, warm, concurrent, corrected, throttled and unavailable cases separately. Preserve failures in the aggregate. Tool timings alone cannot establish a caller-side one-second guarantee.

## Speculative prefetch and barge-in (v0.11.0)

Both `lib/voice-session.mjs` and `python/agent_cli_voice.py` support opt-in lossless read-only speculative prefetch and barge-in spoken-prefix accounting with identical contracts:

- **Lossless prefetch:** Before speech ends, call `session.speculate(candidateSpec, fetchRow, { maxAgeMs })` (Python: `session.speculate(candidate_spec, fetch_row, max_age_ms=2000)`). A speculative fetch never synthesizes or plays audio. Once intent is finalized and `turn = session.begin(elapsedMs)` starts, call `turn.commitOrQuery(finalSpec, fetchRow)` (Python: `turn.commit_or_query(final_spec, fetch_row)`). When the canonical key (`answerSpecKey` / `answer_spec_key`) matches bit-for-bit within `maxAgeMs` and the turn's lookup budget, the prefetched row is projected identically to `turn.query()`; any mismatch or expiry aborts the speculation and falls back to `fetchRow`.
- **Barge-in accounting:** When a caller interrupts playback, call `turn.recordBargeIn({ spokenChars, interruptedAtMs })` (Python: `turn.record_barge_in(spoken_chars, interrupted_at_ms=...)`). The turn is invalidated immediately (`canSynthesize` and `canStartPlayback` return `false`), and the returned `agent-cli-kit/voice/barge-in/v1` record captures the exact Unicode code-point `spokenPrefix` and `truncated` flag.
- **Session stats & scoring:** `session.stats()` reports `speculations`, `speculativeHits`, `speculativeMisses`, `speculativeCancelled`, `speculativeCoalesced`, `bargeIns`, `backchannels`, and `renderedCommits`. In `voice score` / `scoreVoiceTurns` / `score_voice_turns`, turns may optionally carry `speculative` (`"hit"` | `"miss"` | `"none"`) and `bargeIn` (`true` | `false`); when present, the score adds integer-only `speculative: { hits, misses, none, hitRateBps }` and `bargeInCount` (remaining 100% compatible with `parseVoiceJson` and unchanged when omitted).

## Heartbeat multi-slot pool, backchannel & rendered-audio prefix (v0.12.0)

Both `lib/voice-session.mjs` and `python/agent_cli_voice.py` add opt-in full-duplex and multi-candidate speculative extensions with identical contracts:

- **Heartbeat multi-slot speculative pool (`arXiv:2610.26233`):** Pass `maxSpeculativeSlots` (Node) / `max_speculative_slots` (Python) in `1..8` (default `1` keeps `v0.11.0` single-slot cancellation). With `2..8` slots, partial utterance updates retain concurrent read-only prefetches, coalesce duplicate keys via singleflight (`coalesced: true`, `speculativeCoalesced` counter), and evict the oldest slot (LRU) only when full.
- **Backchannel vs barge-in separation (`arXiv:2609.20995`):** Call `turn.recordBackchannel({ text, atMs })` (Python: `turn.record_backchannel(text="", at_ms=None)`) for brief listener acknowledgments (`"uh-huh"`, `"네"`). Returns `agent-cli-kit/voice/backchannel/v1` with `cancelled: false`, keeping the active turn valid (`canSynthesize` and `canStartPlayback` remain `true`).
- **Rendered-audio durable history (`arXiv:2609.20995`):** Call `turn.commitRenderedPrefix({ spokenChars, atMs })` (Python: `turn.commit_rendered_prefix(spoken_chars, at_ms=None)`) when the audio sink confirms playback progress. Returns `agent-cli-kit/voice/rendered/v1` with exact code-point `durableText`, `complete`, and `truncated` without cancelling the turn so unplayed audio never leaks into conversation history.

Run `npm run verify` and `python -I -B python/test_voice.py` to check both runtimes. Only the parity test needs both installations. Run `node scripts/bench-voice-answer.mjs` for 100 warm loopback reads of the synthetic answer. It records local processing and IPC only. The result explicitly marks caller audio as unmeasured.
