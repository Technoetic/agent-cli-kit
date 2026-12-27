// Local-only. Measure a validated quantity crossing loopback after a warm read.
// Times exclude speech recognition, a real origin, synthesis and playout.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createVoiceSession, parseVoiceJson, startVoiceDaemon } from '../lib/index.mjs';

const { spec, response } = parseVoiceJson(readFileSync(new URL('../examples/voice/answer.json', import.meta.url)));
const session = createVoiceSession();
let reads = 0;
const daemon = await startVoiceDaemon({
  answerSpec: key => key === 'quantity' ? spec : null,
  upstream: async () => { reads++; return response; },
  freshSec: 60,
  idleTimeoutMs: 0,
});
const samples = [];
const target = { port: daemon.port, token: daemon.token, key: 'quantity' };
try {
  const warmup = await daemon.refresh('quantity');
  assert.equal(warmup.cached, true);
  for (let n = 0; n < 100; n++) {
    const start = performance.now();
    const turn = session.begin(0);
    const answer = await turn.queryDaemon(spec, target);
    assert.ok(turn.canSynthesize(answer) && turn.canStartPlayback(answer));
    assert.equal(answer.value, '20');
    assert.equal(answer.text, '이십 개입니다.');
    samples.push(performance.now() - start);
  }
  assert.equal(reads, 1);
  assert.equal(daemon.stats().freshHits, samples.length);
  samples.sort((a, b) => a - b);
  const ms = p => Number(samples[Math.ceil(p * samples.length) - 1].toFixed(3));
  console.log(JSON.stringify({
    scope: 'synthetic_warm_loopback_only', node: process.version, platform: process.platform,
    samples: samples.length, warmupReads: reads, originReadsDuringSample: 0,
    p50Ms: ms(0.5), p95Ms: ms(0.95), p99Ms: ms(0.99), maxMs: ms(1),
    callerAudioMeasured: false,
  }));
} finally {
  session.cancel();
  await daemon.close();
}
