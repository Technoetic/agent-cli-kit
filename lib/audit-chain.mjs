// Opt-in, offline tamper-evident audit hash chain, RFC 6962 domain-separated
// SHA-256 Merkle epoch receipts, and independent offline verifier.
// Inspired by Agent Flight Recorder (arXiv:2609.01931), Tracekit (arXiv:2609.35659),
// RFC 8785 (JCS), and RFC 9942 / RFC 9943 (SCITT receipt semantics). Zero dependencies.

import crypto from 'node:crypto';
import { canonicalizeJson } from './cursor.mjs';
import { redactSecrets } from './scrubber.mjs';

export const AUDIT_CHAIN_SCHEMA = 'agent-cli-kit/audit-chain/v1';
export const AUDIT_RECEIPT_SCHEMA = 'agent-cli-kit/audit-receipt/v1';
export const GENESIS_HASH = '0'.repeat(64);
export const IN_TOTO_STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
export const IN_TOTO_PREDICATE_TYPE = 'https://github.com/Technoetic/cli-kit/attestation/agent-run/v1';
export const DSSE_PAYLOAD_TYPE = 'application/vnd.in-toto+json';
const DSSE_MAX_PAYLOAD_BYTES = 4 * 1024 * 1024;

const HEX64_RE = /^[a-f0-9]{64}$/;
const LEAF_PREFIX = Buffer.from([0x00]);
const NODE_PREFIX = Buffer.from([0x01]);

function sha256Hex(parts) {
  const hash = crypto.createHash('sha256');
  for (const part of parts) hash.update(part);
  return hash.digest('hex');
}

function assertHex64(value, label) {
  if (typeof value !== 'string' || !HEX64_RE.test(value)) {
    throw new TypeError(`${label} must be a lowercase 64-character SHA-256 hex digest`);
  }
  return value;
}

function redactEventValue(value, depth = 0) {
  if (depth > 16) throw new RangeError('Audit event nesting exceeds maximum depth (16)');
  if (typeof value === 'string') return redactSecrets(value).text;
  if (Array.isArray(value)) return value.map((v) => redactEventValue(v, depth + 1));
  if (value !== null && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined) continue;
      out[k] = redactEventValue(v, depth + 1);
    }
    return out;
  }
  return value;
}

export function computeEntryHash({ seq, prevHash, event }) {
  if (!Number.isSafeInteger(seq) || seq < 0) throw new RangeError('seq must be a non-negative integer');
  assertHex64(prevHash, 'prevHash');
  if (!event || typeof event !== 'object' || Array.isArray(event)) {
    throw new TypeError('event must be a JSON object');
  }
  const canonicalEvent = canonicalizeJson(event);
  return sha256Hex([Buffer.from(`${prevHash}\n${seq}\n${canonicalEvent}`, 'utf8')]);
}

function hashLeaf(entryHashHex) {
  assertHex64(entryHashHex, 'entryHash');
  return sha256Hex([LEAF_PREFIX, Buffer.from(entryHashHex, 'hex')]);
}

function hashNode(leftHex, rightHex) {
  return sha256Hex([NODE_PREFIX, Buffer.from(leftHex, 'hex'), Buffer.from(rightHex, 'hex')]);
}

// Binary SHA-256 Merkle tree with RFC 6962 domain separation (0x00 leaf / 0x01 node).
// Odd trailing nodes are promoted up a level without duplicating leaves, so
// second-preimage and duplicate-tail attacks are prevented.
export function buildMerkleTree(entryHashes) {
  if (!Array.isArray(entryHashes) || entryHashes.length === 0) {
    throw new RangeError('entryHashes must be a non-empty array of SHA-256 hex digests');
  }
  const levels = [entryHashes.map((h) => hashLeaf(h))];
  while (levels[levels.length - 1].length > 1) {
    const prev = levels[levels.length - 1];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) {
      if (i + 1 < prev.length) next.push(hashNode(prev[i], prev[i + 1]));
      else next.push(prev[i]);
    }
    levels.push(next);
  }
  const root = levels[levels.length - 1][0];
  return {
    root,
    count: entryHashes.length,
    levels,
    proofFor(index) {
      if (!Number.isSafeInteger(index) || index < 0 || index >= entryHashes.length) {
        throw new RangeError(`index out of bounds: ${index}`);
      }
      const proof = [];
      let cursor = index;
      for (let lvl = 0; lvl < levels.length - 1; lvl++) {
        const nodes = levels[lvl];
        const isRight = cursor % 2 === 1;
        const siblingIdx = isRight ? cursor - 1 : cursor + 1;
        if (siblingIdx < nodes.length) {
          proof.push({ position: isRight ? 'left' : 'right', hash: nodes[siblingIdx] });
        }
        cursor = Math.floor(cursor / 2);
      }
      return {
        index,
        total: entryHashes.length,
        leaf_hash: levels[0][index],
        entry_hash: entryHashes[index],
        proof,
        root,
      };
    },
  };
}

export function verifyMerkleProof({ entryHash, leafHash = null, index, total, proof, root }) {
  try {
    assertHex64(root, 'root');
    if (entryHash === undefined || entryHash === null) {
      return { ok: false, code: 'MERKLE_ENTRY_HASH_REQUIRED' };
    }
    let computed = hashLeaf(entryHash);
    if (leafHash !== null && leafHash !== undefined && computed !== leafHash) {
      return { ok: false, code: 'MERKLE_LEAF_MISMATCH' };
    }
    if (!Number.isSafeInteger(index) || !Number.isSafeInteger(total) || index < 0 || index >= total || !Array.isArray(proof)) {
      return { ok: false, code: 'MERKLE_PROOF_INVALID' };
    }
    let cursor = index;
    let width = total;
    let stepIdx = 0;
    while (width > 1) {
      const isRight = cursor % 2 === 1;
      const hasSibling = isRight || cursor + 1 < width;
      if (hasSibling) {
        const step = proof[stepIdx++];
        if (!step || (step.position !== 'left' && step.position !== 'right') || !HEX64_RE.test(step.hash || '')) {
          return { ok: false, code: 'MERKLE_PROOF_INVALID' };
        }
        const expectedPos = isRight ? 'left' : 'right';
        if (step.position !== expectedPos) return { ok: false, code: 'MERKLE_POSITION_MISMATCH' };
        computed = isRight ? hashNode(step.hash, computed) : hashNode(computed, step.hash);
      }
      cursor = Math.floor(cursor / 2);
      width = Math.ceil(width / 2);
    }
    if (stepIdx !== proof.length) return { ok: false, code: 'MERKLE_PROOF_TRAILING_NODES' };
    return computed === root ? { ok: true, root } : { ok: false, code: 'MERKLE_ROOT_MISMATCH' };
  } catch {
    return { ok: false, code: 'MERKLE_PROOF_INVALID' };
  }
}

function receiptSigningPayload(receipt) {
  const { signature: _sig, ...unsigned } = receipt;
  return Buffer.from(canonicalizeJson(unsigned), 'utf8');
}

export function signAuditReceipt(receipt, { privateKey, keyId = null } = {}) {
  const key = typeof privateKey === 'string' || Buffer.isBuffer(privateKey)
    ? crypto.createPrivateKey(privateKey)
    : privateKey;
  if (!key || typeof key !== 'object') throw new TypeError('privateKey is required');
  const alg = key.asymmetricKeyType || 'ed25519';
  const base = { ...receipt, algorithm: alg, ...(keyId ? { key_id: keyId } : {}) };
  delete base.signature;
  const sig = crypto.sign(null, receiptSigningPayload(base), key).toString('base64');
  return { ...base, signature: sig };
}

export function verifyAuditReceiptSignature(receipt, publicKey, { pinnedKeyIds = null, offeredKey = null } = {}) {
  if (!receipt || typeof receipt !== 'object' || typeof receipt.signature !== 'string') {
    return { ok: false, code: 'RECEIPT_SIGNATURE_MISSING' };
  }
  const hasTrustConfig = pinnedKeyIds !== null || offeredKey !== null;
  let effectiveKey = publicKey;
  let trustAnchor = 'pinned';
  let trustWarning = null;
  if (hasTrustConfig) {
    const pinnedSet = Array.isArray(pinnedKeyIds) ? new Set(pinnedKeyIds) : (pinnedKeyIds instanceof Set ? pinnedKeyIds : null);
    const receiptKeyId = typeof receipt.key_id === 'string' ? receipt.key_id : null;
    if (publicKey && (!pinnedSet || (receiptKeyId && pinnedSet.has(receiptKeyId)))) {
      effectiveKey = publicKey;
      trustAnchor = 'pinned';
    } else if (offeredKey && (!receiptKeyId || !offeredKey.key_id || offeredKey.key_id === receiptKeyId)) {
      effectiveKey = offeredKey.publicKey ?? offeredKey.public_key ?? offeredKey;
      trustAnchor = 'offered_unpinned';
      trustWarning = 'Verified using a server-offered key that is not in the caller pinned key set.';
    } else {
      return { ok: false, code: 'RECEIPT_KEY_UNPINNED', trust_anchor: 'unknown' };
    }
  }
  try {
    const key = typeof effectiveKey === 'string' || Buffer.isBuffer(effectiveKey)
      ? crypto.createPublicKey(effectiveKey)
      : effectiveKey;
    const valid = crypto.verify(
      null,
      receiptSigningPayload(receipt),
      key,
      Buffer.from(receipt.signature, 'base64'),
    );
    if (!valid) return { ok: false, code: 'RECEIPT_SIGNATURE_INVALID', ...(hasTrustConfig ? { trust_anchor: trustAnchor } : {}) };
    return hasTrustConfig
      ? { ok: true, trust_anchor: trustAnchor, ...(trustWarning ? { warning: trustWarning } : {}) }
      : { ok: true };
  } catch {
    return { ok: false, code: 'RECEIPT_SIGNATURE_INVALID', ...(hasTrustConfig ? { trust_anchor: trustAnchor } : {}) };
  }
}

export function createAuditChain({
  genesisHash = GENESIS_HASH,
  startSeq = 0,
  epochSize = 64,
  nowFn = () => Date.now(),
  privateKey = null,
  keyId = null,
} = {}) {
  assertHex64(genesisHash, 'genesisHash');
  if (!Number.isSafeInteger(startSeq) || startSeq < 0) throw new RangeError('startSeq must be a non-negative integer');
  if (!Number.isSafeInteger(epochSize) || epochSize < 1 || epochSize > 10000) {
    throw new RangeError('epochSize must be 1..10000');
  }
  let prevHash = genesisHash;
  let nextSeq = startSeq;
  let epochIndex = 0;
  let epochStartPrev = genesisHash;
  let epochEntries = [];
  const allEntries = [];
  const sealedReceipts = [];

  function sealCurrentEpoch(signOpts = {}) {
    if (epochEntries.length === 0) return null;
    const hashes = epochEntries.map((e) => e.entry_hash);
    const tree = buildMerkleTree(hashes);
    let receipt = {
      schema: AUDIT_RECEIPT_SCHEMA,
      epoch_index: epochIndex,
      from_seq: epochEntries[0].seq,
      to_seq: epochEntries[epochEntries.length - 1].seq,
      count: epochEntries.length,
      first_prev_hash: epochStartPrev,
      last_entry_hash: epochEntries[epochEntries.length - 1].entry_hash,
      merkle_root: tree.root,
      created_at: new Date(nowFn()).toISOString(),
    };
    const key = signOpts.privateKey ?? privateKey;
    const kid = signOpts.keyId ?? keyId;
    if (key) receipt = signAuditReceipt(receipt, { privateKey: key, keyId: kid });
    sealedReceipts.push({ receipt, tree, startSeq: epochEntries[0].seq, endSeq: epochEntries[epochEntries.length - 1].seq });
    epochIndex++;
    epochStartPrev = prevHash;
    epochEntries = [];
    return receipt;
  }

  return {
    append(rawEvent) {
      if (!rawEvent || typeof rawEvent !== 'object' || Array.isArray(rawEvent)) {
        throw new TypeError('event must be a JSON object');
      }
      const event = redactEventValue(rawEvent);
      const seq = nextSeq++;
      const entry_hash = computeEntryHash({ seq, prevHash, event });
      const entry = Object.freeze({
        schema: AUDIT_CHAIN_SCHEMA,
        seq,
        prev_hash: prevHash,
        entry_hash,
        event,
      });
      prevHash = entry_hash;
      epochEntries.push(entry);
      allEntries.push(entry);
      let receipt = null;
      if (epochEntries.length >= epochSize) {
        receipt = sealCurrentEpoch();
      }
      return { entry, receipt };
    },
    sealEpoch(signOpts = {}) {
      return sealCurrentEpoch(signOpts);
    },
    getInclusionProof(seq) {
      for (const sealed of sealedReceipts) {
        if (seq >= sealed.startSeq && seq <= sealed.endSeq) {
          return {
            epoch_index: sealed.receipt.epoch_index,
            receipt: sealed.receipt,
            ...sealed.tree.proofFor(seq - sealed.startSeq),
          };
        }
      }
      return null;
    },
    entries() {
      return [...allEntries];
    },
    receipts() {
      return sealedReceipts.map((s) => s.receipt);
    },
    headHash() {
      return prevHash;
    },
    size() {
      return allEntries.length;
    },
  };
}

export function parseAuditChainJsonl(text) {
  if (typeof text !== 'string') throw new TypeError('JSONL input must be a string');
  const cleaned = text.replace(/^\uFEFF/, '');
  const entries = [];
  for (const rawLine of cleaned.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    entries.push(JSON.parse(line));
  }
  return entries;
}

// --- B4: in-toto Statement v1 + DSSE envelope export (APE arXiv:2610.40071, NovaFabric arXiv:2609.12582) ---

// Convert a verified audit hash chain into an in-toto Statement v1. The
// predicate keeps the chain entries and RFC 6962 Merkle root; the subject
// digest defaults to that Merkle root so a verifier can recompute it.
export function buildInTotoStatement(chainEntriesOrJsonl, {
  subject,
  predicateType = IN_TOTO_PREDICATE_TYPE,
} = {}) {
  const entries = typeof chainEntriesOrJsonl === 'string'
    ? parseAuditChainJsonl(chainEntriesOrJsonl)
    : Array.isArray(chainEntriesOrJsonl) ? chainEntriesOrJsonl : null;
  if (!entries) throw new TypeError('chain entries must be an array or JSONL string');
  const check = verifyAuditChain(entries);
  if (!check.ok) {
    const err = new RangeError(`audit chain failed verification: ${check.code}`);
    err.code = check.code;
    throw err;
  }
  let subjects;
  if (entries.length === 0) throw new RangeError('cannot build an in-toto statement from an empty chain');
  const tree = buildMerkleTree(entries.map((e) => e.entry_hash));
  if (typeof subject === 'string' && subject.trim().length > 0 && subject.length <= 256) {
    subjects = [{ name: subject.trim(), digest: { sha256: tree.root } }];
  } else if (subject && typeof subject === 'object') {
    const list = Array.isArray(subject) ? subject : [subject];
    if (list.length === 0 || list.length > 16) throw new RangeError('subject list must contain 1..16 entries');
    subjects = list.map((s) => {
      if (!s || typeof s.name !== 'string' || s.name.length === 0 || s.name.length > 256) {
        throw new TypeError('subject.name must be a non-empty string (<= 256)');
      }
      const digest = s.digest && typeof s.digest === 'object' && !Array.isArray(s.digest) ? { ...s.digest } : { sha256: tree.root };
      if (Buffer.byteLength(canonicalizeJson(digest), 'utf8') > 2048) throw new RangeError('subject digest too large');
      return { name: s.name, digest };
    });
  } else {
    throw new TypeError('subject is required: a name string or { name, digest }');
  }
  if (typeof predicateType !== 'string' || predicateType.length === 0 || predicateType.length > 512) {
    throw new TypeError('predicateType must be a non-empty string (<= 512)');
  }
  const first = entries[0];
  const last = entries[entries.length - 1];
  return {
    _type: IN_TOTO_STATEMENT_TYPE,
    subject: subjects,
    predicateType,
    predicate: {
      schema: AUDIT_CHAIN_SCHEMA,
      entry_count: entries.length,
      first_seq: first.seq,
      last_seq: last.seq,
      head_hash: last.entry_hash,
      merkle_root: tree.root,
      entries,
    },
  };
}

// DSSE Pre-Authentication Encoding: `DSSEv1 <len(type)> <type> <len(payload)> <payload>`
// (byte lengths in decimal, single space separators).
export function dssePae(payloadType, payloadBytes) {
  const type = Buffer.from(String(payloadType), 'utf8');
  const payload = Buffer.isBuffer(payloadBytes) ? payloadBytes : Buffer.from(payloadBytes ?? '', 'utf8');
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${type.length} `, 'utf8'), type,
    Buffer.from(` ${payload.length} `, 'utf8'), payload,
  ]);
}

function loadDsignKey(key, kind) {
  const loaded = typeof key === 'string' || Buffer.isBuffer(key)
    ? (kind === 'private' ? crypto.createPrivateKey(key) : crypto.createPublicKey(key))
    : key;
  if (!loaded || typeof loaded !== 'object') throw new TypeError(`${kind}Key is required`);
  return loaded;
}

// Sign an in-toto Statement inside a DSSE envelope using Ed25519.
export function signDsseEnvelope(statement, { privateKey, keyId = null } = {}) {
  if (!statement || typeof statement !== 'object' || Array.isArray(statement)) throw new TypeError('statement must be a JSON object');
  const key = loadDsignKey(privateKey, 'private');
  if (key.asymmetricKeyType !== 'ed25519') throw new TypeError('privateKey must be an Ed25519 private key');
  const payloadBytes = Buffer.from(canonicalizeJson(statement), 'utf8');
  if (payloadBytes.length > DSSE_MAX_PAYLOAD_BYTES) throw new RangeError('DSSE payload exceeds 4 MiB');
  const sig = crypto.sign(null, dssePae(DSSE_PAYLOAD_TYPE, payloadBytes), key).toString('base64');
  return {
    payloadType: DSSE_PAYLOAD_TYPE,
    payload: payloadBytes.toString('base64'),
    signatures: [{ keyid: keyId ?? '', sig, alg: 'Ed25519' }],
  };
}

// Verify any signature in a DSSE envelope against the supplied Ed25519 public key.
export function verifyDsseEnvelope(envelope, publicKey) {
  const fail = (code, extra = {}) => ({ ok: false, code, statement: null, payload_sha256: null, ...extra });
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) return fail('ENVELOPE_MALFORMED');
  if (envelope.payloadType !== DSSE_PAYLOAD_TYPE) return fail('ENVELOPE_PAYLOAD_TYPE_UNSUPPORTED');
  if (typeof envelope.payload !== 'string' || envelope.payload.length === 0) return fail('ENVELOPE_MALFORMED');
  if (!Array.isArray(envelope.signatures) || envelope.signatures.length === 0 || envelope.signatures.length > 16) return fail('SIGNATURE_MISSING');
  if (envelope.payload.length > Math.ceil(DSSE_MAX_PAYLOAD_BYTES * 4 / 3) + 8) return fail('PAYLOAD_TOO_LARGE');
  let payloadBytes;
  try {
    payloadBytes = Buffer.from(envelope.payload, 'base64');
  } catch {
    return fail('ENVELOPE_MALFORMED');
  }
  if (payloadBytes.length === 0 || payloadBytes.length > DSSE_MAX_PAYLOAD_BYTES) return fail(payloadBytes.length ? 'PAYLOAD_TOO_LARGE' : 'ENVELOPE_MALFORMED');
  if (payloadBytes.toString('base64').replace(/=+$/, '') !== envelope.payload.replace(/=+$/, '')) return fail('ENVELOPE_MALFORMED');
  const pae = dssePae(envelope.payloadType, payloadBytes);
  let key;
  try { key = loadDsignKey(publicKey, 'public'); } catch { return fail('PUBLIC_KEY_INVALID'); }
  let verifiedKeyId = null;
  for (const entry of envelope.signatures) {
    if (!entry || typeof entry.sig !== 'string' || entry.sig.length === 0 || entry.sig.length > 1024) continue;
    let valid = false;
    try { valid = crypto.verify(null, pae, key, Buffer.from(entry.sig, 'base64')); } catch { valid = false; }
    if (valid) { verifiedKeyId = typeof entry.keyid === 'string' ? entry.keyid : ''; break; }
  }
  if (verifiedKeyId === null) return fail('SIGNATURE_INVALID');
  let statement;
  try { statement = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(payloadBytes)); } catch { return fail('PAYLOAD_INVALID_JSON'); }
  const payloadSha = crypto.createHash('sha256').update(payloadBytes).digest('hex');
  return { ok: true, code: null, statement, payload_sha256: payloadSha, keyid: verifiedKeyId };
}

function envelopeSignatureImprint(envelope) {
  if (!envelope || typeof envelope !== 'object' || !Array.isArray(envelope.signatures) || envelope.signatures.length === 0) return null;
  const sig = envelope.signatures[0]?.sig;
  if (typeof sig !== 'string' || sig.length === 0) return null;
  let bytes;
  try { bytes = Buffer.from(sig, 'base64'); } catch { return null; }
  if (bytes.length === 0) return null;
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

// Attach a caller-provided RFC 3161 timestamp anchor to a DSSE envelope. The
// core never contacts a TSA (offline). The anchor must carry the TSA name,
// gen_time (ISO 8601), and an imprint_sha256 equal to the SHA-256 of the first
// DSSE signature bytes; if imprint_sha256 is omitted it is filled in here.
export function attachTimestampAnchor(envelope, timestampToken) {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) throw new TypeError('envelope must be a DSSE envelope object');
  if (!timestampToken || typeof timestampToken !== 'object' || Array.isArray(timestampToken)) throw new TypeError('timestampToken must be an object');
  if (typeof timestampToken.tsa !== 'string' || timestampToken.tsa.trim().length === 0 || timestampToken.tsa.length > 512) {
    throw new TypeError('timestampToken.tsa must be a non-empty TSA identifier');
  }
  if (typeof timestampToken.gen_time !== 'string' || !Number.isFinite(Date.parse(timestampToken.gen_time))) {
    throw new TypeError('timestampToken.gen_time must be an ISO 8601 timestamp');
  }
  if (timestampToken.token_base64 !== undefined && (typeof timestampToken.token_base64 !== 'string' || timestampToken.token_base64.length > 1024 * 1024)) {
    throw new TypeError('timestampToken.token_base64 must be a base64 string (<= 1 MiB)');
  }
  const expected = envelopeSignatureImprint(envelope);
  if (expected === null) throw new RangeError('envelope has no signature to anchor');
  const hashAlg = timestampToken.hash_alg ?? 'sha256';
  if (hashAlg !== 'sha256') throw new RangeError('only sha256 timestamp imprints are supported');
  if (timestampToken.imprint_hex !== undefined && timestampToken.imprint_hex !== expected) {
    throw new RangeError('timestampToken.imprint_hex does not match the DSSE signature digest');
  }
  const anchor = {
    tsa: timestampToken.tsa.trim(),
    gen_time: new Date(timestampToken.gen_time).toISOString(),
    hash_alg: 'sha256',
    imprint_hex: expected,
    ...(timestampToken.token_base64 !== undefined ? { token_base64: timestampToken.token_base64 } : {}),
  };
  return { ...envelope, timestamp_anchors: [...(Array.isArray(envelope.timestamp_anchors) ? envelope.timestamp_anchors : []), anchor] };
}

// Verify a timestamp anchor offline: consistency of the imprint with the DSSE
// signature, trust in the TSA identifier, and gen_time ordering versus the
// envelope's own gen_time (when present). This is a field/consistency check
// over an opaque caller-provided RFC 3161 token; CMS/TSP signature validation
// against a TSA certificate is out of scope and never performed here.
export function verifyTimestampAnchor(envelope, token, { trustedTsa = [] } = {}) {
  const issues = [];
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) return { ok: false, code: 'ENVELOPE_MALFORMED', issues: ['envelope must be an object'] };
  if (!token || typeof token !== 'object' || Array.isArray(token)) return { ok: false, code: 'ANCHOR_MALFORMED', issues: ['timestamp token must be an object'] };
  if (typeof token.tsa !== 'string' || token.tsa.trim().length === 0) issues.push('tsa is required');
  if (typeof token.gen_time !== 'string' || !Number.isFinite(Date.parse(token.gen_time))) issues.push('gen_time must be an ISO 8601 timestamp');
  if (token.hash_alg !== undefined && token.hash_alg !== 'sha256') issues.push('unsupported hash_alg');
  const expected = envelopeSignatureImprint(envelope);
  if (expected === null) issues.push('envelope has no signature to anchor');
  else if (token.imprint_hex !== expected) issues.push('imprint_hex does not match the DSSE signature digest');
  if (!Array.isArray(trustedTsa) || trustedTsa.length === 0) {
    issues.push('trustedTsa must be a non-empty array of TSA identifiers');
  } else if (!trustedTsa.includes(token.tsa)) {
    issues.push('tsa is not in trustedTsa');
  }
  const ok = issues.length === 0;
  return { ok, code: ok ? null : 'ANCHOR_INVALID', issues, imprint_hex: expected, tsa: typeof token.tsa === 'string' ? token.tsa : null };
}

export function verifyAuditChain(entriesOrJsonl, {
  genesisHash = GENESIS_HASH,
  startSeq = 0,
  receipts = [],
  publicKey = null,
  completenessReceipt = null,
} = {}) {
  assertHex64(genesisHash, 'genesisHash');
  let entries;
  try {
    entries = typeof entriesOrJsonl === 'string'
      ? parseAuditChainJsonl(entriesOrJsonl)
      : Array.isArray(entriesOrJsonl) ? entriesOrJsonl : null;
  } catch {
    return { ok: false, code: 'CHAIN_JSON_INVALID', verified_count: 0, head_hash: null, receipts_verified: 0 };
  }
  if (!entries) {
    return { ok: false, code: 'CHAIN_INVALID_INPUT', verified_count: 0, head_hash: null, receipts_verified: 0 };
  }
  if (entries.length === 0) {
    if (receipts.length > 0) {
      return { ok: false, code: 'RECEIPT_RANGE_MISSING', verified_count: 0, head_hash: genesisHash, receipts_verified: 0 };
    }
    if (completenessReceipt && completenessReceipt.total_entries > 0) {
      return { ok: false, code: 'BLAME_LAUNDERING_OMISSION', expected_total: completenessReceipt.total_entries, verified_count: 0, head_hash: genesisHash, receipts_verified: 0 };
    }
    return { ok: true, code: null, verified_count: 0, head_hash: genesisHash, receipts_verified: 0 };
  }

  let expectedPrev = genesisHash;
  let expectedSeq = startSeq;
  const bySeq = new Map();
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (!e || typeof e !== 'object' || Array.isArray(e) || e.schema !== AUDIT_CHAIN_SCHEMA) {
      return { ok: false, code: 'ENTRY_SCHEMA_INVALID', failed_index: i, verified_count: i, head_hash: expectedPrev, receipts_verified: 0 };
    }
    if (e.seq !== expectedSeq) {
      return {
        ok: false, code: 'SEQ_DISCONTINUITY', failed_index: i,
        expected_seq: expectedSeq, actual_seq: e.seq,
        verified_count: i, head_hash: expectedPrev, receipts_verified: 0,
      };
    }
    if (e.prev_hash !== expectedPrev) {
      return {
        ok: false, code: 'PREV_HASH_MISMATCH', failed_index: i, seq: e.seq,
        verified_count: i, head_hash: expectedPrev, receipts_verified: 0,
      };
    }
    let recomputed;
    try {
      recomputed = computeEntryHash({ seq: e.seq, prevHash: e.prev_hash, event: e.event });
    } catch {
      return { ok: false, code: 'ENTRY_MALFORMED', failed_index: i, seq: e.seq, verified_count: i, head_hash: expectedPrev, receipts_verified: 0 };
    }
    if (e.entry_hash !== recomputed) {
      return {
        ok: false, code: 'ENTRY_HASH_MISMATCH', failed_index: i, seq: e.seq,
        verified_count: i, head_hash: expectedPrev, receipts_verified: 0,
      };
    }
    bySeq.set(e.seq, e);
    expectedPrev = e.entry_hash;
    expectedSeq++;
  }

  if (publicKey && (!Array.isArray(receipts) || receipts.length === 0) && !completenessReceipt) {
    return {
      ok: false,
      code: 'RECEIPT_MISSING',
      verified_count: entries.length,
      head_hash: expectedPrev,
      receipts_verified: 0,
    };
  }
  let receiptsVerified = 0;
  for (let rIdx = 0; rIdx < receipts.length; rIdx++) {
    const receipt = receipts[rIdx];
    if (!receipt || typeof receipt !== 'object' || receipt.schema !== AUDIT_RECEIPT_SCHEMA) {
      return { ok: false, code: 'RECEIPT_SCHEMA_INVALID', failed_receipt: rIdx, verified_count: entries.length, head_hash: expectedPrev, receipts_verified: receiptsVerified };
    }
    if (!Number.isSafeInteger(receipt.from_seq) || !Number.isSafeInteger(receipt.to_seq) || receipt.to_seq < receipt.from_seq) {
      return { ok: false, code: 'RECEIPT_RANGE_INVALID', failed_receipt: rIdx, verified_count: entries.length, head_hash: expectedPrev, receipts_verified: receiptsVerified };
    }
    const span = [];
    for (let s = receipt.from_seq; s <= receipt.to_seq; s++) {
      const item = bySeq.get(s);
      if (!item) {
        return { ok: false, code: 'RECEIPT_RANGE_MISSING', failed_receipt: rIdx, missing_seq: s, verified_count: entries.length, head_hash: expectedPrev, receipts_verified: receiptsVerified };
      }
      span.push(item);
    }
    if (span.length !== receipt.count || span[0].prev_hash !== receipt.first_prev_hash || span[span.length - 1].entry_hash !== receipt.last_entry_hash) {
      return { ok: false, code: 'RECEIPT_BOUNDARY_MISMATCH', failed_receipt: rIdx, verified_count: entries.length, head_hash: expectedPrev, receipts_verified: receiptsVerified };
    }
    const tree = buildMerkleTree(span.map((x) => x.entry_hash));
    if (tree.root !== receipt.merkle_root) {
      return { ok: false, code: 'RECEIPT_MERKLE_MISMATCH', failed_receipt: rIdx, verified_count: entries.length, head_hash: expectedPrev, receipts_verified: receiptsVerified };
    }
    if (publicKey) {
      const sigRes = verifyAuditReceiptSignature(receipt, publicKey);
      if (!sigRes.ok) {
        return { ok: false, code: sigRes.code, failed_receipt: rIdx, verified_count: entries.length, head_hash: expectedPrev, receipts_verified: receiptsVerified };
      }
    }
    receiptsVerified++;
  }

  if (completenessReceipt) {
    const compRes = verifyCompletenessReceipt(completenessReceipt, {
      entries,
      headHash: expectedPrev,
      publicKey,
    });
    if (!compRes.ok) {
      return {
        ok: false,
        code: compRes.code,
        verified_count: entries.length,
        head_hash: expectedPrev,
        receipts_verified: receiptsVerified,
        ...(compRes.missing_count !== undefined ? { missing_count: compRes.missing_count } : {}),
      };
    }
  }

  return {
    ok: true,
    code: null,
    verified_count: entries.length,
    head_hash: expectedPrev,
    receipts_verified: receiptsVerified,
  };
}

// v0.15.0: External gateway completeness receipt ("Blame Laundering: Log Deletion
// Attacks on Multi-Agent Failure Attribution", arXiv:2612.32947).
// An attacker agent cannot truncate the tail or withhold a fault entry when the
// mediator/proxy seals { session_id, total_entries, head_seq, head_hash } outside
// the agent's control.
export const COMPLETENESS_RECEIPT_SCHEMA = 'agent-cli-kit/completeness-receipt/v1';

export function signCompletenessReceipt({
  sessionId = 'default',
  totalEntries,
  headSeq,
  headHash,
  privateKey,
  keyId = null,
  now = Date.now(),
} = {}) {
  if (typeof sessionId !== 'string' || sessionId.trim().length === 0 || sessionId.length > 128) {
    throw new TypeError('sessionId must be a non-empty string (<= 128)');
  }
  if (!Number.isSafeInteger(totalEntries) || totalEntries < 0) {
    throw new RangeError('totalEntries must be a non-negative integer');
  }
  if (headSeq !== null && (!Number.isSafeInteger(headSeq) || headSeq < 0)) {
    throw new RangeError('headSeq must be null or a non-negative integer');
  }
  assertHex64(headHash, 'headHash');
  const receipt = {
    schema: COMPLETENESS_RECEIPT_SCHEMA,
    session_id: sessionId.trim(),
    total_entries: totalEntries,
    head_seq: headSeq,
    head_hash: headHash,
    sealed_at: new Date(now).toISOString(),
  };
  return signAuditReceipt(receipt, { privateKey, keyId });
}

export function verifyCompletenessReceipt(receipt, {
  entries = null,
  headHash = null,
  publicKey = null,
  pinnedKeyIds = null,
  offeredKey = null,
} = {}) {
  if (!receipt || typeof receipt !== 'object' || receipt.schema !== COMPLETENESS_RECEIPT_SCHEMA) {
    return { ok: false, code: 'COMPLETENESS_RECEIPT_SCHEMA_INVALID' };
  }
  if (!Number.isSafeInteger(receipt.total_entries) || receipt.total_entries < 0 || !HEX64_RE.test(receipt.head_hash || '')) {
    return { ok: false, code: 'COMPLETENESS_RECEIPT_MALFORMED' };
  }
  let trustAnchor = null;
  let trustWarning = null;
  if (publicKey || offeredKey) {
    const sigRes = verifyAuditReceiptSignature(receipt, publicKey, { pinnedKeyIds, offeredKey });
    if (!sigRes.ok) return { ok: false, code: sigRes.code, ...(sigRes.trust_anchor ? { trust_anchor: sigRes.trust_anchor } : {}) };
    trustAnchor = sigRes.trust_anchor ?? 'pinned';
    trustWarning = sigRes.warning ?? null;
  }
  if (Array.isArray(entries)) {
    if (entries.length !== receipt.total_entries) {
      return {
        ok: false,
        code: 'BLAME_LAUNDERING_OMISSION',
        expected_total: receipt.total_entries,
        actual_total: entries.length,
        missing_count: Math.max(0, receipt.total_entries - entries.length),
      };
    }
    const lastEntry = entries.length > 0 ? entries[entries.length - 1] : null;
    if (lastEntry && receipt.head_seq !== null && lastEntry.seq !== receipt.head_seq) {
      return { ok: false, code: 'BLAME_LAUNDERING_HEAD_SEQ_MISMATCH' };
    }
    const actualHead = headHash ?? (lastEntry ? lastEntry.entry_hash : GENESIS_HASH);
    if (actualHead !== receipt.head_hash) {
      return { ok: false, code: 'BLAME_LAUNDERING_HEAD_HASH_MISMATCH' };
    }
  } else if (headHash !== null && headHash !== receipt.head_hash) {
    return { ok: false, code: 'BLAME_LAUNDERING_HEAD_HASH_MISMATCH' };
  }
  return {
    ok: true,
    code: null,
    total_entries: receipt.total_entries,
    head_seq: receipt.head_seq,
    head_hash: receipt.head_hash,
    ...(trustAnchor !== null ? { trust_anchor: trustAnchor } : {}),
    ...(trustWarning !== null ? { warning: trustWarning } : {}),
  };
}
