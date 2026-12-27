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

export function verifyAuditReceiptSignature(receipt, publicKey) {
  if (!receipt || typeof receipt !== 'object' || typeof receipt.signature !== 'string') {
    return { ok: false, code: 'RECEIPT_SIGNATURE_MISSING' };
  }
  try {
    const key = typeof publicKey === 'string' || Buffer.isBuffer(publicKey)
      ? crypto.createPublicKey(publicKey)
      : publicKey;
    const valid = crypto.verify(
      null,
      receiptSigningPayload(receipt),
      key,
      Buffer.from(receipt.signature, 'base64'),
    );
    return valid ? { ok: true } : { ok: false, code: 'RECEIPT_SIGNATURE_INVALID' };
  } catch {
    return { ok: false, code: 'RECEIPT_SIGNATURE_INVALID' };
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

export function verifyAuditChain(entriesOrJsonl, {
  genesisHash = GENESIS_HASH,
  startSeq = 0,
  receipts = [],
  publicKey = null,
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

  if (publicKey && (!Array.isArray(receipts) || receipts.length === 0)) {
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

  return {
    ok: true,
    code: null,
    verified_count: entries.length,
    head_hash: expectedPrev,
    receipts_verified: receiptsVerified,
  };
}
