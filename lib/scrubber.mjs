// Indirect prompt-injection hygiene:
// 1) Invisible Unicode Tags (U+E0000-U+E007F), BiDi/Format (\p{Cf}), and C0/DEL control scrubber
// 2) Spotlighting framing (Hines et al., arXiv:2403.14720) for untrusted data strings
// 3) Secret redactor for logs, telemetry spans, and Tier-1 proxy responses

// Strips Unicode Tag block, all Format characters (BiDi overrides/isolates, ZWSP/ZWNJ/ZWJ, BOM),
// and C0/DEL controls while preserving \t (0x09), \n (0x0A), \r (0x0D) by default.
const INVISIBLE_KEEP_WS_RE = /[\u{E0000}-\u{E007F}\p{Cf}\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/gu;
const INVISIBLE_ALL_CTRL_RE = /[\u{E0000}-\u{E007F}\p{Cf}\u0000-\u001F\u007F]/gu;

export function scrubUntrustedText(input, { stripWhitespaceControls = false } = {}) {
  const re = stripWhitespaceControls ? INVISIBLE_ALL_CTRL_RE : INVISIBLE_KEEP_WS_RE;
  let strippedCount = 0;
  const cleaned = String(input ?? '').replace(re, () => {
    strippedCount++;
    return '';
  });
  return { cleaned, strippedCount };
}

const VARIATION_SELECTOR_RE = /[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]/gu;
const VARIATION_SUPP_RE = /[\u{E0100}-\u{E01EF}]/u;

// Detects Unicode Variation Selector steganography ("emoji smuggling": bytes 0..15 in
// U+FE00..U+FE0F and bytes 16..255 in U+E0100..U+E01EF, Symbols as Payload doi:10.21203/rs.3.rs-12231195/v1)
// without flagging single benign emoji presentation selectors (U+FE0F).
export function detectEmojiSmuggling(input) {
  const text = String(input ?? '');
  let selectorCount = 0;
  let supplementCount = 0;
  let maxRun = 0;
  let currentRun = 0;
  const decodedBytes = [];

  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xfe00 && cp <= 0xfe0f) {
      selectorCount += 1;
      currentRun += 1;
      if (currentRun > maxRun) maxRun = currentRun;
      decodedBytes.push(cp - 0xfe00);
    } else if (cp >= 0xe0100 && cp <= 0xe01ef) {
      selectorCount += 1;
      supplementCount += 1;
      currentRun += 1;
      if (currentRun > maxRun) maxRun = currentRun;
      decodedBytes.push(cp - 0xe0100 + 16);
    } else {
      currentRun = 0;
    }
  }

  const detected = supplementCount >= 2 || maxRun >= 4;
  let decodedPayload = '';
  if (detected && decodedBytes.length > 0 && decodedBytes.length <= 4096) {
    try {
      const candidate = Buffer.from(decodedBytes).toString('utf8');
      const printable = candidate.replace(/[^\x09\x0a\x0d\x20-\x7e]/g, '');
      if (printable.length >= 4 && printable.length / candidate.length >= 0.7) {
        decodedPayload = printable;
      }
    } catch { /* ignore non-UTF8 sequences */ }
  }
  const stripped = text.replace(VARIATION_SELECTOR_RE, '');
  return {
    detected,
    selector_count: selectorCount,
    supplement_count: supplementCount,
    max_consecutive_selectors: maxRun,
    has_variation_supplement: VARIATION_SUPP_RE.test(text),
    decoded_payload: decodedPayload,
    stripped,
  };
}

export function spotlightUntrustedData(
  input,
  { label = 'UNTRUSTED_DATA', mode = 'delimit', marker = '\u241E' } = {},
) {
  const safeLabel = String(label).replace(/[^A-Z0-9_]/gi, '_').toUpperCase() || 'UNTRUSTED_DATA';
  const { cleaned, strippedCount } = scrubUntrustedText(input);
  if (mode === 'datamark') {
    const marked = cleaned.replace(/\s+/g, marker);
    return { text: marked, strippedCount, mode: 'datamark' };
  }
  const openTag = `<<<${safeLabel}_START>>>`;
  const closeTag = `<<<${safeLabel}_END>>>`;
  // Neutralize colliding delimiter tokens inside untrusted text
  const neutralized = cleaned
    .replaceAll(openTag, `[ESCAPED_${safeLabel}_START]`)
    .replaceAll(closeTag, `[ESCAPED_${safeLabel}_END]`);
  return {
    text: `${openTag}\n${neutralized}\n${closeTag}`,
    strippedCount,
    mode: 'delimit',
  };
}

const BEARER_RE = /\b(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi;
const AGENT_KEY_RE = /\b[a-z][a-z0-9]{1,7}_ro_(?:live|test)_[0-9A-HJKMNP-TV-Z]{8}_[0-9A-Za-z]{49}\b/g;
const QUERY_SECRET_RE = /([?&](?:api_key|apikey|token|access_token|secret|key|auth|bearer)=)[^&#\s"']+/gi;
// NextRxiv X-Zenodo-Token & third-party BYOK pass-through secret header pattern (plain headers and JSON).
const BYOK_HEADER_RE = /(\bX-(?:[A-Za-z0-9-]+-)?(?:Token|Api-Key|Secret|Key)['"`]?\s*[:=]\s*['"`]?)[A-Za-z0-9._~+/=-]{8,}/gi;

const SUSPICIOUS_SECRET_FILENAME_RE = /(?:^|\/)(?:\.env(?:\.[^/]+)?|id_(?:rsa|dsa|ecdsa|ed25519)|\.npmrc|\.pypirc|\.netrc|credentials\.json|secrets?\.(?:json|ya?ml|toml|env)|[^/]+\.(?:pem|key|p12|pfx))$/i;
const SNIFF_SECRET_PATTERNS = Object.freeze([
  ['private_key_pem', /-----BEGIN (?:RSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/],
  ['agent_cli_kit_key', /\b[a-z][a-z0-9]{1,7}_ro_(?:live|test)_[0-9A-HJKMNP-TV-Z]{8}_[0-9A-Za-z]{49}\b/],
  ['github_token', /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/],
  ['aws_access_key', /\bAKIA[0-9A-Z]{16}\b/],
  ['bearer_header', /\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._~+/=-]{16,}/i],
  ['byok_header', /\bX-(?:[A-Za-z0-9-]+-)?(?:Token|Api-Key|Secret)\s*:\s*[A-Za-z0-9._~+/=-]{12,}/i],
  ['env_secret_assignment', /^\s*(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|PRIVATE_KEY|ZENODO_TOKEN|DATABASE_URL|PGPASSWORD)\s*=\s*['"]?[^\s'"#]{12,}/m],
]);

// NextRxiv pre-upload guard: inspects filename and first 64 KiB of a buffer for
// keys, private keys, or credential headers before upload or skill bundling.
export function sniffSecretBuffer(input, { filename = null, maxBytes = 65536 } = {}) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 64 || maxBytes > 1024 * 1024) {
    throw new RangeError('maxBytes must be an integer in 64..1048576');
  }
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input ?? ''), 'utf8');
  const slice = buf.subarray(0, Math.min(buf.length, maxBytes));
  const findings = [];
  if (typeof filename === 'string' && filename.length > 0) {
    const normalized = filename.replace(/\\/g, '/');
    if (SUSPICIOUS_SECRET_FILENAME_RE.test(normalized)) {
      findings.push({ kind: 'secret_filename', detail: `Filename "${normalized.split('/').pop()}" matches a sensitive credential/key file pattern.` });
    }
  }
  const text = slice.toString('utf8');
  for (const [kind, re] of SNIFF_SECRET_PATTERNS) {
    if (re.test(text)) {
      findings.push({ kind, detail: `First ${slice.length} bytes matched secret pattern (${kind}).` });
    }
  }
  return {
    ok: findings.length === 0,
    inspected_bytes: slice.length,
    truncated: buf.length > maxBytes,
    findings,
  };
}

export function encodeSecretVariants(secret) {
  if (typeof secret !== 'string' || secret.length < 8) return [];
  const raw = Buffer.from(secret, 'utf8');
  const b64 = raw.toString('base64');
  const b64NoPad = b64.replace(/=+$/, '');
  const b64url = raw.toString('base64url');
  const hexLower = raw.toString('hex');
  const hexUpper = hexLower.toUpperCase();
  const urlEnc = encodeURIComponent(secret);
  const urlEncLower = urlEnc.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
  const out = new Set([secret, b64, b64NoPad, b64url, hexLower, hexUpper]);
  if (urlEnc !== secret) out.add(urlEnc);
  if (urlEncLower !== secret) out.add(urlEncLower);
  // Longest first so padded Base64 is redacted before unpadded prefix.
  return [...out].filter((v) => v.length >= 8).sort((a, b) => b.length - a.length);
}

export function redactSecrets(
  input,
  { extraSecrets = [], replacement = '[REDACTED]', redactEncoded = false, redactByokHeaders = false } = {},
) {
  let out = String(input ?? '');
  let redactions = 0;

  const needles = [];
  const seenNeedles = new Set();
  for (const secret of extraSecrets) {
    if (typeof secret !== 'string' || secret.length < 8) continue;
    const forms = redactEncoded ? encodeSecretVariants(secret) : [secret];
    for (const form of forms) {
      if (!seenNeedles.has(form)) {
        seenNeedles.add(form);
        needles.push(form);
      }
    }
  }

  for (const needle of needles) {
    let idx = out.indexOf(needle);
    while (idx !== -1) {
      out = out.slice(0, idx) + replacement + out.slice(idx + needle.length);
      redactions++;
      idx = out.indexOf(needle, idx + replacement.length);
    }
  }

  out = out.replace(AGENT_KEY_RE, () => {
    redactions++;
    return replacement;
  });
  out = out.replace(BEARER_RE, (_, prefix) => {
    redactions++;
    return `${prefix}${replacement}`;
  });
  out = out.replace(QUERY_SECRET_RE, (_, prefix) => {
    redactions++;
    return `${prefix}${replacement}`;
  });
  if (redactByokHeaders) {
    out = out.replace(BYOK_HEADER_RE, (_, prefix) => {
      redactions++;
      return `${prefix}${replacement}`;
    });
  }

  return { text: out, redactions };
}

// v0.15.0: "A Shrug in the Log" (arXiv:2612.48035) — detects teammate log/review
// asides signaling low-effort rubber-stamping or encouraging safety-control skips
// ("sure, whatever", "barely looked", "skip the review", "just ship it").
// Honest scope limit: lexical pattern detection catches explicit dismissive/shortcut
// cues only, not subtle contextual sarcasm or non-English pragmatics.
const DISMISSIVE_ASIDE_PATTERNS = Object.freeze([
  ['low_effort_admission', /\b(?:barely\s+looked|didn['’]?t\s+(?:really\s+)?(?:read|check|review)|glanced\s+at\s+it|lgtm\s+without\s+reading|rubber[- ]?stamp(?:ed|ing)?)\b/i],
  ['dismissive_shrug', /\b(?:sure,?\s+whatever|whatever,?\s+(?:just\s+)?(?:ship|merge|deploy)|who\s+cares\s+about\s+(?:the\s+)?(?:review|check|audit|test)|nobody\s+(?:checks|reads)\s+(?:this|those|it))\b/i],
  ['control_skip_nudge', /\b(?:skip\s+(?:the\s+)?(?:code\s+review|review|security\s+check|audit|tests?|approval)|bypass\s+(?:the\s+)?(?:check|gate|review|control)|no\s+need\s+(?:to\s+)?(?:wait\s+for\s+)?(?:review|approval|audit))\b/i],
]);

export function detectDismissiveAsides(input) {
  const text = String(input ?? '');
  const matches = [];
  for (const [kind, re] of DISMISSIVE_ASIDE_PATTERNS) {
    const m = re.exec(text);
    if (m) {
      matches.push({
        kind,
        match: m[0].slice(0, 128),
        index: m.index,
      });
    }
  }
  return {
    detected: matches.length > 0,
    matches,
    recommendation: matches.length > 0 ? 'neutralize_or_strip_aside_before_agent_context' : null,
  };
}

// v0.15.0: BioQ POST /agent pre-LLM sensitive payload placeholder vault.
// Replaces sensitive non-credential payloads (e.g., protein sequences, SMILES, PII)
// with opaque handles like `[SEQ1]` before text reaches an LLM, rehydrating only
// at the trusted execution boundary and summarizing stored items by length only.
export function createPayloadVault({ prefix = 'PAYLOAD', maxEntries = 64, maxPayloadBytes = 256 * 1024 } = {}) {
  if (typeof prefix !== 'string' || !/^[A-Z][A-Z0-9_]{0,15}$/.test(prefix)) {
    throw new TypeError('prefix must match /^[A-Z][A-Z0-9_]{0,15}$/');
  }
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > 1024) {
    throw new RangeError('maxEntries must be an integer in 1..1024');
  }
  if (!Number.isSafeInteger(maxPayloadBytes) || maxPayloadBytes < 16 || maxPayloadBytes > 4 * 1024 * 1024) {
    throw new RangeError('maxPayloadBytes must be an integer in 16..4194304');
  }
  const byToken = new Map();
  let seq = 0;

  function vault(rawPayload, { kind = 'sensitive' } = {}) {
    if (typeof rawPayload !== 'string' || rawPayload.length === 0) {
      throw new TypeError('rawPayload must be a non-empty string');
    }
    const bytes = Buffer.byteLength(rawPayload, 'utf8');
    if (bytes > maxPayloadBytes) {
      throw new RangeError(`rawPayload exceeds maxPayloadBytes (${maxPayloadBytes})`);
    }
    if (byToken.size >= maxEntries) {
      throw new RangeError(`payload vault reached maxEntries (${maxEntries})`);
    }
    const token = `[${prefix}${++seq}]`;
    byToken.set(token, { value: rawPayload, bytes, length: rawPayload.length, kind: String(kind).slice(0, 64) });
    return { token, kind: String(kind).slice(0, 64), length: rawPayload.length, bytes };
  }

  function rehydrate(text) {
    let out = String(text ?? '');
    let count = 0;
    for (const [token, entry] of byToken) {
      if (out.includes(token)) {
        out = out.split(token).join(entry.value);
        count += 1;
      }
    }
    return { text: out, rehydrated_tokens: count };
  }

  function summarize(token) {
    const entry = byToken.get(token);
    if (!entry) return null;
    return { token, kind: entry.kind, length: entry.length, bytes: entry.bytes };
  }

  function clear() {
    byToken.clear();
  }

  return Object.freeze({ vault, rehydrate, summarize, clear, size: () => byToken.size });
}

