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
  { extraSecrets = [], replacement = '[REDACTED]', redactEncoded = false } = {},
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

  return { text: out, redactions };
}
