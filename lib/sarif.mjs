// SARIF 2.1.0 rendering of an audit report (opt-in; default JSON unchanged).
// GitHub code scanning accepts SARIF 2.1.0. Baseline matching and external
// suppressions are declaration-level: a suppressed or unchanged result is
// still reported, never silently dropped, and suppression requires a
// justification and an expiry so it cannot become a permanent blind spot.

import { createHash } from 'node:crypto';
import { AUDIT_CONTROLS } from './audit.mjs';
import { redactSecrets, sniffSecretBuffer } from './scrubber.mjs';

export const SARIF_VERSION = '2.1.0';
export const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
export const FINGERPRINT_KEY = 'agentCliKit/v1';

const LEVEL_BY_SEVERITY = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };

// v0.15.0: OWASP Agentic Top 10 (2026) category mapping (HeadyZhang/agent-audit &
// microsoft/agent-governance-toolkit pattern) attached to SARIF rule metadata.
const OWASP_AGENTIC_BY_CATEGORY = Object.freeze({
  cli: 'ASI02:Tool-Misuse',
  auth: 'ASI03:Identity-and-Privilege-Abuse',
  transport: 'ASI04:Supply-Chain-and-Egress',
  postgresql: 'ASI02:Tool-Misuse',
  api: 'ASI08:Cascading-Failures',
  hygiene: 'ASI01:Agent-Goal-Hijack',
  packaging: 'ASI04:Supply-Chain-and-Egress',
});

// Normalizes file paths before fingerprinting and artifactLocation emission so
// mixed separators or leading "./" prefixes never break cross-tool corroboration
// ("When Fewer Findings Look Like Better Code", doi:10.21203/rs.3.rs-11913967/v1).
export function normalizeSarifPath(filePath) {
  return String(filePath || '')
    .replace(/\\/g, '/')
    .replace(/^(?:\.\/)+/, '')
    .replace(/\/{2,}/g, '/');
}

// Fingerprint binds rule + normalized relative file + normalized detail + occurrence
// among identical keys. It deliberately excludes the line number so moving
// code does not resurrect a baselined finding, and excludes source text so
// no secret material can enter a baseline file.
export function findingFingerprint(finding, occurrence = 0) {
  const file = normalizeSarifPath(finding.file);
  const detail = redactSecrets(String(finding.detail || ''), { redactByokHeaders: true }).text
    .replace(/\s+/g, ' ')
    .trim();
  return createHash('sha256')
    .update(`${finding.control_id}\0${file}\0${detail}\0${occurrence}`)
    .digest('hex');
}

function fingerprinted(findings) {
  const seen = new Map();
  return findings.map((finding) => {
    const normFile = normalizeSarifPath(finding.file);
    const key = `${finding.control_id}\0${normFile}\0${finding.detail}`;
    const occurrence = seen.get(key) || 0;
    seen.set(key, occurrence + 1);
    return { finding: { ...finding, file: normFile }, fingerprint: findingFingerprint(finding, occurrence) };
  });
}

function baselineEntries(baseline) {
  if (!baseline) return new Map();
  const results = baseline?.runs?.[0]?.results;
  if (!Array.isArray(results)) {
    throw new RangeError('baseline must be a SARIF log with runs[0].results');
  }
  const map = new Map();
  for (const result of results) {
    const fp = result?.partialFingerprints?.[FINGERPRINT_KEY];
    if (typeof fp === 'string') map.set(fp, result);
  }
  return map;
}

function suppressionIndex(suppressions, now) {
  const map = new Map();
  if (suppressions === undefined || suppressions === null) return map;
  if (!Array.isArray(suppressions)) throw new RangeError('suppressions must be an array');
  for (const entry of suppressions) {
    if (!entry || typeof entry !== 'object') throw new RangeError('each suppression must be an object');
    const { fingerprint, justification, expiresAt } = entry;
    if (typeof fingerprint !== 'string' || !/^[0-9a-f]{64}$/.test(fingerprint)) {
      throw new RangeError('suppression fingerprint must be a sha256 hex digest');
    }
    if (typeof justification !== 'string' || !justification.trim()) {
      throw new RangeError('suppression justification is required');
    }
    const expiry = Date.parse(expiresAt);
    if (!Number.isFinite(expiry)) throw new RangeError('suppression expiresAt must be an ISO date/time');
    map.set(fingerprint, { justification: justification.trim(), expiresAt, expired: expiry <= now });
  }
  return map;
}

export function buildSarifReport(report, { baseline = null, suppressions = null, now = Date.now(), version = '0.0.0' } = {}) {
  if (!report || !Array.isArray(report.findings)) throw new RangeError('report.findings must be an array');
  const base = baselineEntries(baseline);
  const suppressed = suppressionIndex(suppressions, now);
  const current = fingerprinted(report.findings);
  const currentFps = new Set(current.map((c) => c.fingerprint));

  const results = current.map(({ finding, fingerprint }) => {
    // Never republish raw secrets inside SARIF message text (rs-11913967 finding iv).
    const safeMsg = redactSecrets(`${finding.title}. ${finding.detail}`, { redactByokHeaders: true }).text;
    const result = {
      ruleId: finding.control_id,
      level: LEVEL_BY_SEVERITY[finding.severity] || 'warning',
      message: { text: safeMsg },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: finding.file },
          region: { startLine: Math.max(1, finding.line || 1) },
        },
      }],
      partialFingerprints: { [FINGERPRINT_KEY]: fingerprint },
      properties: {
        category: finding.category,
        severity: finding.severity,
        owaspAgentic: OWASP_AGENTIC_BY_CATEGORY[finding.category] || 'ASI02:Tool-Misuse',
      },
    };
    if (baseline) result.baselineState = base.has(fingerprint) ? 'unchanged' : 'new';
    const sup = suppressed.get(fingerprint);
    if (sup && !sup.expired) {
      result.suppressions = [{
        kind: 'external',
        justification: sup.justification,
        properties: { expiresAt: sup.expiresAt },
      }];
    } else if (sup?.expired) {
      result.properties.suppressionExpired = sup.expiresAt;
    }
    return result;
  });

  // Findings present in the baseline but gone now are reported as absent,
  // so a baseline cannot quietly shrink without a visible record.
  if (baseline) {
    for (const [fp, old] of base) {
      if (currentFps.has(fp)) continue;
      results.push({
        ruleId: old.ruleId,
        level: old.level || 'warning',
        message: old.message || { text: 'Baseline finding no longer observed.' },
        locations: old.locations || [],
        partialFingerprints: { [FINGERPRINT_KEY]: fp },
        baselineState: 'absent',
      });
    }
  }

  return {
    $schema: SARIF_SCHEMA,
    version: SARIF_VERSION,
    runs: [{
      tool: {
        driver: {
          name: 'agent-cli-kit',
          version,
          informationUri: 'https://github.com/Technoetic/cli-kit',
          rules: AUDIT_CONTROLS.map((c) => ({
            id: c.id,
            name: c.id,
            shortDescription: { text: c.title },
            fullDescription: { text: c.title },
            defaultConfiguration: { level: LEVEL_BY_SEVERITY[c.severity] || 'warning' },
            properties: {
              category: c.category,
              severity: c.severity,
              owaspAgentic: OWASP_AGENTIC_BY_CATEGORY[c.category] || 'ASI02:Tool-Misuse',
              tags: ['security', c.category, OWASP_AGENTIC_BY_CATEGORY[c.category] || 'ASI02:Tool-Misuse'],
            },
          })),
        },
      },
      results,
      properties: {
        report_schema: report.report_schema,
        verdict: report.verdict,
        incomplete: report.incomplete,
        incomplete_reasons: report.incomplete_reasons,
        controls_total: report.controls_total,
        scanned_files: report.scanned_files,
        skipped_files: report.skipped_files,
        unmeasured_controls: report.unmeasured_controls,
        runtime_verification: report.runtime_verification,
        scope_disclaimer: report.scope_disclaimer,
      },
    }],
  };
}

// v0.15.0: Manifest-based SARIF self-verification gate ("When Fewer Findings Look
// Like Better Code", doi:10.21203/rs.3.rs-11913967/v1): catches silent under-reporting,
// unnormalized path prefixes, fingerprint collisions, and secret republication.
export function verifySarifManifest(sarif, rawReport = null) {
  const issues = [];
  const run = sarif?.runs?.[0];
  if (!run || !Array.isArray(run.results)) {
    return { ok: false, issues: [{ code: 'SARIF_MALFORMED', detail: 'runs[0].results is missing.' }] };
  }
  const activeResults = run.results.filter((r) => r?.baselineState !== 'absent');
  if (rawReport && Array.isArray(rawReport.findings)) {
    if (activeResults.length !== rawReport.findings.length) {
      issues.push({
        code: 'SILENT_FINDING_DROP',
        detail: `Raw audit reported ${rawReport.findings.length} findings, but SARIF carries ${activeResults.length} active results.`,
      });
    }
  }
  const fpToLocations = new Map();
  let secretLeaks = 0;
  let unnormalizedPaths = 0;
  for (let i = 0; i < activeResults.length; i++) {
    const r = activeResults[i];
    const fp = r?.partialFingerprints?.[FINGERPRINT_KEY];
    const loc = r?.locations?.[0]?.physicalLocation;
    const uri = loc?.artifactLocation?.uri ?? '';
    const line = loc?.region?.startLine ?? 0;
    if (typeof uri === 'string' && (uri.includes('\\') || uri.startsWith('./'))) {
      unnormalizedPaths += 1;
    }
    if (typeof fp === 'string') {
      const key = `${uri}:${line}:${r.ruleId}`;
      const prev = fpToLocations.get(fp);
      if (prev && prev !== key) {
        issues.push({
          code: 'FINGERPRINT_COLLISION',
          fingerprint: fp,
          detail: `Fingerprint ${fp.slice(0, 12)} collapsed distinct locations (${prev} vs ${key}).`,
        });
      } else {
        fpToLocations.set(fp, key);
      }
    } else {
      issues.push({ code: 'FINGERPRINT_MISSING', detail: `Result index ${i} omits ${FINGERPRINT_KEY} fingerprint.` });
    }
    const msgText = String(r?.message?.text || '');
    if (msgText && !sniffSecretBuffer(msgText).ok) {
      secretLeaks += 1;
    }
  }
  if (unnormalizedPaths > 0) {
    issues.push({
      code: 'UNNORMALIZED_ARTIFACT_PATH',
      detail: `${unnormalizedPaths} SARIF artifact URI(s) contain backslashes or leading "./" prefixes.`,
    });
  }
  if (secretLeaks > 0) {
    issues.push({
      code: 'SECRET_REPUBLISHED_IN_SARIF',
      detail: `${secretLeaks} SARIF message(s) contain raw secret patterns.`,
    });
  }
  return {
    ok: issues.length === 0,
    active_results: activeResults.length,
    unique_fingerprints: fpToLocations.size,
    unnormalized_paths: unnormalizedPaths,
    secret_leaks: secretLeaks,
    issues,
  };
}

