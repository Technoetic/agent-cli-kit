// SARIF 2.1.0 rendering of an audit report (opt-in; default JSON unchanged).
// GitHub code scanning accepts SARIF 2.1.0. Baseline matching and external
// suppressions are declaration-level: a suppressed or unchanged result is
// still reported, never silently dropped, and suppression requires a
// justification and an expiry so it cannot become a permanent blind spot.

import { createHash } from 'node:crypto';
import { AUDIT_CONTROLS } from './audit.mjs';

export const SARIF_VERSION = '2.1.0';
export const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
export const FINGERPRINT_KEY = 'agentCliKit/v1';

const LEVEL_BY_SEVERITY = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };

// Fingerprint binds rule + relative file + normalized detail + occurrence
// among identical keys. It deliberately excludes the line number so moving
// code does not resurrect a baselined finding, and excludes source text so
// no secret material can enter a baseline file.
export function findingFingerprint(finding, occurrence = 0) {
  const detail = String(finding.detail || '').replace(/\s+/g, ' ').trim();
  return createHash('sha256')
    .update(`${finding.control_id}\0${finding.file}\0${detail}\0${occurrence}`)
    .digest('hex');
}

function fingerprinted(findings) {
  const seen = new Map();
  return findings.map((finding) => {
    const key = `${finding.control_id}\0${finding.file}\0${finding.detail}`;
    const occurrence = seen.get(key) || 0;
    seen.set(key, occurrence + 1);
    return { finding, fingerprint: findingFingerprint(finding, occurrence) };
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
    const result = {
      ruleId: finding.control_id,
      level: LEVEL_BY_SEVERITY[finding.severity] || 'warning',
      message: { text: `${finding.title}. ${finding.detail}` },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: finding.file },
          region: { startLine: Math.max(1, finding.line || 1) },
        },
      }],
      partialFingerprints: { [FINGERPRINT_KEY]: fingerprint },
      properties: { category: finding.category, severity: finding.severity },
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
          informationUri: 'https://github.com/Technoetic/agent-cli-kit',
          rules: AUDIT_CONTROLS.map((c) => ({
            id: c.id,
            name: c.id,
            shortDescription: { text: c.title },
            fullDescription: { text: c.title },
            defaultConfiguration: { level: LEVEL_BY_SEVERITY[c.severity] || 'warning' },
            properties: { category: c.category, severity: c.severity, tags: ['security', c.category] },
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
