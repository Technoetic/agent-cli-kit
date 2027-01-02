#!/usr/bin/env node
// agent-cli-kit CLI — dogfoods strict non-interactive AI agent CLI design:
// - BOM-free UTF-8 JSON stdout only; stderr for diagnostics
// - Strict flag/argument allowlist (unknown flag or extra positional arg -> exit 64 + RFC 9457)
// - Refuses --api-key / --token / --secret / --password CLI flags (exit 64)
// - Supports --params-file and --params-stdin for Windows PowerShell 5.1 safety

import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { CliError, EXIT_CODES, createProblemDetails } from '../lib/errors.mjs';
import {
  DEFAULT_VENDOR,
  generateGitleaksRule,
  mintKey,
  parseAndVerifyKey,
  shannonEntropy,
} from '../lib/key.mjs';
import { hashFilterParams, signCursor, verifyCursor } from '../lib/cursor.mjs';
import { encodeSecretVariants, redactSecrets, scrubUntrustedText, spotlightUntrustedData } from '../lib/scrubber.mjs';
import { buildRateLimitHeaders, parseRateLimitHeader } from '../lib/ratelimit.mjs';
import {
  PG_PRIVILEGE_AUDIT_SQL,
  PG_STATS_EXT_AUDIT_SQL,
  PG_TLS_PQC_AUDIT_SQL,
  RLS_POLICY_AUDIT_SQL,
  SEARCH_PATH_AUDIT_SQL,
  buildTrackAPoolOptions,
  generateTrackASql,
  generateTrackBSql,
} from '../lib/pg.mjs';
import { assertNoForbiddenCliFlags } from '../lib/transport.mjs';
import { createCredentialInjectingProxy } from '../lib/proxy.mjs';
import { AUDIT_CONTROLS, auditProject } from '../lib/audit.mjs';
import { createAuditChain, verifyAuditChain } from '../lib/audit-chain.mjs';
import { replayPolicyOverAuditChain } from '../lib/policy-replay.mjs';
import { detectDpopAlgorithms, verifyDpopProof } from '../lib/dpop.mjs';
import { detectSignatureAlgorithms } from '../lib/http-message-signature.mjs';
import { scaffoldAgentCliProject } from '../lib/scaffold.mjs';
import { buildSarifReport } from '../lib/sarif.mjs';
import {
  SKILL_PIN_SCHEMA,
  classifyToolCapabilities,
  detectToolCollisions,
  pinSkillBundle,
  scanMcpSnapshot,
  scanSkillBundle,
  signToolSnapshot,
  verifySkillBundle,
  verifyToolSnapshot,
} from '../lib/mcp-pin.mjs';
import { buildCommandIndex } from '../lib/voice.mjs';
import { parseVoiceJson, planVoiceTurn, projectVoiceAnswer, scoreVoiceTurns, VOICE_INPUT_BYTES } from '../lib/voice-answer.mjs';

const require = createRequire(import.meta.url);
const pkg = require('../package.json');

const COMMAND_SCHEMAS = Object.freeze({
  'voice answer': {
    description: 'Offline: select one authorized quantity from {spec,response}. Withheld values have no speech text and exit 65.',
    usage: 'agent-cli-kit voice answer (--params-file <path> | --params-stdin)',
    flags: ['--params-file', '--params-stdin'],
  },
  'voice plan': {
    description: 'Offline: compute the available lookup time from elapsedMs since speech end. Check canStart before dispatch.',
    usage: 'agent-cli-kit voice plan (--params-file <path> | --params-stdin)',
    flags: ['--params-file', '--params-stdin'],
  },
  'voice score': {
    description: 'Offline: score observed caller-side turns, including wrong, late and missing answers.',
    usage: 'agent-cli-kit voice score (--params-file <path> | --params-stdin)',
    flags: ['--params-file', '--params-stdin'],
  },
  schema: {
    description: 'Emit machine-readable CLI command schema for progressive AI agent discovery. --compact emits one-line compact JSON; without a command it emits the compact voice command index (agent-cli-kit/voice/command-index/v1).',
    usage: 'agent-cli-kit schema [command] [--compact]',
    flags: ['--compact'],
  },
  doctor: {
    description: 'Verify Node.js runtime, UTF-8 non-TTY compatibility, signature/DPoP algorithm availability, and zero-dependency integrity.',
    usage: 'agent-cli-kit doctor',
    flags: [],
  },
  'key mint': {
    description: 'Mint a fixed-width read-only AI agent API key with Crockford Base32 key_id, 256-bit Base62 secret, and IEEE 802.3 CRC32.',
    usage: 'agent-cli-kit key mint [--vendor agk] [--env live|test]',
    flags: ['--vendor', '--env'],
  },
  'key verify': {
    description: 'Offline 0-I/O format and CRC32 check (reads JSON {"token":"..."} via --params-file or --params-stdin; CLI secret flags are forbidden).',
    usage: 'agent-cli-kit key verify (--params-file <path> | --params-stdin) [--vendor agk] [--env live|test]',
    flags: ['--params-file', '--params-stdin', '--vendor', '--env'],
  },
  'key gitleaks': {
    description: 'Emit a Gitleaks .gitleaks.toml detection rule for the vendor prefix.',
    usage: 'agent-cli-kit key gitleaks [--vendor agk]',
    flags: ['--vendor'],
  },
  'cursor sign': {
    description: 'Sign a key/route/filter/snapshot-bound Keyset pagination cursor (JSON payload + hex cursor_key via --params-file or --params-stdin).',
    usage: 'agent-cli-kit cursor sign (--params-file <path> | --params-stdin)',
    flags: ['--params-file', '--params-stdin'],
  },
  'cursor verify': {
    description: 'Verify an HMAC-signed Keyset pagination cursor (via --params-file or --params-stdin).',
    usage: 'agent-cli-kit cursor verify (--params-file <path> | --params-stdin)',
    flags: ['--params-file', '--params-stdin'],
  },
  scrub: {
    description: 'Scrub invisible Unicode tags (U+E0000-U+E007F), BiDi/Format chars, and apply Spotlighting framing.',
    usage: 'agent-cli-kit scrub (--params-file <path> | --params-stdin) [--mode delimit|datamark] [--label UNTRUSTED_DATA]',
    flags: ['--params-file', '--params-stdin', '--mode', '--label'],
  },
  'ratelimit build': {
    description: 'Build IETF draft-ietf-httpapi-ratelimit-headers-12 headers paired with RFC 9110 Retry-After.',
    usage: 'agent-cli-kit ratelimit build --quota <n> --remaining <n> --window <sec> [--reset <sec>] [--cost <n>] [--name <policy>] [--partition <key>]',
    flags: ['--quota', '--remaining', '--window', '--reset', '--cost', '--name', '--partition'],
  },
  'pg-sql': {
    description: 'Generate Track A (managed PG PGC_USERSET) or Track B (dedicated PG full defense) PostgreSQL DDL with DBA preflight audit queries.',
    usage: 'agent-cli-kit pg-sql --track <a|b> [--schema app] [--table work_orders] [--view v1_work_orders] [--columns c1,c2] [--app-role app_owner] [--agent-role agent_ro] [--tenant-column site_code] [--db-name app_db]',
    flags: ['--track', '--schema', '--table', '--view', '--columns', '--app-role', '--agent-role', '--tenant-column', '--db-name'],
  },
  audit: {
    description: 'Static 53-control audit (C01-C53) for agent CLI/API/SQL/plugin/skill repos (--format sarif supports baseline/suppressions).',
    usage: 'agent-cli-kit audit --project <dir> [--format json|sarif] [--baseline <sarif-file>] [--suppressions <json-file>] [--fail-on-finding] [--fail-on-incomplete]',
    flags: ['--project', '--format', '--baseline', '--suppressions', '--fail-on-finding', '--fail-on-incomplete'],
  },
  'audit-log verify': {
    description: 'Offline: verify hash-chained JSONL audit log and optional Ed25519 Merkle receipt (exit 65 on tamper).',
    usage: 'agent-cli-kit audit-log verify --file <audit.jsonl> [--receipt <receipt.json>] [--public-key <pub.pem>]',
    flags: ['--file', '--receipt', '--public-key'],
  },
  'audit-log replay': {
    description: 'Offline: replay a policy JSON over a JSONL audit log to measure denial rate and provenance friction.',
    usage: 'agent-cli-kit audit-log replay --file <log> --policy <pol>',
    flags: ['--file', '--policy'],
  },
  'mcp-pin sign': {
    description: 'Offline: pin MCP tools/prompts/resources/instructions snapshot fingerprints (JCS + SHA-256), optional local artifacts, or a --skill-dir bundle.',
    usage: 'agent-cli-kit mcp-pin sign (--tools <tools.json> | --skill-dir <dir>) [--server <name>] [--artifacts <dir>]',
    flags: ['--tools', '--skill-dir', '--server', '--artifacts'],
  },
  'mcp-pin verify': {
    description: 'Offline: verify a live MCP snapshot (and optional artifacts) or --skill-dir bundle against a pin file (exit 65 on drift).',
    usage: 'agent-cli-kit mcp-pin verify --pin <pin.json> (--tools <tools.json> | --params-stdin | --skill-dir <dir>) [--artifacts <dir>]',
    flags: ['--pin', '--tools', '--params-stdin', '--skill-dir', '--artifacts'],
  },
  'mcp-pin scan': {
    description: 'Offline: static scan of MCP snapshots (--multipath) or compound --skill-dir bundles (exit 65 on findings).',
    usage: 'agent-cli-kit mcp-pin scan (--tools <file> | --params-stdin | --skill-dir <dir>) [--multipath]',
    flags: ['--tools', '--params-stdin', '--skill-dir', '--multipath'],
  },
  'mcp-pin capabilities': {
    description: 'Offline: classify tool capabilities into a closed enum and flag tools outside --allow-capability (exit 65 on over-privileged tools).',
    usage: 'agent-cli-kit mcp-pin capabilities --tools <tools.json> [--allow-capability fs_read,network]',
    flags: ['--tools', '--allow-capability'],
  },
  'mcp-pin collisions': {
    description: 'Offline: detect cross-tool name collisions, typosquatting (Levenshtein), and description mimicry (Jaccard) across an MCP tools snapshot (exit 65 on findings).',
    usage: 'agent-cli-kit mcp-pin collisions (--tools <tools.json> | --params-stdin) [--edit-distance <n>] [--jaccard <0..1>]',
    flags: ['--tools', '--params-stdin', '--edit-distance', '--jaccard'],
  },
  'dpop verify': {
    description: 'Offline: verify an RFC 9449 DPoP proof JWT (ES256/EdDSA/Ed25519/ML-DSA-65) against method, URL, and optional thumbprint, access token hash, nonce, or allowed_algorithms via --params-file or --params-stdin.',
    usage: 'agent-cli-kit dpop verify (--params-file <path> | --params-stdin)',
    flags: ['--params-file', '--params-stdin'],
  },
  scaffold: {
    description: 'Generate a bounded starter read-only agent CLI + API + PostgreSQL Track A/B DDL + .gitleaks.toml project (opt-in --plugin-manifests, --include-installer).',
    usage: 'agent-cli-kit scaffold --out <dir> [--vendor agk] [--host api.example.com] [--resources work-orders,inventory] [--plugin-manifests] [--include-installer] [--overwrite]',
    flags: ['--out', '--vendor', '--host', '--resources', '--plugin-manifests', '--include-installer', '--overwrite'],
  },
  proxy: {
    description: 'Tier-1 local credential-injecting HTTP proxy (reads AGENT_CLI_KIT_PROXY_TOKEN env). Opt-in hardening, --audit-chain, --ssrf-guard, --socket-mode, runtime mediation via library API.',
    usage: 'agent-cli-kit proxy --target <https-url> --allow-prefix </v1/agent/ro/> [--listen 127.0.0.1:8787] [--allow-insecure-localhost] [--audit-log <path>] [--audit-chain] [--ssrf-guard] [--scrub-untrusted-responses] [--redact-encoded-secrets] [--correlation-ids] [--user-agent <value>] [--socket-mode 600]',
    flags: ['--target', '--allow-prefix', '--listen', '--allow-insecure-localhost', '--audit-log', '--audit-chain', '--ssrf-guard', '--scrub-untrusted-responses', '--redact-encoded-secrets', '--correlation-ids', '--user-agent', '--socket-mode'],
  },
});

function makeWriters(io = {}) {
  const writeStdout = io.writeStdout || ((chunk) => process.stdout.write(chunk));
  const readStdin = io.readStdin || (() => fs.readFileSync(0, 'utf8'));
  const env = io.env || process.env;
  return {
    writeJson(obj) {
      writeStdout(`${JSON.stringify(obj, null, 2)}\n`);
    },
    writeRaw(chunk) {
      writeStdout(chunk);
    },
    readStdin,
    env,
  };
}

function usageError(errorCode, title, detail, fix = 'Run `agent-cli-kit schema` to inspect valid commands and flags.') {
  return new CliError(createProblemDetails({
    status: 400,
    errorCode,
    title,
    detail,
    fix,
    exitCode: EXIT_CODES.USAGE,
  }));
}

function dataError(errorCode, title, detail) {
  return new CliError(createProblemDetails({
    status: 422,
    errorCode,
    title,
    detail,
    exitCode: EXIT_CODES.DATAERR,
  }));
}

function parseFlags(args, allowedValueFlags = [], allowedBoolFlags = []) {
  const valSet = new Set(allowedValueFlags);
  const boolSet = new Set(allowedBoolFlags);
  const parsed = {};
  const positionals = [];

  for (let i = 0; i < args.length; i++) {
    const tok = args[i];
    if (tok.startsWith('-') && tok.length > 1) {
      if (!tok.startsWith('--')) {
        throw usageError('UNKNOWN_FLAG', `Unknown flag ${tok}`, `Short flag "${tok}" is not allowed on this command.`);
      }
      const eq = tok.indexOf('=');
      const name = eq === -1 ? tok : tok.slice(0, eq);
      if (boolSet.has(name)) {
        if (eq !== -1) {
          throw usageError('INVALID_FLAG_VALUE', `Boolean flag ${name} takes no value`, `Unexpected value on boolean flag ${name}`);
        }
        parsed[name] = true;
      } else if (valSet.has(name)) {
        let value;
        if (eq !== -1) {
          value = tok.slice(eq + 1);
        } else {
          if (i + 1 >= args.length) {
            throw usageError('MISSING_FLAG_VALUE', `Missing value for ${name}`, `Flag ${name} requires a value.`);
          }
          value = args[++i];
        }
        if (parsed[name] !== undefined) {
          throw usageError('DUPLICATE_FLAG', `Duplicate flag ${name}`, `Flag ${name} was supplied more than once.`);
        }
        parsed[name] = value;
      } else {
        throw usageError('UNKNOWN_FLAG', `Unknown flag ${name}`, `Flag "${name}" is not allowed on this command.`);
      }
    } else {
      positionals.push(tok);
    }
  }
  return { flags: parsed, positionals };
}

function readParamsInput(flags, readStdin) {
  const hasFile = flags['--params-file'] !== undefined;
  const hasStdin = Boolean(flags['--params-stdin']);
  if (hasFile === hasStdin) {
    throw usageError(
      'PARAMS_SOURCE_REQUIRED',
      'Exactly one of --params-file or --params-stdin is required',
      'Pass sensitive or structured JSON inputs via --params-file <path> or --params-stdin.',
    );
  }
  let raw;
  try {
    raw = hasFile
      ? fs.readFileSync(flags['--params-file'], 'utf8')
      : readStdin();
  } catch (err) {
    throw dataError('PARAMS_READ_FAILED', 'Could not read parameters input', err.message);
  }
  // Strip UTF-8 BOM written by Windows PowerShell 5.1 Out-File/Set-Content -Encoding UTF8
  const cleaned = raw.replace(/^\uFEFF/, '');
  try {
    return JSON.parse(cleaned);
  } catch {
    // Never echo raw JSON.parse error message, which may quote sensitive input snippets
    throw dataError('PARAMS_JSON_INVALID', 'Parameters input is not valid JSON', 'Input could not be parsed as valid JSON (check syntax and UTF-8 encoding).');
  }
}

function readVoiceInput(args, io) {
  const stdin = args.length === 1 && args[0] === '--params-stdin';
  const file = args.length === 2 && args[0] === '--params-file' && !args[1].startsWith('--') ? args[1] : null;
  if (!stdin && !file) throw usageError('PARAMS_SOURCE_REQUIRED', 'Invalid voice parameters', 'Use one JSON file or stdin.');
  let fd;
  try {
    if (stdin && io.readStdin) return parseVoiceJson(io.readStdin());
    fd = stdin ? 0 : fs.openSync(file, 'r');
    const chunks = [];
    let size = 0;
    while (size <= VOICE_INPUT_BYTES) {
      const chunk = Buffer.allocUnsafe(Math.min(65536, VOICE_INPUT_BYTES + 1 - size));
      const n = fs.readSync(fd, chunk, 0, chunk.length, null);
      if (!n) break;
      size += n;
      chunks.push(chunk.subarray(0, n));
    }
    return parseVoiceJson(Buffer.concat(chunks, size));
  } catch {
    throw dataError('INVALID_VOICE_INPUT', 'Invalid voice input', 'Provide bounded UTF-8 JSON with unique keys and decimal quantities as strings.');
  } finally {
    if (!stdin && fd !== undefined) fs.closeSync(fd);
  }
}

function parseIntFlag(raw, name) {
  if (raw === undefined) throw usageError('MISSING_REQUIRED_FLAG', `Missing ${name}`, `Flag ${name} is required.`);
  if (!/^\d+$/.test(raw)) throw dataError('INVALID_INTEGER', `Invalid integer for ${name}`, `Expected non-negative integer, got "${raw}".`);
  return Number(raw);
}

export async function run(argv, io = {}) {
  const { writeJson, writeRaw, readStdin, env } = makeWriters(io);
  assertNoForbiddenCliFlags(argv);

  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h') {
    if (argv.length > 1) {
      throw usageError('EXTRA_ARG', 'Unexpected trailing arguments after --help', 'Run `agent-cli-kit --help` with no extra arguments.');
    }
    writeJson({
      ok: true,
      name: pkg.name,
      version: pkg.version,
      exit_codes: EXIT_CODES,
      commands: Object.keys(COMMAND_SCHEMAS),
      hint: 'Run `agent-cli-kit schema` for full machine-readable command schemas.',
    });
    return EXIT_CODES.OK;
  }

  if (argv[0] === '--version' || argv[0] === '-v') {
    if (argv.length > 1) {
      throw usageError('EXTRA_ARG', 'Unexpected trailing arguments after --version', 'Run `agent-cli-kit --version` with no extra arguments.');
    }
    writeJson({ ok: true, name: pkg.name, version: pkg.version });
    return EXIT_CODES.OK;
  }

  const cmd = argv[0];
  const rest = argv.slice(1);

  if (cmd === 'voice') {
    const [mode, ...args] = rest;
    if (!['plan', 'answer', 'score'].includes(mode)) {
      throw usageError('UNKNOWN_COMMAND', 'Unknown voice operation', 'Use voice answer, voice plan or voice score.');
    }
    const input = readVoiceInput(args, io);
    let result;
    try {
      if (mode === 'answer') {
        if (!input || !Object.hasOwn(input, 'response') || Object.keys(input).length !== 2) throw new TypeError();
        result = projectVoiceAnswer(input.response, input.spec);
      } else {
        result = mode === 'plan' ? planVoiceTurn(input) : scoreVoiceTurns(input);
      }
    } catch {
      throw dataError('INVALID_VOICE_INPUT', 'Invalid voice input', 'Check the documented input contract.');
    }
    writeRaw(JSON.stringify(result) + '\n');
    return result.ok === false ? EXIT_CODES.DATAERR : EXIT_CODES.OK;
  }

  if (cmd === 'schema') {
    const { flags, positionals } = parseFlags(rest, [], ['--compact']);
    if (positionals.length > 2) {
      throw usageError('EXTRA_ARG', 'Too many arguments to schema', 'Usage: agent-cli-kit schema [command [subcommand]] [--compact]');
    }
    const compact = Boolean(flags['--compact']);
    if (positionals.length === 0) {
      if (compact) {
        writeRaw(`${JSON.stringify(buildCommandIndex(COMMAND_SCHEMAS))}\n`);
        return EXIT_CODES.OK;
      }
      writeJson({ ok: true, name: pkg.name, version: pkg.version, exit_codes: EXIT_CODES, schemas: COMMAND_SCHEMAS });
      return EXIT_CODES.OK;
    }
    const key = positionals.join(' ');
    if (!COMMAND_SCHEMAS[key]) {
      throw dataError('UNKNOWN_COMMAND_SCHEMA', `No schema for "${key}"`, `Valid commands: ${Object.keys(COMMAND_SCHEMAS).join(', ')}`);
    }
    if (compact) {
      writeRaw(`${JSON.stringify({ ok: true, command: key, schema: COMMAND_SCHEMAS[key] })}\n`);
      return EXIT_CODES.OK;
    }
    writeJson({ ok: true, command: key, schema: COMMAND_SCHEMAS[key] });
    return EXIT_CODES.OK;
  }

  if (cmd === 'doctor') {
    const { positionals } = parseFlags(rest, [], []);
    if (positionals.length > 0) throw usageError('EXTRA_ARG', 'Unexpected arguments to doctor', 'doctor accepts no positional arguments.');
    const [major, minor] = process.versions.node.split('.').map(Number);
    const nodeOk = major > 22 || (major === 22 && minor >= 16);
    writeJson({
      ok: nodeOk,
      name: pkg.name,
      version: pkg.version,
      node_version: process.versions.node,
      min_node_version: '22.16.0',
      platform: process.platform,
      arch: process.arch,
      stdout_is_tty: Boolean(process.stdout.isTTY),
      controls_count: AUDIT_CONTROLS.length,
      zero_external_runtime_deps: true,
      signature_algorithms: detectSignatureAlgorithms(),
      dpop_algorithms: detectDpopAlgorithms(),
      track_a_pg_options_preview: buildTrackAPoolOptions(),
    });
    return nodeOk ? EXIT_CODES.OK : EXIT_CODES.CONFIG;
  }

  if (cmd === 'key') {
    const sub = rest[0];
    const subArgs = rest.slice(1);
    if (sub === 'mint') {
      const { flags, positionals } = parseFlags(subArgs, ['--vendor', '--env'], []);
      if (positionals.length > 0) throw usageError('EXTRA_ARG', 'Unexpected positional argument', 'key mint takes only --vendor and --env.');
      const minted = mintKey({ vendor: flags['--vendor'] ?? DEFAULT_VENDOR, env: flags['--env'] ?? 'live' });
      writeJson({
        ok: true,
        warning: 'Store token securely now; persist only peppered HMAC-SHA256 digest on server and emit Cache-Control: no-store.',
        vendor: minted.vendor,
        env: minted.env,
        key_id: minted.keyId,
        length: minted.length,
        entropy_full_bits_per_char: Number(shannonEntropy(minted.token).toFixed(2)),
        entropy_secret_bits_per_char: Number(shannonEntropy(minted.secret).toFixed(2)),
        token: minted.token,
      });
      return EXIT_CODES.OK;
    }
    if (sub === 'verify') {
      const { flags, positionals } = parseFlags(subArgs, ['--params-file', '--vendor', '--env'], ['--params-stdin']);
      if (positionals.length > 0) throw usageError('EXTRA_ARG', 'Unexpected positional argument', 'Pass token JSON via --params-file or --params-stdin.');
      const input = readParamsInput(flags, readStdin);
      const res = parseAndVerifyKey(input.token, {
        vendor: flags['--vendor'] ?? null,
        expectedEnv: flags['--env'] ?? null,
      });
      if (!res.ok) {
        writeJson(createProblemDetails({
          status: 422,
          errorCode: `KEY_${res.reason}`,
          title: 'Key offline verification failed',
          detail: `Offline format/CRC32 gate rejected key (${res.reason}) with 0 DB queries.`,
          exitCode: EXIT_CODES.DATAERR,
        }));
        return EXIT_CODES.DATAERR;
      }
      writeJson({ ok: true, db_queries: 0, vendor: res.vendor, env: res.env, key_id: res.keyId, length: res.length });
      return EXIT_CODES.OK;
    }
    if (sub === 'gitleaks') {
      const { flags, positionals } = parseFlags(subArgs, ['--vendor'], []);
      if (positionals.length > 0) throw usageError('EXTRA_ARG', 'Unexpected positional argument', 'key gitleaks accepts only --vendor.');
      const vendor = flags['--vendor'] ?? DEFAULT_VENDOR;
      writeJson({ ok: true, vendor, toml: generateGitleaksRule({ vendor }) });
      return EXIT_CODES.OK;
    }
    throw usageError('UNKNOWN_SUBCOMMAND', `Unknown key subcommand "${sub || ''}"`, 'Valid key subcommands: mint, verify, gitleaks.');
  }

  if (cmd === 'cursor') {
    const sub = rest[0];
    if (sub !== 'sign' && sub !== 'verify') {
      throw usageError('UNKNOWN_SUBCOMMAND', `Unknown cursor subcommand "${sub || ''}"`, 'Valid cursor subcommands: sign, verify.');
    }
    const subArgs = rest.slice(1);
    const { flags, positionals } = parseFlags(subArgs, ['--params-file'], ['--params-stdin']);
    if (positionals.length > 0) throw usageError('EXTRA_ARG', 'Unexpected positional argument', 'Pass JSON via --params-file or --params-stdin.');
    const input = readParamsInput(flags, readStdin);
    const keyBuf = Buffer.from(String(input.cursor_key_hex || ''), 'hex');
    if (sub === 'sign') {
      const filterHash = input.filter_hash || hashFilterParams(input.filters || {});
      const cursor = signCursor({ ...input.payload, filter_hash: filterHash }, keyBuf);
      writeJson({ ok: true, filter_hash: filterHash, cursor });
      return EXIT_CODES.OK;
    }
    const expected = {
      ...input.expected,
      filter_hash: input.expected?.filter_hash || hashFilterParams(input.expected?.filters || {}),
    };
    const res = verifyCursor(input.cursor, expected, keyBuf);
    if (!res.ok) {
      writeJson(createProblemDetails({
        status: 422,
        errorCode: res.code,
        title: 'Cursor verification failed',
        detail: `Cursor rejected: ${res.code}`,
        exitCode: EXIT_CODES.DATAERR,
      }));
      return EXIT_CODES.DATAERR;
    }
    writeJson({ ok: true, payload: res.payload });
    return EXIT_CODES.OK;
  }

  if (cmd === 'scrub') {
    const { flags, positionals } = parseFlags(rest, ['--params-file', '--mode', '--label'], ['--params-stdin']);
    if (positionals.length > 0) throw usageError('EXTRA_ARG', 'Unexpected positional argument', 'Pass text JSON via --params-file or --params-stdin.');
    const input = readParamsInput(flags, readStdin);
    const mode = flags['--mode'] ?? 'delimit';
    if (!['delimit', 'datamark'].includes(mode)) {
      throw dataError('INVALID_SCRUB_MODE', 'Invalid scrub mode', 'Mode must be "delimit" or "datamark".');
    }
    const scrubbed = scrubUntrustedText(input.text ?? '');
    const spotlight = spotlightUntrustedData(input.text ?? '', {
      mode,
      label: flags['--label'] ?? 'UNTRUSTED_DATA',
    });
    const redacted = redactSecrets(spotlight.text);
    writeJson({
      ok: true,
      mode,
      stripped_invisible_chars: scrubbed.strippedCount,
      redacted_secret_patterns: redacted.redactions,
      cleaned: scrubbed.cleaned,
      spotlighted: redacted.text,
    });
    return EXIT_CODES.OK;
  }

  if (cmd === 'ratelimit') {
    const sub = rest[0];
    const subArgs = rest.slice(1);
    if (sub === 'build') {
      const { flags, positionals } = parseFlags(
        subArgs,
        ['--quota', '--remaining', '--window', '--reset', '--cost', '--name', '--partition'],
        [],
      );
      if (positionals.length > 0) throw usageError('EXTRA_ARG', 'Unexpected positional argument', 'ratelimit build takes flags only.');
      const quota = parseIntFlag(flags['--quota'], '--quota');
      const remaining = parseIntFlag(flags['--remaining'], '--remaining');
      const windowSec = parseIntFlag(flags['--window'], '--window');
      const resetSec = flags['--reset'] !== undefined ? parseIntFlag(flags['--reset'], '--reset') : windowSec;
      const cost = flags['--cost'] !== undefined ? parseIntFlag(flags['--cost'], '--cost') : null;
      const headers = buildRateLimitHeaders({
        policyName: flags['--name'] ?? 'agent-ro-default',
        quota,
        remaining,
        windowSec,
        resetSec,
        cost,
        partitionKey: flags['--partition'] ?? null,
      });
      writeJson({ ok: true, draft: 'draft-ietf-httpapi-ratelimit-headers-12', headers, parsed: parseRateLimitHeader(headers.RateLimit) });
      return EXIT_CODES.OK;
    }
    throw usageError('UNKNOWN_SUBCOMMAND', `Unknown ratelimit subcommand "${sub || ''}"`, 'Valid ratelimit subcommand: build.');
  }

  if (cmd === 'pg-sql') {
    const { flags, positionals } = parseFlags(
      rest,
      ['--track', '--schema', '--table', '--view', '--columns', '--app-role', '--agent-role', '--tenant-column', '--db-name'],
      [],
    );
    if (positionals.length > 0) throw usageError('EXTRA_ARG', 'Unexpected positional argument', 'pg-sql takes flags only.');
    const track = (flags['--track'] || '').toLowerCase();
    if (track !== 'a' && track !== 'b') {
      throw usageError('INVALID_TRACK', 'Required --track must be "a" or "b"', 'Use --track a (managed PG PGC_USERSET) or --track b (dedicated PG full DDL).');
    }
    const allowedColumns = flags['--columns']
      ? flags['--columns'].split(',').map((s) => s.trim()).filter(Boolean)
      : undefined;
    const sql = track === 'a'
      ? generateTrackASql({
          sourceSchema: flags['--schema'] ?? 'app',
          sourceTable: flags['--table'] ?? 'work_orders',
          viewName: flags['--view'] ?? 'v1_work_orders',
          ...(allowedColumns ? { allowedColumns } : {}),
        })
      : generateTrackBSql({
          dbName: flags['--db-name'] ?? 'app_db',
          agentRole: flags['--agent-role'] ?? 'agent_ro',
          appOwnerRole: flags['--app-role'] ?? 'app_owner',
          sourceSchema: flags['--schema'] ?? 'app',
          sourceTable: flags['--table'] ?? 'work_orders',
          viewName: flags['--view'] ?? 'v1_work_orders',
          tenantColumn: flags['--tenant-column'] ?? 'site_code',
          ...(allowedColumns ? { allowedColumns } : {}),
        });
    writeJson({
      ok: true,
      track,
      ...(track === 'a' ? { pool_startup_options: buildTrackAPoolOptions() } : {}),
      search_path_audit_sql: SEARCH_PATH_AUDIT_SQL,
      stats_ext_audit_sql: PG_STATS_EXT_AUDIT_SQL,
      tls_pqc_audit_sql: PG_TLS_PQC_AUDIT_SQL,
      rls_policy_audit_sql: RLS_POLICY_AUDIT_SQL,
      privilege_audit_sql: PG_PRIVILEGE_AUDIT_SQL,
      sql,
    });
    return EXIT_CODES.OK;
  }

  if (cmd === 'audit') {
    const { flags, positionals } = parseFlags(rest, ['--project', '--format', '--baseline', '--suppressions'], ['--fail-on-finding', '--fail-on-incomplete']);
    if (positionals.length > 0) throw usageError('EXTRA_ARG', 'Unexpected positional argument', 'Use --project <dir>.');
    if (!flags['--project']) throw usageError('MISSING_REQUIRED_FLAG', 'Missing --project', 'Flag --project <dir> is required.');
    const format = flags['--format'] ?? 'json';
    if (!['json', 'sarif'].includes(format)) {
      throw dataError('INVALID_AUDIT_FORMAT', 'Invalid audit format', 'Format must be "json" (default) or "sarif".');
    }
    if (format !== 'sarif' && (flags['--baseline'] || flags['--suppressions'])) {
      throw usageError('SARIF_ONLY_FLAG', '--baseline/--suppressions require --format sarif', 'Baseline and suppression declarations apply to SARIF output only.');
    }
    const report = auditProject(flags['--project']);
    if (format === 'sarif') {
      const readJsonFlag = (name) => {
        if (!flags[name]) return null;
        try {
          return JSON.parse(fs.readFileSync(flags[name], 'utf8').replace(/^\uFEFF/, ''));
        } catch {
          throw dataError('AUDIT_INPUT_INVALID', `Could not read ${name} as JSON`, `Flag ${name} must point to a readable JSON file.`);
        }
      };
      writeJson(buildSarifReport(report, {
        baseline: readJsonFlag('--baseline'),
        suppressions: readJsonFlag('--suppressions'),
        version: pkg.version,
      }));
    } else {
      writeJson(report);
    }
    if (flags['--fail-on-finding'] && report.findings_count > 0) {
      return EXIT_CODES.DATAERR;
    }
    if (flags['--fail-on-incomplete'] && report.incomplete) return EXIT_CODES.TEMPFAIL;
    return EXIT_CODES.OK;
  }

  if (cmd === 'audit-log') {
    const sub = rest[0];
    const subArgs = rest.slice(1);
    if (sub === 'replay') {
      const { flags, positionals } = parseFlags(subArgs, ['--file', '--policy'], []);
      if (positionals.length > 0) throw usageError('EXTRA_ARG', 'Unexpected positional argument', 'Use --file <audit.jsonl> --policy <policy.json>.');
      if (!flags['--file'] || !flags['--policy']) {
        throw usageError('MISSING_REQUIRED_FLAG', 'Missing --file or --policy', 'Flags --file <audit.jsonl> and --policy <policy.json> are required.');
      }
      let rawLog;
      try {
        rawLog = fs.readFileSync(flags['--file'], 'utf8');
      } catch (err) {
        throw dataError('AUDIT_LOG_READ_FAILED', 'Could not read audit log file', err.message);
      }
      let policyObj;
      try {
        policyObj = JSON.parse(fs.readFileSync(flags['--policy'], 'utf8').replace(/^\uFEFF/, ''));
      } catch {
        throw dataError('POLICY_READ_FAILED', 'Could not read policy JSON', 'Flag --policy must point to a readable JSON policy object.');
      }
      let report;
      try {
        report = replayPolicyOverAuditChain(rawLog, policyObj);
      } catch {
        throw dataError(
          'AUDIT_LOG_REPLAY_INVALID',
          'Invalid audit log or policy input',
          'Flag --file must contain valid JSONL audit-log objects and --policy must be a valid policy object.',
        );
      }
      writeJson(report);
      return EXIT_CODES.OK;
    }
    if (sub !== 'verify') {
      throw usageError('UNKNOWN_SUBCOMMAND', `Unknown audit-log subcommand "${sub || ''}"`, 'Valid audit-log subcommands: verify, replay.');
    }
    const { flags, positionals } = parseFlags(subArgs, ['--file', '--receipt', '--public-key'], []);
    if (positionals.length > 0) throw usageError('EXTRA_ARG', 'Unexpected positional argument', 'Use --file <audit.jsonl>.');
    if (!flags['--file']) throw usageError('MISSING_REQUIRED_FLAG', 'Missing --file', 'Flag --file <audit.jsonl> is required.');
    if (flags['--public-key'] && !flags['--receipt']) {
      throw usageError('RECEIPT_REQUIRED', '--public-key requires --receipt', 'Provide --receipt <receipt.json> when verifying a receipt signature.');
    }
    let rawLog;
    try {
      rawLog = fs.readFileSync(flags['--file'], 'utf8');
    } catch (err) {
      throw dataError('AUDIT_LOG_READ_FAILED', 'Could not read audit log file', err.message);
    }
    let receipts = [];
    if (flags['--receipt']) {
      try {
        const parsedReceipt = JSON.parse(fs.readFileSync(flags['--receipt'], 'utf8').replace(/^\uFEFF/, ''));
        receipts = Array.isArray(parsedReceipt) ? parsedReceipt : [parsedReceipt];
      } catch {
        throw dataError('RECEIPT_READ_FAILED', 'Could not read receipt JSON', 'Flag --receipt must point to a readable JSON receipt file.');
      }
      if (receipts.length === 0) {
        throw dataError('RECEIPT_MISSING', 'Receipt file contains no receipts', 'Flag --receipt must contain at least one receipt object.');
      }
    }
    let publicKey = null;
    if (flags['--public-key']) {
      try {
        publicKey = fs.readFileSync(flags['--public-key'], 'utf8');
      } catch (err) {
        throw dataError('PUBLIC_KEY_READ_FAILED', 'Could not read public key file', err.message);
      }
    }
    const result = verifyAuditChain(rawLog, { receipts, publicKey });
    writeJson(result);
    return result.ok ? EXIT_CODES.OK : EXIT_CODES.DATAERR;
  }

  if (cmd === 'mcp-pin') {
    const sub = rest[0];
    const subArgs = rest.slice(1);
    if (!['sign', 'verify', 'scan', 'capabilities', 'collisions'].includes(sub)) {
      throw usageError('UNKNOWN_SUBCOMMAND', `Unknown mcp-pin subcommand "${sub || ''}"`, 'Valid mcp-pin subcommands: sign, verify, scan, capabilities, collisions.');
    }
    const { flags, positionals } = parseFlags(
      subArgs,
      ['--tools', '--pin', '--server', '--allow-capability', '--artifacts', '--skill-dir', '--edit-distance', '--jaccard'],
      ['--params-stdin', '--multipath'],
    );
    if (positionals.length > 0) throw usageError('EXTRA_ARG', 'Unexpected positional argument', 'Pass snapshots via --tools <path>, --params-stdin, or --skill-dir <dir>.');
    const readSnapshot = () => {
      const hasFile = flags['--tools'] !== undefined;
      if (hasFile && flags['--params-stdin']) {
        throw usageError('PARAMS_SOURCE_REQUIRED', 'Use either --tools or --params-stdin', 'Provide exactly one tools snapshot source.');
      }
      if (!hasFile && !flags['--params-stdin']) {
        throw usageError('MISSING_REQUIRED_FLAG', 'Missing --tools', 'Flag --tools <tools.json> (or --params-stdin) is required.');
      }
      let raw;
      try {
        raw = hasFile ? fs.readFileSync(flags['--tools'], 'utf8') : readStdin();
      } catch (err) {
        throw dataError('TOOLS_READ_FAILED', 'Could not read tools snapshot', err.message);
      }
      try {
        return JSON.parse(raw.replace(/^\uFEFF/, ''));
      } catch {
        throw dataError('TOOLS_JSON_INVALID', 'Tools snapshot is not valid JSON', 'Input could not be parsed as valid JSON.');
      }
    };
    const collectArtifactFiles = (rootDir) => {
      const files = [];
      const walk = (dir) => {
        for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
          if (ent.name === '.git' || ent.name === 'node_modules') continue;
          const full = path.join(dir, ent.name);
          if (ent.isSymbolicLink()) continue;
          if (ent.isDirectory()) walk(full);
          else if (ent.isFile()) files.push(path.relative(rootDir, full).replace(/\\/g, '/'));
          if (files.length > 64) {
            throw dataError('TOO_MANY_ARTIFACTS', 'Artifact directory exceeds 64-file cap', 'Pin at most 64 implementation artifact files.');
          }
        }
      };
      try {
        walk(path.resolve(rootDir));
      } catch (err) {
        if (err instanceof CliError) throw err;
        throw dataError('ARTIFACTS_READ_FAILED', 'Could not read artifacts directory', err.message);
      }
      return files.sort();
    };
    if (sub === 'sign') {
      if (flags['--skill-dir'] !== undefined) {
        if (flags['--tools'] !== undefined || flags['--params-stdin']) {
          throw usageError('CONFLICTING_FLAGS', 'Use either --skill-dir or --tools', 'Skill bundle pinning does not combine with --tools.');
        }
        const pin = pinSkillBundle(flags['--skill-dir']);
        writeJson({ ok: true, ...pin });
        return EXIT_CODES.OK;
      }
      const snapshot = readSnapshot();
      const artifactsDir = flags['--artifacts'] ?? null;
      const artifactFiles = artifactsDir ? collectArtifactFiles(artifactsDir) : null;
      const snapObj = snapshot && typeof snapshot === 'object' && !Array.isArray(snapshot)
        ? (snapshot.result && typeof snapshot.result === 'object' && !Array.isArray(snapshot.result) ? snapshot.result : snapshot)
        : null;
      const pin = signToolSnapshot(snapshot, {
        server: flags['--server'] ?? 'unknown',
        ...(artifactFiles ? { artifacts: artifactFiles, baseDir: path.resolve(artifactsDir) } : {}),
        ...(snapObj && snapObj.prompts !== undefined ? { prompts: snapObj.prompts } : {}),
        ...(snapObj && snapObj.resources !== undefined ? { resources: snapObj.resources } : {}),
        ...(snapObj && typeof snapObj.instructions === 'string' ? { instructions: snapObj.instructions } : {}),
      });
      writeJson({ ok: true, ...pin });
      return EXIT_CODES.OK;
    }
    if (sub === 'scan') {
      if (flags['--skill-dir'] !== undefined) {
        if (flags['--tools'] !== undefined || flags['--params-stdin']) {
          throw usageError('CONFLICTING_FLAGS', 'Use either --skill-dir or --tools', 'Skill bundle scanning does not combine with --tools.');
        }
        const result = scanSkillBundle(flags['--skill-dir'], { multiPath: true });
        writeJson(result);
        return result.ok ? EXIT_CODES.OK : EXIT_CODES.DATAERR;
      }
      const snapshot = readSnapshot();
      const result = scanMcpSnapshot(snapshot, { multiPath: Boolean(flags['--multipath']) });
      writeJson(result);
      return result.ok ? EXIT_CODES.OK : EXIT_CODES.DATAERR;
    }
    if (sub === 'capabilities') {
      const snapshot = readSnapshot();
      const allow = flags['--allow-capability']
        ? flags['--allow-capability'].split(',').map((s) => s.trim()).filter(Boolean)
        : [];
      const result = classifyToolCapabilities(snapshot, { allow });
      writeJson(result);
      return result.ok ? EXIT_CODES.OK : EXIT_CODES.DATAERR;
    }
    if (sub === 'collisions') {
      const snapshot = readSnapshot();
      const maxEditDistance = flags['--edit-distance'] !== undefined
        ? parseIntFlag(flags['--edit-distance'], '--edit-distance')
        : 2;
      let descriptionJaccardThreshold = 0.75;
      if (flags['--jaccard'] !== undefined) {
        const parsed = Number(flags['--jaccard']);
        if (!Number.isFinite(parsed) || parsed <= 0 || parsed > 1) {
          throw dataError('INVALID_JACCARD', 'Invalid --jaccard threshold', 'Expected a number in (0, 1].');
        }
        descriptionJaccardThreshold = parsed;
      }
      const result = detectToolCollisions(snapshot, { maxEditDistance, descriptionJaccardThreshold });
      writeJson(result);
      return result.ok ? EXIT_CODES.OK : EXIT_CODES.DATAERR;
    }
    if (!flags['--pin']) throw usageError('MISSING_REQUIRED_FLAG', 'Missing --pin', 'Flag --pin <pin.json> is required.');
    let pin;
    try {
      pin = JSON.parse(fs.readFileSync(flags['--pin'], 'utf8').replace(/^\uFEFF/, ''));
    } catch {
      throw dataError('PIN_READ_FAILED', 'Could not read pin file', 'Flag --pin must point to a readable JSON pin file.');
    }
    if (flags['--skill-dir'] !== undefined || pin?.schema === SKILL_PIN_SCHEMA) {
      if (!flags['--skill-dir']) {
        throw usageError('MISSING_REQUIRED_FLAG', 'Missing --skill-dir', 'Skill bundle pins require --skill-dir <dir>.');
      }
      const result = verifySkillBundle(pin, flags['--skill-dir']);
      writeJson(result);
      return result.ok ? EXIT_CODES.OK : EXIT_CODES.DATAERR;
    }
    const snapshot = readSnapshot();
    const artifactsDir = flags['--artifacts'] ?? null;
    const liveArtifacts = artifactsDir ? collectArtifactFiles(artifactsDir) : null;
    const snapObj = snapshot && typeof snapshot === 'object' && !Array.isArray(snapshot)
      ? (snapshot.result && typeof snapshot.result === 'object' && !Array.isArray(snapshot.result) ? snapshot.result : snapshot)
      : null;
    const result = verifyToolSnapshot(pin, snapshot, {
      ...(artifactsDir ? { baseDir: path.resolve(artifactsDir), liveArtifacts } : {}),
      ...(snapObj && snapObj.prompts !== undefined ? { livePrompts: snapObj.prompts } : {}),
      ...(snapObj && snapObj.resources !== undefined ? { liveResources: snapObj.resources } : {}),
      ...(snapObj && typeof snapObj.instructions === 'string' ? { liveInstructions: snapObj.instructions } : {}),
    });
    writeJson(result);
    return result.ok ? EXIT_CODES.OK : EXIT_CODES.DATAERR;
  }

  if (cmd === 'dpop') {
    const sub = rest[0];
    const subArgs = rest.slice(1);
    if (sub !== 'verify') {
      throw usageError('UNKNOWN_SUBCOMMAND', `Unknown dpop subcommand "${sub || ''}"`, 'Valid dpop subcommand: verify.');
    }
    const { flags, positionals } = parseFlags(subArgs, ['--params-file'], ['--params-stdin']);
    if (positionals.length > 0) throw usageError('EXTRA_ARG', 'Unexpected positional argument', 'Pass JSON via --params-file or --params-stdin.');
    const input = readParamsInput(flags, readStdin);
    const result = verifyDpopProof(input.proof, {
      method: input.method,
      url: input.url,
      expectedThumbprint: input.expected_thumbprint ?? null,
      accessToken: input.access_token ?? null,
      expectedNonce: input.expected_nonce ?? null,
      ...(input.allowed_algorithms !== undefined ? { allowedAlgorithms: input.allowed_algorithms } : {}),
      ...(input.now !== undefined ? { now: input.now } : {}),
      ...(input.max_age_sec !== undefined ? { maxAgeSec: input.max_age_sec } : {}),
    });
    writeJson(result);
    return result.ok ? EXIT_CODES.OK : EXIT_CODES.DATAERR;
  }

  if (cmd === 'scaffold') {
    const { flags, positionals } = parseFlags(
      rest,
      ['--out', '--vendor', '--host', '--resources'],
      ['--overwrite', '--plugin-manifests', '--include-installer'],
    );
    if (positionals.length > 0) throw usageError('EXTRA_ARG', 'Unexpected positional argument', 'Use --out <dir>.');
    if (!flags['--out']) throw usageError('MISSING_REQUIRED_FLAG', 'Missing --out', 'Flag --out <dir> is required.');
    const resources = flags['--resources']
      ? flags['--resources'].split(',').map((s) => s.trim()).filter(Boolean)
      : undefined;
    const res = scaffoldAgentCliProject({
      outDir: flags['--out'],
      vendor: flags['--vendor'] ?? DEFAULT_VENDOR,
      targetHost: flags['--host'] ?? 'api.example.com',
      ...(resources ? { resources } : {}),
      overwrite: Boolean(flags['--overwrite']),
      pluginManifests: Boolean(flags['--plugin-manifests']),
      includeInstaller: Boolean(flags['--include-installer']),
    });
    writeJson(res);
    return EXIT_CODES.OK;
  }

  if (cmd === 'proxy') {
    const { flags, positionals } = parseFlags(
      rest,
      ['--target', '--allow-prefix', '--listen', '--audit-log', '--user-agent', '--socket-mode'],
      ['--allow-insecure-localhost', '--ssrf-guard', '--scrub-untrusted-responses', '--redact-encoded-secrets', '--correlation-ids', '--audit-chain'],
    );
    if (positionals.length > 0) throw usageError('EXTRA_ARG', 'Unexpected positional argument', 'proxy takes flags only.');
    if (!flags['--target'] || !flags['--allow-prefix']) {
      throw usageError('MISSING_REQUIRED_FLAG', 'Missing --target or --allow-prefix', 'Specify --target <https-url> and --allow-prefix </path/>.');
    }
    if (flags['--audit-chain'] && !flags['--audit-log']) {
      throw usageError('AUDIT_LOG_REQUIRED', '--audit-chain requires --audit-log <path>', 'Specify --audit-log <path> alongside --audit-chain.');
    }
    const token = env.AGENT_CLI_KIT_PROXY_TOKEN || '';
    if (!token) {
      throw new CliError(createProblemDetails({
        status: 500,
        errorCode: 'CREDENTIAL_MISSING',
        title: 'Proxy token missing',
        detail: 'Set AGENT_CLI_KIT_PROXY_TOKEN in the host environment outside the agent sandbox.',
        exitCode: EXIT_CODES.CONFIG,
      }));
    }
    const listenArg = flags['--listen'] || '127.0.0.1:8787';
    let listenTarget;
    if (listenArg.startsWith('\\\\.\\pipe\\') || listenArg.startsWith('/')) {
      listenTarget = listenArg;
    } else {
      let host;
      let portStr;
      if (listenArg.startsWith('[')) {
        const closeBracket = listenArg.indexOf(']:');
        if (closeBracket <= 1) {
          throw usageError('INVALID_LISTEN', 'Invalid IPv6 --listen address', 'Use [::1]:port, 127.0.0.1:port, Unix socket path, or Windows \\\\.\\pipe\\name.');
        }
        host = listenArg.slice(1, closeBracket);
        portStr = listenArg.slice(closeBracket + 2);
      } else {
        const idx = listenArg.lastIndexOf(':');
        if (idx <= 0) {
          throw usageError('INVALID_LISTEN', 'Invalid --listen address', 'Use 127.0.0.1:port, [::1]:port, Unix socket path, or Windows \\\\.\\pipe\\name.');
        }
        host = listenArg.slice(0, idx);
        portStr = listenArg.slice(idx + 1);
      }
      if (!/^\d+$/.test(portStr)) {
        throw usageError('INVALID_LISTEN_PORT', 'Invalid --listen port', 'Port must be a non-empty integer between 0 and 65535.');
      }
      const port = Number(portStr);
      if (port < 0 || port > 65535) {
        throw usageError('INVALID_LISTEN_PORT', 'Invalid --listen port', 'Port must be 0..65535.');
      }
      if (!['127.0.0.1', 'localhost', '::1'].includes(host.toLowerCase())) {
        throw usageError(
          'NON_LOOPBACK_LISTEN_FORBIDDEN',
          'Tier-1 proxy must bind to loopback, UDS, or Named Pipe only',
          `Refused non-loopback listen host "${host}" to avoid exposing an unauthenticated credential injector on the network.`,
        );
      }
      listenTarget = { host, port };
    }
    let socketMode = null;
    if (flags['--socket-mode'] !== undefined) {
      if (!/^[0-7]{3,4}$/.test(flags['--socket-mode'])) {
        throw usageError('INVALID_SOCKET_MODE', 'Invalid --socket-mode value', 'Use an octal mode with no world access, e.g. 600 or 660.');
      }
      socketMode = parseInt(flags['--socket-mode'], 8);
      if (socketMode < 0o400 || socketMode > 0o770 || (socketMode & 0o007) !== 0) {
        throw usageError('INVALID_SOCKET_MODE', 'Unsafe --socket-mode value', 'socket mode must grant no world access (e.g. 600 or 660).');
      }
      if (typeof listenTarget !== 'string' || !listenTarget.startsWith('/')) {
        throw usageError('SOCKET_MODE_REQUIRES_UDS', '--socket-mode requires a Unix socket --listen path', 'Use --listen /path/to/proxy.sock --socket-mode 600.');
      }
    }
    const clientToken = env.AGENT_CLI_KIT_PROXY_CLIENT_TOKEN || null;
    let auditFd = null;
    let onAudit = null;
    const redactEncodedSecrets = Boolean(flags['--redact-encoded-secrets']);
    if (flags['--audit-log']) {
      let chain = null;
      let existingRaw = '';
      if (fs.existsSync(flags['--audit-log'])) {
        try {
          existingRaw = fs.readFileSync(flags['--audit-log'], 'utf8');
        } catch (err) {
          throw new CliError(createProblemDetails({
            status: 500, errorCode: 'AUDIT_LOG_UNAVAILABLE', title: 'Could not read existing proxy audit log',
            detail: err.message, exitCode: EXIT_CODES.CONFIG,
          }));
        }
      }
      if (flags['--audit-chain']) {
        const existing = existingRaw.trim();
        if (existing) {
          const check = verifyAuditChain(existing);
          if (!check.ok) {
            throw new CliError(createProblemDetails({
              status: 422, errorCode: 'AUDIT_CHAIN_CORRUPTED',
              title: 'Existing audit chain failed verification',
              detail: `Refusing to append to corrupted audit chain (${check.code}).`,
              exitCode: EXIT_CODES.DATAERR,
            }));
          }
          chain = createAuditChain({ genesisHash: check.head_hash, startSeq: check.verified_count });
        } else {
          chain = createAuditChain();
        }
      }
      let needsLeadingNewline = existingRaw.length > 0 && !existingRaw.endsWith('\n');
      try {
        auditFd = fs.openSync(flags['--audit-log'], 'a', 0o600);
      } catch (err) {
        throw new CliError(createProblemDetails({
          status: 500, errorCode: 'AUDIT_LOG_UNAVAILABLE', title: 'Could not open proxy audit log',
          detail: err.message, exitCode: EXIT_CODES.CONFIG,
        }));
      }
      const auditExtraSecrets = [token, ...(clientToken ? encodeSecretVariants(clientToken) : [])];
      const redactAuditValue = (val) => {
        if (typeof val === 'string') {
          return redactSecrets(val, { extraSecrets: auditExtraSecrets, redactEncoded: redactEncodedSecrets }).text;
        }
        if (Array.isArray(val)) return val.map(redactAuditValue);
        if (val && typeof val === 'object') {
          const out = {};
          for (const [k, v] of Object.entries(val)) out[k] = redactAuditValue(v);
          return out;
        }
        return val;
      };
      onAudit = (event) => {
        // Redact before chain hashing so entry_hash always matches the persisted JSONL line verbatim.
        const safeEvent = redactAuditValue(event);
        const record = chain ? chain.append(safeEvent).entry : safeEvent;
        const prefix = needsLeadingNewline ? '\n' : '';
        needsLeadingNewline = false;
        const line = `${prefix}${JSON.stringify(record)}\n`;
        try { fs.writeSync(auditFd, line); } catch { /* logging failure must not crash the proxy */ }
      };
    }
    try {
      const proxy = createCredentialInjectingProxy({
        targetOrigin: flags['--target'],
        getToken: () => token,
        allowedPathPrefixes: flags['--allow-prefix'].split(',').map((s) => s.trim()).filter(Boolean),
        allowInsecureTargetLocalhost: Boolean(flags['--allow-insecure-localhost']),
        clientToken,
        onAudit,
        scrubUntrustedResponses: Boolean(flags['--scrub-untrusted-responses']),
        redactEncodedSecrets,
        correlationIds: Boolean(flags['--correlation-ids']),
        ssrfGuard: Boolean(flags['--ssrf-guard']),
        userAgent: flags['--user-agent'] ?? null,
      });
      const addr = await proxy.listen(listenTarget, socketMode !== null ? { socketMode } : {});
      writeJson({ ok: true, listening: addr, target_origin: new URL(flags['--target']).origin });
      await new Promise((resolve) => {
        process.once('SIGINT', resolve);
        process.once('SIGTERM', resolve);
      });
      await proxy.close();
    } finally {
      if (auditFd !== null) {
        try { fs.closeSync(auditFd); } catch { /* ignore */ }
      }
    }
    return EXIT_CODES.OK;
  }

  throw usageError('UNKNOWN_COMMAND', `Unknown command "${cmd}"`, `Run \`agent-cli-kit schema\` to list valid commands.`);
}

export async function executeCli(argv, io = {}) {
  const { writeJson } = makeWriters(io);
  try {
    return await run(argv, io);
  } catch (err) {
    if (err instanceof CliError) {
      writeJson(err.problem);
      return err.exitCode;
    }
    if (err instanceof RangeError || err instanceof TypeError) {
      writeJson(createProblemDetails({
        status: 422,
        errorCode: 'VALIDATION_ERROR',
        title: 'Input validation error',
        detail: err.message,
        exitCode: EXIT_CODES.DATAERR,
      }));
      return EXIT_CODES.DATAERR;
    }
    writeJson(createProblemDetails({
      status: 500,
      errorCode: 'INTERNAL_ERROR',
      title: 'Unexpected internal error',
      detail: err?.message || 'Unknown error',
      exitCode: EXIT_CODES.INTERNAL,
    }));
    return EXIT_CODES.INTERNAL;
  }
}

function realPathOrResolve(p) {
  try {
    return fs.realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

const isDirectMain = Boolean(
  process.argv[1] &&
  realPathOrResolve(process.argv[1]) === realPathOrResolve(fileURLToPath(import.meta.url)),
);

if (isDirectMain) {
  executeCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
