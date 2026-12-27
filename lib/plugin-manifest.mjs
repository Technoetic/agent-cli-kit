// Agent Plugins 1.0.0 portable manifest + Agent Skills constraint helpers.
// Spec text CC BY 4.0, schemas Apache-2.0 (agent-plugins.org, verified 2026-12-27).
// This module only builds/validates declarations; it does not certify a host
// will load a plugin, and it never embeds credentials in manifests.
// v0.4.0 adds opt-in manifest digest pin helpers (JCS canonical JSON + SHA-256).

import crypto from 'node:crypto';
import { canonicalizeJson } from './cursor.mjs';

export const AGENT_PLUGINS_VERSION = '1.0.0';
export const AGENT_PLUGIN_SCHEMA = 'https://agent-plugins.org/schemas/1.0.0/plugin.schema.json';
export const AGENT_PLUGIN_MCP_SCHEMA = 'https://agent-plugins.org/schemas/1.0.0/mcp.schema.json';

const PLUGIN_NAME_RE = /^[a-z0-9]+(?:[-.][a-z0-9]+)*$/;
const SKILL_NAME_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const PLUGIN_FIELDS = new Set([
  '$schema', 'name', 'version', 'description', 'author', 'homepage',
  'repository', 'license', 'keywords', 'extensions',
]);

// Opt-in manifest digest pin: detect a plugin.json/mcp.json swapping its
// contents after approval. Accepts plain JSON data only.
export function fingerprintManifest(manifest) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw new TypeError('manifest must be a JSON object');
  }
  return crypto.createHash('sha256').update(canonicalizeJson(manifest), 'utf8').digest('hex');
}

export function verifyManifestPin(pin, manifest) {
  const expected = typeof pin === 'string' ? pin : pin?.sha256;
  if (typeof expected !== 'string' || !/^[a-f0-9]{64}$/.test(expected)) {
    throw new TypeError('pin must be a lowercase sha256 hex digest or {sha256}');
  }
  const actual = fingerprintManifest(manifest);
  return { ok: actual === expected, expected, actual };
}

export function validatePluginName(name) {
  return typeof name === 'string' && name.length >= 1 && name.length <= 64 && PLUGIN_NAME_RE.test(name);
}

export function buildPortablePluginManifest({ name, description, version = '0.1.0', keywords = [] } = {}) {
  if (!validatePluginName(name)) {
    throw new RangeError('plugin name must be 1-64 chars of lowercase letters, digits, single hyphens or periods');
  }
  if (typeof description !== 'string' || !description.trim()) {
    throw new RangeError('plugin description must be a non-empty string');
  }
  const manifest = {
    $schema: AGENT_PLUGIN_SCHEMA,
    name,
    version,
    description,
  };
  if (Array.isArray(keywords) && keywords.length) manifest.keywords = [...keywords];
  return manifest;
}

// Empty mcpServers is valid in Agent Plugins 1.0.0; declare servers only when
// the plugin actually ships one. No credential fields exist in the format.
export function buildPortableMcpManifest(mcpServers = {}) {
  if (!mcpServers || typeof mcpServers !== 'object' || Array.isArray(mcpServers)) {
    throw new RangeError('mcpServers must be an object');
  }
  return { $schema: AGENT_PLUGIN_MCP_SCHEMA, mcpServers };
}

// Claude Code does not read the portable root manifest yet, so the scaffold
// dual-emits this legacy manifest under .claude-plugin/.
export function buildClaudePluginManifest({ name, description, version = '0.1.0' } = {}) {
  if (!validatePluginName(name)) {
    throw new RangeError('plugin name must be 1-64 chars of lowercase letters, digits, single hyphens or periods');
  }
  return { name, version, description };
}

export function validatePortablePluginManifest(obj) {
  const issues = [];
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return ['plugin.json must be a JSON object'];
  if (obj.$schema !== AGENT_PLUGIN_SCHEMA) issues.push(`$schema must be ${AGENT_PLUGIN_SCHEMA}`);
  if (!validatePluginName(obj.name)) issues.push('name must be 1-64 chars of lowercase letters, digits, single hyphens or periods');
  for (const key of Object.keys(obj)) {
    if (!PLUGIN_FIELDS.has(key)) issues.push(`unknown top-level field "${key}" (closed manifest)`);
  }
  if (obj.keywords !== undefined && !Array.isArray(obj.keywords)) issues.push('keywords must be an array');
  return issues;
}

export function validatePortableMcpManifest(obj) {
  const issues = [];
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return ['mcp.json must be a JSON object'];
  if (obj.$schema !== AGENT_PLUGIN_MCP_SCHEMA) issues.push(`$schema must be ${AGENT_PLUGIN_MCP_SCHEMA}`);
  for (const key of Object.keys(obj)) {
    if (key !== '$schema' && key !== 'mcpServers') issues.push(`unknown top-level field "${key}" (closed format)`);
  }
  const servers = obj.mcpServers;
  if (!servers || typeof servers !== 'object' || Array.isArray(servers)) {
    issues.push('mcpServers must be an object');
    return issues;
  }
  for (const [name, server] of Object.entries(servers)) {
    if (!server || typeof server !== 'object' || Array.isArray(server)) {
      issues.push(`mcpServers.${name} must be an object`);
      continue;
    }
    if (server.type === 'stdio') {
      if (typeof server.command !== 'string' || !server.command || /\s/.test(server.command)) {
        issues.push(`mcpServers.${name}.command must be one executable token`);
      } else if (server.command.includes('/') && !server.command.startsWith('./')) {
        issues.push(`mcpServers.${name}.command path must be plugin-relative (./...)`);
      }
      if (server.env && typeof server.env === 'object' &&
          ('PLUGIN_ROOT' in server.env || 'PLUGIN_DATA' in server.env)) {
        issues.push(`mcpServers.${name}.env must not redefine PLUGIN_ROOT/PLUGIN_DATA`);
      }
    } else if (server.type === 'streamable-http' || server.type === 'sse') {
      let url = null;
      try { url = new URL(server.url); } catch { /* reported below */ }
      if (!url) {
        issues.push(`mcpServers.${name}.url must be an absolute URL`);
      } else {
        if (url.username || url.password || url.hash) {
          issues.push(`mcpServers.${name}.url must not contain credentials or a fragment`);
        }
        const loopback = ['localhost', '127.0.0.1', '::1'].includes(url.hostname);
        if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
          issues.push(`mcpServers.${name}.url must use HTTPS (HTTP only for loopback)`);
        }
      }
      if (server.headers && typeof server.headers === 'object') {
        for (const header of Object.keys(server.headers)) {
          if (/^(authorization|proxy-authorization|x-api-key|api-key)$/i.test(header)) {
            issues.push(`mcpServers.${name}.headers.${header} embeds a credential in visible package data; authentication is client-managed`);
          }
        }
      }
    } else {
      issues.push(`mcpServers.${name}.type must be stdio, streamable-http, or sse`);
    }
  }
  return issues;
}

// Agent Skills SKILL.md constraints: frontmatter name 1-64 (lowercase,
// digits, single hyphens, must match parent directory), description 1-1024,
// compatibility <=500, body recommended <=500 lines (enforced here as the
// audit control so generated skills stay loadable everywhere).
export function validateSkillMarkdown(text, dirName = null) {
  const issues = [];
  if (typeof text !== 'string') return ['SKILL.md must be text'];
  const lines = text.split(/\r?\n/);
  if (lines[0]?.trim() !== '---') {
    return ['SKILL.md must start with YAML frontmatter (---)'];
  }
  const end = lines.findIndex((line, i) => i > 0 && line.trim() === '---');
  if (end === -1) return ['SKILL.md frontmatter is not closed with ---'];
  const fields = {};
  for (const line of lines.slice(1, end)) {
    const m = /^([A-Za-z][A-Za-z0-9_-]*):\s*(.*)$/.exec(line);
    if (m) fields[m[1]] = m[2].trim().replace(/^['"]|['"]$/g, '');
  }
  const { name, description, compatibility } = fields;
  if (!name) issues.push('frontmatter name is required');
  else {
    if (name.length > 64) issues.push('frontmatter name exceeds 64 characters');
    if (!SKILL_NAME_RE.test(name)) {
      issues.push('frontmatter name must be lowercase letters, digits, and single hyphens');
    }
    if (dirName && name !== dirName) {
      issues.push(`frontmatter name "${name}" must match parent directory "${dirName}"`);
    }
  }
  if (!description) issues.push('frontmatter description is required');
  else if (description.length > 1024) issues.push('frontmatter description exceeds 1024 characters');
  if (compatibility !== undefined && compatibility.length > 500) {
    issues.push('frontmatter compatibility exceeds 500 characters');
  }
  const bodyLines = lines.length - (end + 1);
  if (bodyLines > 500) issues.push(`SKILL.md body exceeds 500 lines (${bodyLines})`);
  return issues;
}
