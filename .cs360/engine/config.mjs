// Reads and checks a scanned repo's .cs360/config.json. The file is the repo's own, but values still go into
// docker arguments, so every field is checked against a strict shape and anything else is refused.
//
// {
//   "image": { "dockerfile": "Dockerfile", "context": "." },          // omit or null: no image scans (syft, grype, zap)
//   "app":   { "port": 3460, "path": "/", "env": { "NODE_ENV": "production" }, "readySeconds": 90 },  // omit: no ZAP
//   "skip":  ["zap"]                                                    // tools to leave out, each needs a reason below
//   "skipReason": "why"
// }

import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

export const TOOL_NAMES = ['gitleaks', 'osv-scanner', 'semgrep', 'zizmor', 'syft', 'grype', 'zap'];
const NEVER_SKIP = new Set(['gitleaks', 'osv-scanner', 'semgrep']);

const relPath = (p) => typeof p === 'string' && p.length > 0 && p.length < 200 && !p.startsWith('/') && !p.includes('\\') && !p.split('/').includes('..') && /^[A-Za-z0-9._/-]+$/.test(p);

export function parseConfig(doc, { hasDockerfile = false } = {}) {
  const errors = [];
  const cfg = { image: null, app: null, skip: [], skipReason: '' };
  if (doc == null) return parseConfig({}, { hasDockerfile });
  if (typeof doc !== 'object' || Array.isArray(doc)) return { cfg, errors: ['config.json must be an object'] };
  for (const k of Object.keys(doc)) if (!['image', 'app', 'skip', 'skipReason', 'comment'].includes(k)) errors.push(`config.json: unknown field "${k}"`);
  if (doc.image != null) {
    const { dockerfile = 'Dockerfile', context = '.' } = doc.image;
    if (!relPath(dockerfile)) errors.push('config.json: image.dockerfile must be a relative path inside the repo');
    if (!(context === '.' || relPath(context))) errors.push('config.json: image.context must be "." or a relative path');
    cfg.image = { dockerfile, context };
  } else if (hasDockerfile && !(doc && 'image' in doc)) {
    // A repo with a Dockerfile gets image scans unless its config says "image": null on purpose.
    cfg.image = { dockerfile: 'Dockerfile', context: '.' };
  }
  if (doc.app != null) {
    if (!cfg.image) errors.push('config.json: app needs image (the app is started from the built image)');
    const { port, path = '/', env = {}, readySeconds = 90 } = doc.app;
    if (!Number.isInteger(port) || port < 1 || port > 65535) errors.push('config.json: app.port must be a port number');
    if (typeof path !== 'string' || !/^\/[A-Za-z0-9._~/-]*$/.test(path)) errors.push('config.json: app.path must start with / and use plain URL characters');
    if (!Number.isInteger(readySeconds) || readySeconds < 5 || readySeconds > 600) errors.push('config.json: app.readySeconds must be 5-600');
    if (typeof env !== 'object' || Array.isArray(env)) errors.push('config.json: app.env must be an object');
    else {
      for (const [k, v] of Object.entries(env)) {
        if (!/^[A-Z][A-Z0-9_]{0,63}$/.test(k)) errors.push(`config.json: app.env name "${k}" is not allowed`);
        if (typeof v !== 'string' || v.length > 500 || /[\r\n\0]/.test(v)) errors.push(`config.json: app.env.${k} must be a one-line string`);
        if (/(SECRET|TOKEN|PASSWORD|KEY)$/.test(k) && v && !/^(dummy|test|cs360)/i.test(v)) errors.push(`config.json: app.env.${k} looks like a real secret; use a dummy value`);
      }
    }
    cfg.app = { port, path, env, readySeconds };
  }
  if (doc.skip != null) {
    if (!Array.isArray(doc.skip)) errors.push('config.json: skip must be a list');
    else {
      for (const t of doc.skip) {
        if (!TOOL_NAMES.includes(t)) errors.push(`config.json: skip has unknown tool "${t}"`);
        else if (NEVER_SKIP.has(t)) errors.push(`config.json: ${t} can't be skipped`);
        else cfg.skip.push(t);
      }
      if (cfg.skip.length && (typeof doc.skipReason !== 'string' || doc.skipReason.trim().length < 10)) errors.push('config.json: skipReason (10+ characters) is required when skipping a tool');
      cfg.skipReason = String(doc.skipReason ?? '');
    }
  }
  return { cfg, errors };
}

export function readJsonIfExists(file) {
  if (!existsSync(file)) return null;
  return JSON.parse(readFileSync(file, 'utf8'));
}

export function loadRepoSettings(repoDir) {
  const errors = [];
  let configDoc = null;
  let allowDoc = null;
  try {
    configDoc = readJsonIfExists(join(repoDir, '.cs360', 'config.json'));
  } catch {
    errors.push('.cs360/config.json is not valid JSON');
  }
  try {
    allowDoc = readJsonIfExists(join(repoDir, '.cs360', 'allow.json'));
  } catch {
    errors.push('.cs360/allow.json is not valid JSON');
  }
  const { cfg, errors: cfgErrors } = parseConfig(configDoc, { hasDockerfile: existsSync(join(repoDir, 'Dockerfile')) });
  return { cfg, allowDoc, errors: [...errors, ...cfgErrors] };
}
