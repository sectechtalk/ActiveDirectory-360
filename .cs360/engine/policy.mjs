// Pass/fail rules. One place, so every 360 repo is judged the same way.
//
// Blocks the check (and so the public export):
//   - any secret gitleaks finds, anywhere in history
//   - any critical or high finding from osv-scanner, semgrep, zizmor or ZAP
//   - any critical or high grype finding that has a fixed version (no-fix-yet base image issues are warnings)
//   - any tool that failed to run or wrote unreadable output (fail closed: an unscanned repo never passes)
// Everything else is listed as a warning.
//
// A repo can accept a specific finding for a while in .cs360/allow.json:
//   { "allow": [ { "tool": "semgrep", "rule": "<rule id>", "location": "server/x.mjs", "reason": "...", "until": "2027-02-01" } ] }
// Every entry needs a reason and an end date at most 180 days away. Expired entries stop applying.
// Secrets (gitleaks) can only be allowed by exact fingerprint, never by rule, because a real secret must be rotated.

import { severityRank } from './parsers.mjs';

export const MAX_ALLOW_DAYS = 180;

export function isBlockingByDefault(f) {
  if (f.tool === 'gitleaks') return true;
  if (severityRank(f.severity) > severityRank('high')) return false;
  if (f.tool === 'grype' && !f.fixable) return false;
  return true;
}

function day(s) {
  if (typeof s !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(s)) return null;
  const d = new Date(`${s}T00:00:00Z`);
  return Number.isNaN(d.getTime()) ? null : d;
}

// Returns { entries, problems }. Problems are shown in the report; a bad entry never allows anything.
export function validateAllowList(doc, today = new Date()) {
  const entries = [];
  const problems = [];
  if (doc == null) return { entries, problems };
  const list = Array.isArray(doc?.allow) ? doc.allow : null;
  if (!list) return { entries, problems: ['allow.json: expected { "allow": [ ... ] }'] };
  const max = new Date(today.getTime() + MAX_ALLOW_DAYS * 86400000);
  list.forEach((e, i) => {
    const where = `allow.json entry ${i + 1}`;
    if (!e || typeof e !== 'object') return problems.push(`${where}: not an object`);
    if (typeof e.tool !== 'string' || !e.tool) return problems.push(`${where}: tool is required`);
    if (typeof e.reason !== 'string' || e.reason.trim().length < 10) return problems.push(`${where}: a reason (10+ characters) is required`);
    const until = day(e.until);
    if (!until) return problems.push(`${where}: until must be a date like 2027-01-31`);
    if (until > max) return problems.push(`${where}: until is more than ${MAX_ALLOW_DAYS} days away`);
    if (until < new Date(today.toISOString().slice(0, 10) + 'T00:00:00Z')) return problems.push(`${where}: expired on ${e.until}`);
    if (e.tool === 'gitleaks' && typeof e.fingerprint !== 'string') return problems.push(`${where}: secrets can only be allowed by exact fingerprint`);
    if (!e.rule && !e.fingerprint) return problems.push(`${where}: rule or fingerprint is required`);
    entries.push({ ...e, index: i + 1 });
  });
  return { entries, problems };
}

export function matchAllow(f, entries) {
  return entries.find((e) => {
    if (e.tool !== f.tool) return false;
    if (e.fingerprint) return e.fingerprint === f.fingerprint;
    if (e.rule !== f.rule) return false;
    if (e.location && !String(f.location).startsWith(e.location)) return false;
    return true;
  });
}

// toolRuns: [{ tool, status: 'ok'|'failed'|'skipped', note, findings: [] }]
export function decide(toolRuns, allowDoc, today = new Date()) {
  const { entries, problems } = validateAllowList(allowDoc, today);
  const findings = [];
  for (const run of toolRuns) {
    for (const f of run.findings ?? []) {
      const allowedBy = matchAllow(f, entries);
      const blocking = isBlockingByDefault(f) && !allowedBy;
      findings.push({ ...f, blocking, allowed: allowedBy ? `allow.json entry ${allowedBy.index} until ${allowedBy.until}` : undefined });
    }
  }
  findings.sort((a, b) => Number(b.blocking) - Number(a.blocking) || severityRank(a.severity) - severityRank(b.severity) || a.tool.localeCompare(b.tool));
  const failedTools = toolRuns.filter((r) => r.status === 'failed').map((r) => r.tool);
  const blocking = findings.filter((f) => f.blocking).length;
  const passed = blocking === 0 && failedTools.length === 0 && problems.length === 0;
  return { passed, blocking, failedTools, allowProblems: problems, findings };
}
