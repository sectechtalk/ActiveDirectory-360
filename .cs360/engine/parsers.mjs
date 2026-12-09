// Turns each tool's own JSON output into one finding shape:
//   { tool, rule, severity: critical|high|medium|low|info, title, location, fingerprint, fixable }
// Parsers are pure (text in, findings out) so tests can feed them saved tool output.
// Tool output is data from the scanned repo's contents: it is never executed and only ever lands in the report.

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

export function normalizeSeverity(s) {
  const v = String(s ?? '').trim().toLowerCase();
  if (v === 'critical') return 'critical';
  if (v === 'high' || v === 'error') return 'high';
  if (v === 'medium' || v === 'moderate' || v === 'warning') return 'medium';
  if (v === 'low') return 'low';
  return 'info';
}

export function severityFromCvss(score) {
  const n = Number.parseFloat(score);
  if (!Number.isFinite(n)) return 'medium'; // an advisory with no score is never silently "info"
  if (n >= 9) return 'critical';
  if (n >= 7) return 'high';
  if (n >= 4) return 'medium';
  if (n > 0) return 'low';
  return 'info';
}

export function severityRank(s) {
  const i = SEVERITIES.indexOf(s);
  return i === -1 ? SEVERITIES.length : i;
}

const clip = (s, n = 300) => {
  const t = String(s ?? '').replace(/\s+/g, ' ').trim();
  return t.length > n ? `${t.slice(0, n - 1)}…` : t;
};

// Paths inside the scan container start with /cs360/src/; the report shows repo-relative paths.
export function repoPath(p) {
  return String(p ?? '').replace(/^\/?cs360\/src\/?/, '').replace(/^\.\//, '');
}

function parseJson(text, tool) {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`${tool}: output is not valid JSON`);
  }
}

// gitleaks --report-format json: [{ RuleID, Description, File, StartLine, Commit, Fingerprint, Secret (redacted) }]
export function parseGitleaks(text) {
  const rows = parseJson(text, 'gitleaks');
  if (!Array.isArray(rows)) throw new Error('gitleaks: expected a JSON array');
  return rows.map((r) => ({
    tool: 'gitleaks',
    rule: String(r.RuleID ?? 'secret'),
    severity: 'critical',
    title: clip(r.Description || 'Secret in git history'),
    location: `${repoPath(r.File)}:${r.StartLine ?? 0}${r.Commit ? ` @${String(r.Commit).slice(0, 12)}` : ''}`,
    fingerprint: String(r.Fingerprint ?? `${r.Commit}:${r.File}:${r.RuleID}:${r.StartLine}`),
    fixable: true,
  }));
}

// osv-scanner v2 --format json: results[].packages[].{package, vulnerabilities[], groups[{ids, max_severity}]}
export function parseOsv(text) {
  if (!String(text).trim()) return [];
  const doc = parseJson(text, 'osv-scanner');
  const out = [];
  for (const res of doc.results ?? []) {
    const src = repoPath(res.source?.path);
    for (const pkg of res.packages ?? []) {
      const p = pkg.package ?? {};
      const vulns = new Map((pkg.vulnerabilities ?? []).map((v) => [v.id, v]));
      const groups = pkg.groups?.length ? pkg.groups : [...vulns.keys()].map((id) => ({ ids: [id] }));
      for (const g of groups) {
        const ids = g.ids ?? [];
        const main = ids.find((id) => vulns.has(id)) ?? ids[0];
        const v = vulns.get(main) ?? {};
        const sev = g.max_severity
          ? severityFromCvss(g.max_severity)
          : v.database_specific?.severity
            ? normalizeSeverity(v.database_specific.severity)
            : 'medium';
        out.push({
          tool: 'osv-scanner',
          rule: String(main ?? 'unknown'),
          severity: sev,
          title: clip(`${p.ecosystem ?? ''} ${p.name ?? '?'}@${p.version ?? '?'}: ${v.summary ?? ids.join(', ')}`),
          location: src,
          fingerprint: `${main}:${p.ecosystem}:${p.name}@${p.version}`,
          fixable: true,
        });
      }
    }
  }
  return out;
}

// semgrep --json: { results: [{ check_id, path, start: { line }, extra: { severity, message } }], errors: [] }
export function parseSemgrep(text) {
  const doc = parseJson(text, 'semgrep');
  if (!Array.isArray(doc.results)) throw new Error('semgrep: no results array');
  return doc.results.map((r) => {
    const sev = normalizeSeverity(r.extra?.severity);
    return {
      tool: 'semgrep',
      rule: String(r.check_id ?? 'semgrep'),
      severity: sev === 'info' && String(r.extra?.severity).toUpperCase() === 'INFO' ? 'low' : sev,
      title: clip(r.extra?.message),
      location: `${repoPath(r.path)}:${r.start?.line ?? 0}`,
      fingerprint: `${r.check_id}:${repoPath(r.path)}:${r.start?.line ?? 0}`,
      fixable: true,
    };
  });
}

// zizmor --format json: [{ ident, desc, determinations: { severity }, locations: [{ symbolic, concrete }] }]
export function parseZizmor(text) {
  if (!String(text).trim()) return [];
  const rows = parseJson(text, 'zizmor');
  if (!Array.isArray(rows)) throw new Error('zizmor: expected a JSON array');
  return rows
    .filter((r) => !r.ignored)
    .map((r) => {
      const loc = (r.locations ?? []).find((l) => l.symbolic?.kind === 'Primary') ?? r.locations?.[0] ?? {};
      const key = loc.symbolic?.key ?? {};
      const file = repoPath(key.Local?.given_path ?? key.Local?.path ?? key.Remote?.path ?? '');
      const row = loc.concrete?.location?.start_point?.row;
      const line = Number.isInteger(row) ? row + 1 : 0;
      return {
        tool: 'zizmor',
        rule: String(r.ident ?? 'zizmor'),
        severity: normalizeSeverity(r.determinations?.severity),
        title: clip(`${r.desc ?? r.ident}${loc.symbolic?.annotation ? `: ${loc.symbolic.annotation}` : ''}`),
        location: `${file}:${line}`,
        fingerprint: `${r.ident}:${file}:${line}`,
        fixable: true,
      };
    });
}

// grype -o json: { matches: [{ vulnerability: { id, severity, fix: { state, versions } }, artifact: { name, version, type } }] }
export function parseGrype(text) {
  const doc = parseJson(text, 'grype');
  if (!Array.isArray(doc.matches)) throw new Error('grype: no matches array');
  return doc.matches.map((m) => {
    const v = m.vulnerability ?? {};
    const a = m.artifact ?? {};
    const fixed = v.fix?.state === 'fixed' && (v.fix?.versions ?? []).length > 0;
    return {
      tool: 'grype',
      rule: String(v.id ?? 'unknown'),
      severity: normalizeSeverity(v.severity === 'Negligible' ? 'info' : v.severity),
      title: clip(`${a.type ?? ''} ${a.name ?? '?'}@${a.version ?? '?'}${fixed ? ` (fixed in ${v.fix.versions.join(', ')})` : ' (no fix yet)'}`),
      location: clip(a.locations?.[0]?.path ?? 'image', 160),
      fingerprint: `${v.id}:${a.type}:${a.name}@${a.version}`,
      fixable: fixed,
    };
  });
}

// zap-baseline.py -J: { site: [{ alerts: [{ pluginid, alert, riskcode, instances: [{ uri }] }] }] }
export function parseZap(text) {
  const doc = parseJson(text, 'zap');
  const out = [];
  for (const site of [].concat(doc.site ?? [])) {
    for (const a of site.alerts ?? []) {
      const risk = Number(a.riskcode);
      const severity = risk >= 3 ? 'high' : risk === 2 ? 'medium' : risk === 1 ? 'low' : 'info';
      const uri = a.instances?.[0]?.uri ?? site['@name'] ?? '';
      let path = '';
      try {
        path = new URL(uri).pathname; // host names of the throwaway scan network stay out of the report
      } catch {
        path = '';
      }
      out.push({
        tool: 'zap',
        rule: String(a.pluginid ?? a.alertRef ?? 'zap'),
        severity,
        title: clip(a.alert ?? a.name),
        location: path || '/',
        fingerprint: `${a.pluginid ?? a.alertRef}:${a.alert ?? a.name}`,
        fixable: true,
      });
    }
  }
  return out;
}

export const PARSERS = {
  gitleaks: parseGitleaks,
  'osv-scanner': parseOsv,
  semgrep: parseSemgrep,
  zizmor: parseZizmor,
  grype: parseGrype,
  zap: parseZap,
};
