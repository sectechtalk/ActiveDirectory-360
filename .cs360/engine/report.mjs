// Builds the human summary (Markdown, shown on the GitHub check page) from the decision.
// Only rule ids, repo-relative locations and short titles appear: gitleaks output is already redacted, and no host
// names, IPs or runner details are written.

const esc = (s) => String(s ?? '').replace(/[|`<>]/g, (c) => ({ '|': '\\|', '`': "'", '<': '&lt;', '>': '&gt;' })[c]);

export function summaryMarkdown(report) {
  const { decision, tools, repo, commit, version } = report;
  const lines = [];
  lines.push(`## CodeScanner 360: ${decision.passed ? 'PASSED' : 'FAILED'}`);
  lines.push('');
  lines.push(`${esc(repo)} at \`${String(commit).slice(0, 12)}\` · cs360 ${esc(version)}`);
  lines.push('');
  lines.push('| Tool | Result | Findings | Blocking |');
  lines.push('|---|---|---|---|');
  for (const t of tools) {
    const fs = decision.findings.filter((f) => f.tool === t.tool);
    const result = t.status === 'ok' ? 'ran' : t.status === 'skipped' ? `skipped: ${esc(t.note)}` : `**FAILED**: ${esc(t.note)}`;
    lines.push(`| ${t.tool} | ${result} | ${fs.length} | ${fs.filter((f) => f.blocking).length} |`);
  }
  if (decision.allowProblems.length) {
    lines.push('', '### Problems in .cs360 files (these block)');
    for (const p of decision.allowProblems) lines.push(`- ${esc(p)}`);
  }
  const shown = decision.findings.slice(0, 200);
  if (shown.length) {
    lines.push('', '### Findings', '', '| | Severity | Tool | Rule | Where | What |', '|---|---|---|---|---|---|');
    for (const f of shown) {
      const mark = f.blocking ? 'BLOCKS' : f.allowed ? 'allowed' : 'warn';
      lines.push(`| ${mark} | ${f.severity} | ${f.tool} | ${esc(f.rule)} | ${esc(f.location)} | ${esc(f.title)} |`);
    }
    if (decision.findings.length > shown.length) lines.push('', `…and ${decision.findings.length - shown.length} more in cs360-report.json.`);
  }
  lines.push('', decision.passed
    ? 'Nothing blocks the public export.'
    : 'The public export is blocked until this passes. Fix the BLOCKS rows, or accept one for a while in .cs360/allow.json with a reason and an end date.');
  return `${lines.join('\n')}\n`;
}
