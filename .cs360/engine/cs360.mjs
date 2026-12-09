#!/usr/bin/env node
// CodeScanner 360. Scans one repo checkout with every pinned tool in tools.json, each in its own container, and
// fails (exit 1) when anything blocks the public export. See policy.mjs for what blocks.
//
//   node engine/cs360.mjs scan [--repo DIR] [--out DIR] [--only gitleaks,semgrep]
//   node engine/cs360.mjs gate --repo-name owner/name --sha SHA     (used by export scripts; needs gh signed in)
//   node engine/cs360.mjs doctor                                     (checks Docker and pulls every pinned image)
//
// Read-only toward everything: it never pushes, comments, changes settings or touches anything but its own
// throwaway containers, networks, volumes and images (all named cs360-<run>-...).

import { existsSync, mkdirSync, readFileSync, appendFileSync, writeFileSync, rmSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { docker, mustDocker, runTool, sh } from './docker.mjs';
import { loadRepoSettings, TOOL_NAMES } from './config.mjs';
import { PARSERS } from './parsers.mjs';
import { decide } from './policy.mjs';
import { summaryMarkdown } from './report.mjs';
import { VERSION } from './version.mjs';

const here = dirname(fileURLToPath(import.meta.url));
export const TOOLS = JSON.parse(readFileSync(join(here, 'tools.json'), 'utf8')).tools;

function arg(argv, name, dflt) {
  const i = argv.indexOf(`--${name}`);
  return i === -1 ? dflt : argv[i + 1];
}

const log = (m) => process.stderr.write(`[cs360] ${m}\n`);

export function pull(tool) {
  const image = TOOLS[tool].image;
  if (!/@sha256:[0-9a-f]{64}$/.test(image)) throw new Error(`${tool}: image is not pinned by digest`);
  if (docker(['image', 'inspect', image]).status === 0) return image;
  mustDocker(['pull', '-q', image], `pulling ${tool}`);
  return image;
}

function readOut(outDir, file) {
  const p = join(outDir, file);
  return existsSync(p) ? readFileSync(p, 'utf8') : null;
}

// A failed tool's own last lines go to the job log (private) to help fix it; the report keeps only the exit code.
function failed(tool, r, extra = '') {
  const tail = (t) => String(t || '').trim().split('\n').slice(-25).join('\n');
  // Some tools (ZAP) report errors on stdout and only noise on stderr, so show both.
  if (r.stdout?.trim()) log(`${tool} output:\n${tail(r.stdout)}`);
  if (r.stderr?.trim()) log(`${tool} errors:\n${tail(r.stderr)}`);
  return { status: 'failed', note: r.timedOut ? 'timed out' : `exit ${r.exitCode}${extra}` };
}

function parsed(tool, text) {
  try {
    return { status: 'ok', findings: PARSERS[tool](text) };
  } catch (e) {
    return { status: 'failed', note: e.message, findings: [] };
  }
}

const tools = {
  gitleaks(ctx) {
    const shallow = sh('git', ['-C', ctx.repo, 'rev-parse', '--is-shallow-repository']).stdout.trim();
    if (shallow !== 'false') return { status: 'failed', note: 'needs the full git history (checkout with fetch-depth: 0)' };
    const r = runTool({ ...ctx.base('gitleaks'), args: ['git', '--redact', '--no-banner', '--log-level', 'error', '--report-format', 'json', '--report-path', '/cs360/out/gitleaks.json', '--exit-code', '0', '/cs360/src'], inputs: { src: ctx.repo } });
    const text = readOut(ctx.dir('gitleaks'), 'gitleaks.json');
    if (r.exitCode !== 0 || text == null) return failed('gitleaks', r);
    return parsed('gitleaks', text);
  },
  'osv-scanner'(ctx) {
    const r = runTool({ ...ctx.base('osv-scanner'), args: ['scan', 'source', '--recursive', '--format', 'json', '/cs360/src'], inputs: { src: ctx.repo } });
    // 0 = clean, 1 = vulnerabilities found, 128 = no lockfiles to scan.
    if (r.exitCode === 128) return { status: 'ok', note: 'no lockfiles found', findings: [] };
    if (r.exitCode !== 0 && r.exitCode !== 1) return failed('osv-scanner', r);
    writeFileSync(join(ctx.dir('osv-scanner'), 'osv.json'), r.stdout);
    return parsed('osv-scanner', r.stdout);
  },
  semgrep(ctx) {
    const configs = TOOLS.semgrep.configs.flatMap((c) => ['--config', c]);
    const r = runTool({ ...ctx.base('semgrep'), args: ['semgrep', 'scan', ...configs, '--json', '--output', '/cs360/out/semgrep.json', '--metrics', 'off', '--disable-version-check', '--quiet', '/cs360/src'], inputs: { src: ctx.repo } });
    const text = readOut(ctx.dir('semgrep'), 'semgrep.json');
    if (r.exitCode !== 0 || text == null) return failed('semgrep', r);
    return parsed('semgrep', text);
  },
  zizmor(ctx) {
    if (!existsSync(join(ctx.repo, '.github', 'workflows'))) return { status: 'skipped', note: 'no GitHub workflows' };
    const r = runTool({ ...ctx.base('zizmor'), args: ['--format', 'json', '--offline', '--no-progress', '/cs360/src'], inputs: { src: ctx.repo } });
    // 0 = clean, 10-14 = findings (by highest severity). Anything else is an error.
    if (!(r.exitCode === 0 || (r.exitCode >= 10 && r.exitCode <= 14))) return failed('zizmor', r);
    writeFileSync(join(ctx.dir('zizmor'), 'zizmor.json'), r.stdout);
    return parsed('zizmor', r.stdout);
  },
  syft(ctx) {
    if (!ctx.cfg.image) return { status: 'skipped', note: 'no Dockerfile' };
    const built = ctx.buildImage();
    if (!built.ok) return { status: 'failed', note: built.note };
    const r = runTool({ ...ctx.base('syft'), args: ['docker-archive:/cs360/in/image.tar', '-q', '-o', 'cyclonedx-json=/cs360/out/sbom.cdx.json', '-o', 'syft-json=/cs360/out/sbom.syft.json'], inputs: { in: built.tarDir } });
    if (r.exitCode !== 0 || !existsSync(join(ctx.dir('syft'), 'sbom.syft.json'))) return failed('syft', r);
    return { status: 'ok', note: 'SBOM written', findings: [] };
  },
  grype(ctx) {
    if (!ctx.cfg.image) return { status: 'skipped', note: 'no Dockerfile' };
    const sbomDir = ctx.dir('syft');
    if (!existsSync(join(sbomDir, 'sbom.syft.json'))) return { status: 'failed', note: 'no SBOM from syft' };
    // The vulnerability database is kept in a named volume so it is not downloaded for every run.
    const r = runTool({ ...ctx.base('grype'), args: ['sbom:/cs360/in/sbom.syft.json', '-q', '-o', 'json', '--file', '/cs360/out/grype.json'], inputs: { in: sbomDir }, env: { GRYPE_DB_CACHE_DIR: '/cache' }, volumes: ['cs360-grype-db:/cache'] });
    const text = readOut(ctx.dir('grype'), 'grype.json');
    if (r.exitCode !== 0 || text == null) return failed('grype', r);
    return parsed('grype', text);
  },
  zap(ctx) {
    if (!ctx.cfg.app) return { status: 'skipped', note: 'no app section in .cs360/config.json' };
    const built = ctx.buildImage();
    if (!built.ok) return { status: 'failed', note: built.note };
    const net = `${ctx.run}-net`;
    const app = `${ctx.run}-app`;
    try {
      // --internal: the app and ZAP can reach each other and nothing else, not the Internet or the LAN.
      mustDocker(['network', 'create', '--internal', net], 'creating the scan network');
      const env = Object.entries(ctx.cfg.app.env).flatMap(([k, v]) => ['-e', `${k}=${v}`]);
      mustDocker(['run', '-d', '--name', app, '--network', net, '--network-alias', 'app', '--security-opt', 'no-new-privileges', '--memory', '2g', '--cpus', '2', '--pids-limit', '512', ...env, built.tag], 'starting the app');
      const url = `http://app:${ctx.cfg.app.port}${ctx.cfg.app.path}`;
      // Any HTTP answer means the app is up. Redirects are not followed: a sign-in redirect points outside the scan's
      // network (e.g. to Entra), which would otherwise look like "no answer" until the timeout.
      const wait = `import time,urllib.request,urllib.error,sys\nclass N(urllib.request.HTTPRedirectHandler):\n  def redirect_request(self,*a,**k): return None\nop=urllib.request.build_opener(N)\nend=time.time()+${ctx.cfg.app.readySeconds}\nwhile time.time()<end:\n  try:\n    op.open('${url}',timeout=5); sys.exit(0)\n  except urllib.error.HTTPError: sys.exit(0)\n  except Exception: time.sleep(2)\nsys.exit(7)`;
      // --autooff: the Automation Framework's spider job fails outright when the host's / redirects off the scan
      // network (a sign-in redirect); the classic spider just leaves an out-of-scope redirect alone.
      const script = `python3 -c "$CS360_WAIT" || { echo 'app did not answer' >&2; exit 7; }; zap-baseline.py -t '${url}' -J zap.json -I -s --autooff; rc=$?; cp /zap/wrk/zap.json /cs360/out/zap.json 2>/dev/null; exit $rc`;
      const r = runTool({ ...ctx.base('zap'), network: net, entrypoint: 'bash', args: ['-c', script], env: { CS360_WAIT: wait }, tmpfs: ['/zap/wrk:rw,mode=1777,size=256m'], timeoutSec: 1200 });
      if (r.exitCode === 7) {
        // Show why: the app's last log lines (it runs with the dummy settings from .cs360/config.json only).
        const logs = docker(['logs', '--tail', '30', app]);
        process.stderr.write(`[cs360] zap: last app log lines:\n${logs.stdout}${logs.stderr}`);
        return { status: 'failed', note: `the app did not answer on port ${ctx.cfg.app.port} within ${ctx.cfg.app.readySeconds} s` };
      }
      const text = readOut(ctx.dir('zap'), 'zap.json');
      // zap-baseline: 0 pass, 1 FAIL rules hit, 2 WARN rules hit, 3 error. -I keeps WARN at 0.
      if (text == null || r.exitCode === 3 || r.exitCode < 0) return failed('zap', r);
      return parsed('zap', text);
    } finally {
      docker(['rm', '-f', '-v', app]);
      docker(['network', 'rm', net]);
    }
  },
};

function gitInfo(repo) {
  const sha = process.env.GITHUB_SHA || sh('git', ['-C', repo, 'rev-parse', 'HEAD']).stdout.trim();
  const name = process.env.GITHUB_REPOSITORY || repo.split('/').pop();
  return { sha, name };
}

export async function scan(argv) {
  const repo = resolve(arg(argv, 'repo', '.'));
  const out = resolve(arg(argv, 'out', join(repo, '.cs360-out')));
  const only = arg(argv, 'only', '')?.split(',').filter(Boolean);
  const { cfg, allowDoc, errors } = loadRepoSettings(repo);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  const run = `cs360-${Date.now().toString(36)}-${process.pid}`;
  let image = null;
  const ctx = {
    repo, cfg, run,
    dir: (tool) => {
      const d = join(out, tool);
      mkdirSync(d, { recursive: true });
      return d;
    },
    base: (tool) => ({ name: `${run}-${tool}`, image: pull(tool), network: TOOLS[tool].network === 'bridge' ? 'bridge' : 'none', outDir: join(out, tool) }),
    buildImage() {
      if (image) return image;
      const tag = `${run}-target:scan`;
      const tarDir = join(out, '.image');
      mkdirSync(tarDir, { recursive: true });
      log('building the app image');
      const b = docker(['build', '--pull', '-q', '-t', tag, '-f', join(repo, cfg.image.dockerfile), join(repo, cfg.image.context)], { timeout: 1800000 });
      if (b.status !== 0) return (image = { ok: false, note: `docker build failed: ${String(b.stderr).trim().split('\n').pop()?.slice(0, 200)}` });
      const s = docker(['save', '-o', join(tarDir, 'image.tar'), tag]);
      if (s.status !== 0) return (image = { ok: false, note: 'docker save failed' });
      return (image = { ok: true, tag, tarDir });
    },
  };
  const results = [];
  try {
    for (const tool of TOOL_NAMES) {
      if (only?.length && !only.includes(tool)) continue;
      if (cfg.skip.includes(tool)) {
        results.push({ tool, status: 'skipped', note: `skipped by config: ${cfg.skipReason}`, findings: [] });
        continue;
      }
      log(`running ${tool}`);
      const started = Date.now();
      let r;
      try {
        r = tools[tool](ctx);
      } catch (e) {
        r = { status: 'failed', note: String(e.message).slice(0, 300) };
      }
      results.push({ tool, findings: [], ...r, seconds: Math.round((Date.now() - started) / 1000) });
      log(`${tool}: ${r.status}${r.note ? ` (${r.note})` : ''}, ${(r.findings ?? []).length} findings`);
    }
  } finally {
    if (image?.tag) docker(['image', 'rm', '-f', image.tag]);
    rmSync(join(out, '.image'), { recursive: true, force: true });
  }
  const decision = decide(results, allowDoc);
  decision.allowProblems.unshift(...errors);
  if (errors.length) decision.passed = false;
  const { sha, name } = gitInfo(repo);
  const report = {
    schema: 'cs360-report/1',
    version: VERSION,
    repo: name,
    commit: sha,
    finishedAt: new Date().toISOString(),
    passed: decision.passed,
    tools: results.map(({ findings, ...t }) => ({ ...t, image: TOOLS[t.tool].image, findings: findings.length })),
    decision,
  };
  writeFileSync(join(out, 'cs360-report.json'), `${JSON.stringify(report, null, 2)}\n`);
  const md = summaryMarkdown(report);
  writeFileSync(join(out, 'cs360-summary.md'), md);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, md);
  process.stdout.write(md);
  return decision.passed ? 0 : 1;
}

// Export gate: passes only when the commit being exported has a successful "cs360" check run.
export function gate(argv) {
  const repoName = arg(argv, 'repo-name');
  const sha = arg(argv, 'sha');
  if (!/^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/.test(repoName ?? '') || !/^[0-9a-f]{40}$/.test(sha ?? '')) {
    log('usage: gate --repo-name owner/name --sha <40-hex commit>');
    return 2;
  }
  const r = sh('gh', ['api', `repos/${repoName}/commits/${sha}/check-runs?check_name=cs360&per_page=100`, '--jq', '[.check_runs[] | {status, conclusion}]']);
  if (r.status !== 0) {
    log('could not read check runs (is gh signed in?)');
    return 1;
  }
  const runs = JSON.parse(r.stdout || '[]');
  const ok = runs.some((c) => c.status === 'completed' && c.conclusion === 'success');
  log(ok ? `cs360 passed for ${sha.slice(0, 12)}: export allowed` : `cs360 has not passed for ${sha.slice(0, 12)}: export blocked`);
  return ok ? 0 : 1;
}

export function doctor() {
  const v = docker(['version', '--format', '{{.Server.Version}}']);
  if (v.status !== 0) {
    log('Docker engine not reachable (set DOCKER_HOST for the CI Docker engine)');
    return 1;
  }
  log(`Docker engine ${v.stdout.trim()}`);
  let bad = 0;
  for (const tool of Object.keys(TOOLS)) {
    try {
      pull(tool);
      log(`${tool}: ok`);
    } catch (e) {
      bad++;
      log(`${tool}: ${e.message}`);
    }
  }
  return bad ? 1 : 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [cmd, ...rest] = process.argv.slice(2);
  const fn = { scan, gate, doctor }[cmd];
  if (!fn) {
    log('commands: scan | gate | doctor');
    process.exit(2);
  }
  process.exitCode = await fn(rest);
}
