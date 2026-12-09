// Runs one tool image the same way on any Docker engine, local or remote (the CI runners reach a separate,
// CI-only Docker engine over TLS through DOCKER_HOST). Nothing is bind-mounted: the repo goes in with `docker cp`
// and results come out the same way, so host paths never matter and the tool can't write to the checkout.
//
// Every tool container: no new privileges, all capabilities dropped, CPU/memory/process limits, removed afterwards.

import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const MAX_BUFFER = 256 * 1024 * 1024;

export function sh(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { encoding: 'utf8', maxBuffer: MAX_BUFFER, ...opts });
  if (r.error) throw r.error;
  return r;
}

export function docker(args, opts = {}) {
  return sh('docker', args, opts);
}

export function mustDocker(args, what, opts = {}) {
  const r = docker(args, opts);
  if (r.status !== 0) throw new Error(`${what} failed: ${String(r.stderr || r.stdout).trim().slice(0, 500)}`);
  return r;
}

// Copies a local directory into the container at /cs360/<name> through a tar stream.
function copyIn(container, dir, name) {
  // Root-owned and readable by all: tools run with every capability dropped, so even root in the container can't
  // read a folder that belongs to another user and has no read bit for others (a 0700 temp folder, for example).
  const tar = sh('tar', ['-C', dir, '--transform', `s,^\\.,cs360/${name},`, '--exclude=./node_modules', '--owner=0', '--group=0', '--numeric-owner', '--mode=a+rX', '-cf', '-', '.'], { encoding: 'buffer' });
  if (tar.status !== 0) throw new Error(`packing ${name} failed`);
  mustDocker(['cp', '-', `${container}:/`], `copying ${name} into the scan container`, { input: tar.stdout, encoding: 'buffer' });
}

function copyOut(container, dest) {
  const r = docker(['cp', `${container}:/cs360/out/.`, '-'], { encoding: 'buffer' });
  if (r.status !== 0) return false;
  const x = sh('tar', ['-C', dest, '-xf', '-', '--no-same-owner', '--no-same-permissions'], { input: r.stdout, encoding: 'buffer' });
  return x.status === 0;
}

// run({ name, image, args, network, inputs: { src: dir, in: dir }, outDir, timeoutSec, env, entrypoint, user, volumes })
// Returns { exitCode, timedOut, stdout, stderr, gotOutput }.
export function runTool(o) {
  const stage = mkdtempSync(join(tmpdir(), 'cs360-stage-'));
  const out = join(stage, 'out');
  mkdirSync(out);
  chmodSync(out, 0o777); // some images (ZAP) run as their own non-root user
  const create = [
    'create', '--name', o.name,
    '--network', o.network ?? 'none',
    '--security-opt', 'no-new-privileges',
    '--cap-drop', 'ALL',
    '--memory', o.memory ?? '4g',
    '--cpus', String(o.cpus ?? 2),
    '--pids-limit', '1024',
    // git refuses repos owned by another user; this is the scan's own throwaway copy.
    '-e', 'GIT_CONFIG_COUNT=1', '-e', 'GIT_CONFIG_KEY_0=safe.directory', '-e', 'GIT_CONFIG_VALUE_0=*',
  ];
  for (const [k, v] of Object.entries(o.env ?? {})) create.push('-e', `${k}=${v}`);
  for (const v of o.volumes ?? []) create.push('-v', v);
  for (const t of o.tmpfs ?? []) create.push('--tmpfs', t);
  if (o.user) create.push('--user', o.user);
  if (o.entrypoint) create.push('--entrypoint', o.entrypoint);
  create.push(o.image, ...(o.args ?? []));
  try {
    mustDocker(create, `creating the ${o.name} container`);
    // /cs360/out goes in first, with open permissions, before the tool starts.
    const outTar = sh('tar', ['-C', stage, '--transform', 's,^out,cs360/out,', '--owner=0', '--group=0', '--numeric-owner', '-cf', '-', 'out'], { encoding: 'buffer' });
    mustDocker(['cp', '-', `${o.name}:/`], 'preparing the output folder', { input: outTar.stdout, encoding: 'buffer' });
    for (const [name, dir] of Object.entries(o.inputs ?? {})) copyIn(o.name, dir, name);
    const started = docker(['start', '-a', o.name], { timeout: (o.timeoutSec ?? 900) * 1000, killSignal: 'SIGKILL' });
    const timedOut = started.error?.code === 'ETIMEDOUT' || started.signal === 'SIGKILL';
    if (timedOut) docker(['kill', o.name]);
    const wait = docker(['inspect', o.name, '--format', '{{.State.ExitCode}}']);
    const exitCode = timedOut ? -1 : Number.parseInt(wait.stdout, 10);
    mkdirSync(o.outDir, { recursive: true });
    const gotOutput = copyOut(o.name, o.outDir);
    return { exitCode, timedOut, stdout: started.stdout ?? '', stderr: started.stderr ?? '', gotOutput };
  } finally {
    docker(['rm', '-f', '-v', o.name]);
    rmSync(stage, { recursive: true, force: true });
  }
}
