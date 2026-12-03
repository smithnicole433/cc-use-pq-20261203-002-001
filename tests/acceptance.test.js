import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';
import { applyPolicy, credentials, dns, fixture, north, requester, routeDecision, tls } from './support.js';

const executeFile = promisify(execFile);
const MAIN = fileURLToPath(new URL('../service/main.js', import.meta.url));
const VERIFIER = fileURLToPath(new URL('../custody/verify.js', import.meta.url));

async function launch(t, args, env) {
  const child = spawn(process.execPath, [MAIN, ...args], { env: { ...process.env, ...env } });
  const exited = once(child, 'exit');
  let messages = '';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', data => { messages += data; });
  const lines = createInterface({ input: child.stdout });
  const stop = async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
    const [code] = await exited;
    assert.equal(code, 0, messages);
  };
  t.after(stop);
  try {
    const [line] = await Promise.race([
      once(lines, 'line'),
      exited.then(() => { throw new Error('服务退出 ' + messages); })
    ]);
    return { address: JSON.parse(line).address, stop };
  } finally {
    lines.close();
  }
}

test('从真实服务进程发布策略、接收连接、签发并独立复核证据，重启后仍可查询', { timeout: 15000 }, async t => {
  const directory = await mkdtemp(join(tmpdir(), 'campus-acceptance-'));
  t.after(() => rm(directory, { force: true, recursive: true }));
  const database = join(directory, 'observations.sqlite');
  const keys = generateKeyPairSync('ed25519');
  const privatePath = join(directory, 'signing.pem');
  const publicPath = join(directory, 'verification.pem');
  const exportPath = join(directory, 'handoff.json');
  await writeFile(privatePath, keys.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  await writeFile(publicPath, keys.publicKey.export({ type: 'spki', format: 'pem' }));
  const args = ['--config', fileURLToPath(fixture), '--db', database, '--port', '0',
    '--signing-key', privatePath];
  const env = credentials();
  const first = await launch(t, args, env);
  let port = first.address.port;
  const call = requester(() => 'http://127.0.0.1:' + port, env);
  assert.equal((await call(null, '/health')).status, 'ready');
  const release = await applyPolicy(call);
  const connectionTime = Math.max(release.activatedAt, Date.now());
  const received = await call('gateway', north + '/observations',
    tls('lesson', 2, connectionTime, 'lookup'), 201);
  assert.equal(received.decision.status, 'pending');
  const sent = await call('gateway', north + '/observations', dns('lookup', 1, connectionTime), 201);
  assert.equal(sent.completedWaiting, 1);
  const allowed = await call('observer', routeDecision('lesson'));
  assert.equal(allowed.reason, 'allowed');
  assert.equal(allowed.policyId, 'spring');
  const signed = await call('responder', routeDecision('lesson') + '/exports', {
    id: 'classroom-witness', purpose: '值班交接时复核课程通信'
  }, 201);
  await writeFile(exportPath, JSON.stringify(signed));
  const verified = await executeFile(process.execPath,
    [VERIFIER, '--package', exportPath, '--public-key', publicPath]);
  assert.equal(JSON.parse(verified.stdout).status, 'allowed');
  assert.equal(JSON.parse(verified.stdout).evidenceId, 'lesson');
  await first.stop();
  const second = await launch(t, args, env);
  port = second.address.port;
  assert.deepEqual(await call('observer', routeDecision('lesson')), allowed);
  assert.deepEqual(await call('responder', north + '/exports/classroom-witness'), signed);
  const report = await call('observer', north + '/coverage?from=' + connectionTime + '&until=' + (connectionTime + 1));
  const group = report.groups.find(group => group.gatewayId === 'north-edge' && group.cohort === 'middle');
  assert.equal(group.observed, 1);
  assert.equal(group.allowed, 1);
  assert.equal(group.assessment, 'observed');
  assert.ok(report.gatewayCoverage.every(group => group.undeclaredMs === 1));
  await second.stop();
});
