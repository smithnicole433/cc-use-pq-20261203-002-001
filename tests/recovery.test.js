import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { verifyWitness } from '../custody/witness.js';
import { authenticatePackage, seal } from '../custody/format.js';
import { Journal, StaleJournal } from '../ledger/journal.js';
import { applyPolicy, dns, harness, north, route, routeDecision, tls } from './support.js';

test('两个工作进程竞争时仅接受与账本视图一致的写入，重新读取可重试', async t => {
  const { journal, path, clock, call } = await harness(t);
  const first = journal();
  const second = new Journal(path);
  t.after(() => second.close());
  const stale = second.view().revision;
  await applyPolicy(call);
  const event = { type: 'policy.drafted', data: {
    id: 'later', base: 'spring', routes: [], approvals: {}, changes: {}, activatedAt: null,
    assessmentId: null, submittedAt: clock() + 1, author: 'operator', description: '进一步收紧'
  } };
  const input = { revision: stale, siteId: 'north', actor: 'operator', time: clock() + 1, events: [event] };
  assert.throws(() => second.append(input), StaleJournal);
  const latest = second.view();
  assert.ok(latest.revision > stale);
  assert.equal(latest.sites.get('north').releases.at(-1).id, 'spring');
  second.append({ ...input, revision: latest.revision });
  assert.equal(first.view().revision, latest.revision);
  const recorded = await call('observer', north + '/policies/later');
  assert.equal(recorded.description, '进一步收紧');
});

test('重启校验历史账本，拒绝读取已被修改的事实内容', async t => {
  const { path, call } = await harness(t);
  await applyPolicy(call);
  const alter = new DatabaseSync(path);
  try {
    const statement = alter.prepare('UPDATE batches SET payload = ? WHERE revision = 1');
    const row = alter.prepare('SELECT payload FROM batches WHERE revision = 1').get();
    const changed = JSON.parse(row.payload);
    changed.actor = 'unknown-operator';
    assert.equal(statement.run(JSON.stringify(changed)).changes, 1);
  } finally {
    alter.close();
  }
  assert.throws(() => new Journal(path), /账本批次校验失败，位置 1/);
});

test('暂停随同一域名跨规则版本传递，提前结束不改写原判定', async t => {
  const { call, clock, advance, publicKey, privateKey, restart } = await harness(t);
  await applyPolicy(call);
  const start = advance(500);
  await call('gateway', north + '/observations', dns('available', 1, start), 201);
  const suspension = await call('responder', north + '/suspensions', {
    id: 'security-stop', routeId: 'classroom', durationMs: 20000, reason: '人工复核通信范围'
  }, 201);
  await applyPolicy(call, { id: 'second', base: 'spring', routes: [route({ id: 'new-rule' })] });
  const blocked = await call('gateway', north + '/observations', tls('blocked', 2, clock(), 'available'), 201);
  assert.equal(blocked.decision.policyId, 'second');
  assert.equal(blocked.decision.routeId, 'new-rule');
  assert.equal(blocked.decision.suspensionId, suspension.id);
  const resumed = await call('responder', north + '/suspensions/security-stop/cancel', { reason: '复核已结束' });
  const accepted = await call('gateway', north + '/observations',
    tls('after-resume', 3, resumed.cancelledAt, 'available'), 201);
  assert.equal(accepted.decision.status, 'allowed');
  const packet = await call('op', routeDecision('blocked') + '/exports', {
    id: 'handoff', purpose: '核对暂停时的历史策略'
  }, 201);
  assert.equal(packet.document.suspension.cancelledAt, null);
  assert.equal(verifyWitness(authenticatePackage(packet, publicKey)).reason, 'suspended');
  const changed = structuredClone(packet);
  changed.document.suspension = null;
  assert.throws(() => authenticatePackage(changed, publicKey), { code: 'INVALID_INPUT' });
  const mistaken = seal(changed.document, privateKey);
  assert.throws(() => verifyWitness(authenticatePackage(mistaken, publicKey)), { code: 'WITNESS_MISMATCH' });
  await restart();
  const stillBlocked = await call('observer', routeDecision('blocked'));
  assert.equal(stillBlocked.status, 'denied');
  assert.equal(stillBlocked.reason, 'suspended');
});

test('不同校区和网关可以使用相同证据标识，越权访问不会泄露记录', async t => {
  const { call, clock } = await harness(t);
  await applyPolicy(call);
  await applyPolicy(call, { site: '/sites/south' });
  const time = clock();
  assert.equal((await call(null, north + '/policies', undefined, 401)).error, 'UNAUTHENTICATED');
  assert.equal((await call('observer', '/sites/south/policies', undefined, 404)).error, 'NOT_FOUND');
  assert.equal((await call('gateway', north + '/decisions', undefined, 403)).error, 'FORBIDDEN');
  await call('gateway', north + '/observations', dns('same', 1, time), 201);
  await call('south', '/sites/south/observations', dns('same', 1, time, { addresses: ['192.0.2.30'] }), 201);
  await call('backup', north + '/observations', dns('same', 1, time, { addresses: ['192.0.2.40'] }), 201);
  const observed = await call('gateway', north + '/observations/same');
  assert.deepEqual(observed.record.addresses, ['192.0.2.9']);
  const other = await call('backup', north + '/observations/same');
  assert.deepEqual(other.record.addresses, ['192.0.2.40']);
  const south = await call('op', '/sites/south/gateways/south-edge/observations/same');
  assert.deepEqual(south.record.addresses, ['192.0.2.30']);
  const data = await call('observer', north + '/audit?limit=1');
  assert.equal(data.items.length, 1);
  assert.ok(data.next > 0);
  const next = await call('observer', north + '/audit?after=' + data.next);
  assert.ok(next.items.every(item => item.revision > data.next));
  assert.ok(next.items.flatMap(item => item.events).every(event => event.gatewayId !== 'south-edge'));
});

test('请求内容和压力边界拒绝错误输入，不写入可查询业务状态', async t => {
  const { base, clock, call } = await harness(t);
  let response = await fetch(base() + '/health?unexpected=one');
  assert.equal(response.status, 400);
  assert.equal((await response.json()).error, 'INVALID_INPUT');
  response = await fetch(base() + '/health');
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  response = await fetch(base() + north + '/observations', {
    method: 'POST', body: '{', headers: { 'Content-Type': 'text/plain' }
  });
  assert.equal(response.status, 401);
  assert.equal(response.headers.get('www-authenticate'), 'Bearer');
  const future = dns('future', 1, clock() + 1000);
  assert.equal((await call('gateway', north + '/observations', future, 400)).error, 'INVALID_INPUT');
  const old = dns('old', 1, clock() - 25 * 60 * 60 * 1000);
  assert.equal((await call('gateway', north + '/observations', old, 400)).error, 'INVALID_INPUT');
  assert.equal((await call('gateway', north + '/observations', { ...future, pad: 'x'.repeat(70000) }, 413)).error,
    'BODY_TOO_LARGE');
  const status = await call('gateway', north + '/observation-stream');
  assert.equal(status.highest, 0);
  assert.equal(status.stored, 0);
  const audit = await call('observer', north + '/audit');
  assert.deepEqual(audit.items, []);
});
