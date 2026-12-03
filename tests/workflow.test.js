import assert from 'node:assert/strict';
import test from 'node:test';
import { SETTLEMENT_WINDOW } from '../evidence/contract.js';
import { settleCycle } from '../service/settlement-clock.js';
import { authenticatePackage } from '../custody/format.js';
import { verifyWitness } from '../custody/witness.js';
import { applyPolicy, dns, harness, HOST, north, route, routeDecision, tls } from './support.js';

test('乱序连接采用事发策略，补证引发最终判定，切换不回写已完成的判定', async t => {
  const { call, advance, restart, clock } = await harness(t);
  const spring = await applyPolicy(call);
  const time = advance(1000);
  assert.ok(time > spring.activatedAt);
  const first = await call('gateway', north + '/observations', tls('conn-one', 2, time, 'lookup-one'), 201);
  assert.equal(first.decision.status, 'pending');
  assert.equal(first.decision.policyId, 'spring');
  const draft = { id: 'summer', base: 'spring', routes: [route({ cohorts: ['secondary'] })],
    from: time - 10, until: time + 10 };
  await applyPolicy(call, draft);
  const assessment = await call('observer', north + '/policies/summer/assessments/summer-check');
  assert.equal(assessment.totals.unresolved, 1);
  assert.equal(assessment.totals.evidenceMissing, 1);
  assert.equal(assessment.totals.unchanged, 0);
  const arrived = await call('gateway', north + '/observations', dns('lookup-one', 1, time - 1), 201);
  assert.equal(arrived.completedWaiting, 1);
  const final = await call('observer', routeDecision('conn-one'));
  assert.equal(final.status, 'allowed');
  assert.equal(final.policyId, 'spring');
  const denied = await call('gateway', north + '/observations', tls('conn-two', 3, clock(), 'lookup-one'), 201);
  assert.equal(denied.decision.reason, 'unlisted_host');
  const cases = await call('observer', north + '/cases');
  assert.equal(cases.items.length, 1);
  assert.equal(cases.items[0].policyId, 'summer');
  await restart();
  assert.deepEqual(await call('observer', routeDecision('conn-one')), final);
  const after = await call('observer', north + '/policies/summer/assessments/summer-check');
  assert.deepEqual(after, assessment);
  const repeated = await call('gateway', north + '/observations', dns('lookup-one', 1, time - 1));
  assert.equal(repeated.replay, true);
});

test('影响核对采用同一批历史证据，重核使审批失效，过时草稿不能生效', async t => {
  const { call, clock, advance } = await harness(t);
  await applyPolicy(call);
  const time = advance(1000);
  await call('gateway', north + '/observations', dns('lookup-one', 1, time), 201);
  await call('gateway', north + '/observations', tls('conn-one', 2, clock(), 'lookup-one'), 201);
  for (const id of ['candidate', 'alternative']) {
    await call('op', north + '/policies', {
      id, base: 'spring', description: '只开放高中课程', routes: [route({ cohorts: ['secondary'] })]
    }, 201);
  }
  const sample = { from: time, until: clock() };
  const initial = await call('op', north + '/policies/candidate/assessments', { id: 'first', ...sample }, 201);
  assert.equal(initial.totals.newlyDenied, 1);
  assert.equal(initial.examples.newlyDenied[0].actual.status, 'allowed');
  assert.equal(initial.examples.newlyDenied[0].after.reason, 'unlisted_host');
  await call('net', north + '/policies/candidate/approvals', { assessmentId: 'first', comment: '核对规则' });
  const replacement = await call('op', north + '/policies/candidate/assessments', {
    id: 'second', ...sample, cohort: 'secondary'
  }, 201);
  assert.equal(replacement.totals.total, 0);
  const error = await call('privacy', north + '/policies/candidate/approvals', {
    assessmentId: 'first', comment: '旧记录'
  }, 409);
  assert.equal(error.error, 'ASSESSMENT_REQUIRED');
  assert.equal(error.details.assessmentId, 'second');
  await call('privacy', north + '/policies/candidate/approvals', { assessmentId: 'second', comment: '已核对' });
  const blocked = await call('op', north + '/policies/candidate/activate', { expectedBase: 'spring' }, 409);
  assert.equal(blocked.error, 'APPROVALS_REQUIRED');
  await call('net', north + '/policies/candidate/approvals', { assessmentId: 'second', comment: '重新核对' });
  await call('op', north + '/policies/candidate/activate', { expectedBase: 'spring' });
  assert.equal((await call('op', north + '/policies/alternative/assessments', {
    id: 'third', ...sample
  }, 409)).error, 'POLICY_NOT_REVIEWABLE');
  const list = await call('observer', north + '/policies/candidate/assessments');
  assert.deepEqual(list.map(record => [record.id, record.current]), [['first', false], ['second', true]]);
});

test('同事务支持两个反向抵达的证据；批次失败不会持久化已处理的观测', async t => {
  const { call, clock, restart } = await harness(t);
  await applyPolicy(call);
  const now = clock();
  await call('gateway', north + '/observations', dns('existing', 1, now), 201);
  const broken = { id: 'upload-one', expectedHighest: 1, records: [
    tls('conn-one', 5, now, 'lookup-one'),
    dns('lookup-one', 4, now - 1),
    dns('different', 1, now)
  ] };
  const rejected = await call('gateway', north + '/observation-batches', broken, 409);
  assert.equal(rejected.error, 'SEQUENCE_REUSED');
  assert.deepEqual(rejected.details, { recordIndex: 2, evidenceId: 'different' });
  await call('observer', routeDecision('conn-one'), undefined, 404);
  const untouched = await call('gateway', north + '/observation-stream');
  assert.equal(untouched.highest, 1);
  assert.equal(untouched.stored, 1);
  const accepted = { ...broken, records: broken.records.slice(0, 2) };
  const first = await call('gateway', north + '/observation-batches', accepted, 201);
  assert.equal(first.receipt.highest, 5);
  assert.equal(first.receipt.outcomes[0].decisionStatus, 'allowed');
  assert.equal(first.receipt.settled, 1);
  const audit = await call('observer', north + '/audit');
  assert.deepEqual(audit.items.at(-1).events.map(event => event.type),
    ['evidence.received', 'decision.recorded', 'evidence.received', 'decision.recorded', 'evidence.batch-received']);
  await restart();
  const duplicate = await call('gateway', north + '/observation-batches', accepted);
  assert.equal(duplicate.replay, true);
  assert.deepEqual(duplicate.receipt, first.receipt);
  assert.equal((await call('gateway', north + '/observation-batches', {
    ...accepted, records: [...accepted.records].reverse()
  }, 409)).error, 'BATCH_ID_REUSED');
  assert.equal((await call('gateway', north + '/observation-batches', {
    ...accepted, id: 'upload-two'
  }, 409)).error, 'STREAM_ADVANCED');
  const status = await call('gateway', north + '/observation-stream');
  assert.deepEqual(status.gaps, [{ from: 2, untilInclusive: 3 }]);
  assert.equal(status.pending, 0);
});

test('网关申报告知可补缺口，跨越重排窗后报告归为不可补，独立于连接分母', async t => {
  const { call, clock, advance, restart } = await harness(t);
  await applyPolicy(call);
  const start = advance(1000);
  const end = advance(1000);
  await call('gateway', north + '/observations', dns('third', 3, start + 1), 201);
  const declared = { id: 'morning', fromSequence: 1, throughSequence: 3, from: start, until: end };
  await call('gateway', north + '/observation-checkpoints', declared, 201);
  assert.equal((await call('gateway', north + '/observation-checkpoints/morning')).recoverable, 2);
  const wrong = await call('gateway', north + '/observations', dns('first', 1, end), 409);
  assert.equal(wrong.error, 'CHECKPOINT_TIME_CONFLICT');
  await call('gateway', north + '/observations', dns('first', 1, start), 201);
  await call('gateway', north + '/observations', dns('advanced', 1026, clock()), 201);
  const outside = await call('gateway', north + '/observations', dns('second', 2, start), 409);
  assert.equal(outside.error, 'SEQUENCE_TOO_OLD');
  const description = await call('observer', north + '/gateways/north-edge/checkpoints/morning');
  assert.equal(description.outsideWindow, 1);
  assert.equal(description.status, 'unrecoverable');
  assert.equal(description.received, 2);
  const path = north + '/coverage?from=' + (start - 50) + '&until=' + (end + 50);
  const cover = await call('observer', path);
  const primary = cover.gatewayCoverage.find(value => value.gatewayId === 'north-edge');
  const backup = cover.gatewayCoverage.find(value => value.gatewayId === 'north-backup');
  assert.equal(primary.unrecoverableMs, 1000);
  assert.equal(primary.undeclaredMs, 100);
  assert.equal(backup.undeclaredMs, 1100);
  assert.equal(cover.groups.find(value => value.gatewayId === 'north-edge' && value.cohort === 'middle').assessment,
    'unobserved');
  await restart();
  assert.deepEqual(await call('observer', path), cover);
});

test('自动结算在补证窗口后登记案件，迟到资料不能改写证据包', async t => {
  const scenario = await harness(t);
  const { call, clock, advance, restart, journal, access, publicKey } = scenario;
  await applyPolicy(call);
  const eventTime = advance(1000);
  const received = await call('gateway', north + '/observations', tls('wait-one', 2, eventTime, 'late'), 201);
  assert.equal(received.decision.status, 'pending');
  const exportPath = routeDecision('wait-one') + '/exports';
  const request = { id: 'handoff', purpose: '跨班复核缺证连接' };
  assert.equal((await call('responder', exportPath, request, 409)).error, 'DECISION_UNSETTLED');
  advance(SETTLEMENT_WINDOW + 10);
  assert.deepEqual(settleCycle(journal(), access.sites, clock), [
    { siteId: 'north', settled: 1, remainingDue: 0 }
  ]);
  assert.deepEqual(settleCycle(journal(), access.sites, clock), []);
  const final = await call('observer', routeDecision('wait-one'));
  assert.equal(final.reason, 'dns_missing');
  assert.equal(final.status, 'indeterminate');
  await call('gateway', north + '/observations', dns('late', 1, eventTime - 10), 201);
  const signed = await call('responder', exportPath, request, 201);
  assert.equal(signed.document.dns, null);
  assert.equal(verifyWitness(authenticatePackage(signed, publicKey)).reason, 'dns_missing');
  assert.equal((await call('observer', north + '/cases')).items[0].reason, 'dns_missing');
  await restart();
  const recovered = await call('responder', north + '/exports/handoff');
  assert.deepEqual(recovered, signed);
  assert.deepEqual(await call('responder', exportPath, request), signed);
  await call('observer', north + '/exports/handoff', undefined, 403);
});

test('跨网关高风险案件要求分别凭合规复查结案，后续异常发起下一轮', async t => {
  const { call, clock, advance } = await harness(t);
  await applyPolicy(call);
  const start = advance(1000);
  for (const gateway of ['gateway', 'backup']) {
    await call(gateway, north + '/observations', dns('known', 1, start), 201);
    const denied = await call(gateway, north + '/observations',
      tls('bad', 2, clock(), 'known', { peerVerified: false }), 201);
    assert.equal(denied.decision.reason, 'peer_unverified');
  }
  const [{ id, version, episodeGateways }] = (await call('observer', north + '/cases')).items;
  const details = north + '/cases/' + id;
  assert.equal(version, 2);
  assert.deepEqual(episodeGateways, ['north-backup', 'north-edge']);
  const ack = await call('responder', details + '/dispositions', { action: 'acknowledge', version, note: '接手调查' });
  const good = await call('gateway', north + '/observations', tls('good', 3, clock() + 1, 'known'), 201);
  assert.equal(good.decision.status, 'allowed');
  const remedy = await call('responder', details + '/remediation');
  assert.deepEqual(remedy.missing, ['north-backup']);
  const proof = [{ gatewayId: 'north-edge', evidenceId: 'good' }];
  const denied = await call('responder', details + '/dispositions', {
    action: 'resolve', version: ack.version, note: '完成处理', proof
  }, 409);
  assert.equal(denied.error, 'REMEDIATION_UNPROVEN');
  assert.deepEqual(denied.details.missingGateways, ['north-backup']);
  await call('backup', north + '/observations', tls('good', 3, clock(), 'known'), 201);
  proof.push({ gatewayId: 'north-backup', evidenceId: 'good' });
  const done = await call('responder', details + '/dispositions', {
    action: 'resolve', version: ack.version, note: '两处握手均合规', proof
  });
  assert.equal(done.status, 'resolved');
  assert.equal(done.lastAction.proof.length, 2);
  await call('backup', north + '/observations', tls('bad-again', 4, clock(), 'known', { peerVerified: false }), 201);
  const history = await call('observer', details);
  assert.equal(history.current.reopenCount, 1);
  assert.equal(history.current.status, 'open');
  assert.deepEqual(history.current.episodeGateways, ['north-backup']);
  assert.equal(history.history.items.at(-1).reopened, true);
  assert.equal(history.history.items.at(-1).evidenceId, 'bad-again');
  assert.equal(history.current.host, HOST);
});
