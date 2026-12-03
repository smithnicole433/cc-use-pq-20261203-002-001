import assert from 'node:assert/strict';
import test from 'node:test';
import { SETTLEMENT_WINDOW } from '../evidence/contract.js';
import { authenticatePackage } from '../custody/format.js';
import { verifyWitness } from '../custody/witness.js';
import {
  applyPolicy, dns, harness, HOST, north, route, routeDecision, tls
} from './support.js';

const LENIENT = {
  minCoverageRatio: 0, minUsablePerCell: 1, maxUnresolvedRatio: 1,
  requirePairedCohortHost: true, requireStableGroup: true
};

async function sendConnection(call, role, seq, opts = {}) {
  const {
    id = 'conn', dnsId = 'lookup', at = Date.now(), cohort = 'middle',
    protocol = 'TLSv1.3', gatewayRole = role, dnsAddresses = ['192.0.2.9'],
    tlsOverrides = {}
  } = opts;
  await call(gatewayRole, north + '/observations',
    dns(dnsId, seq, at - 20, { cohort, addresses: dnsAddresses, name: HOST }), 201);
  return call(gatewayRole, north + '/observations',
    tls(id, seq + 1, at, dnsId, { cohort, protocol, ...tlsOverrides }), 201);
}

async function setupTrial(call, overrides = {}) {
  await applyPolicy(call);
  await call('op', north + '/policies', {
    id: 'strict', base: 'spring', description: '提高课堂 TLS 最低版本到 1.3',
    routes: [route({ minProtocol: 'TLSv1.3', cohorts: ['middle', 'secondary'] })]
  }, 201);
  const payload = {
    id: 'tls13-pilot', policyId: 'strict',
    description: '有同类课堂流量的网关先行试用 TLS1.3',
    scope: { gateways: ['north-edge'], cohorts: ['middle'], hosts: [HOST] },
    control: { gateways: ['north-backup'], cohorts: ['middle'], hosts: [HOST] },
    requirements: LENIENT,
    ...overrides
  };
  const trial = await call('op', north + '/trials', payload, 201);
  return trial;
}

async function confirmTrial(call, id = 'tls13-pilot', requirements = LENIENT) {
  await call('net', north + `/trials/${id}/requirements`, { requirements }, 200);
  await call('privacy', north + `/trials/${id}/approvals`, { comment: '覆盖与可比条件已共同确认' }, 200);
  const approved = await call('net', north + `/trials/${id}/approvals`, { comment: '同意先行试用' }, 200);
  assert.equal(approved.status, 'approved');
  const started = await call('op', north + `/trials/${id}/start`, {}, 200);
  assert.equal(started.status, 'running');
  return started;
}

test('试行是独立审批：范围与要求双方确认后才开始，未参与课堂仍走常规政策', async t => {
  const { call, clock, advance } = await harness(t);
  await setupTrial(call);
  const list = await call('observer', north + '/trials');
  assert.equal(list.items?.length ?? list.length, 1);
  assert.equal(list[0].id, 'tls13-pilot');
  assert.deepEqual(list[0].scope.gateways, ['north-edge']);
  assert.deepEqual(list[0].scope.cohorts, ['middle']);
  assert.deepEqual(list[0].scope.hosts, [HOST]);
  // 只有操作员能办理试行；审批角色不能创建。
  await call('net', north + '/trials', {
    id: 'x', policyId: 'strict', scope: { gateways: ['north-edge'], cohorts: ['middle'], hosts: [HOST] }
  }, 403);
  await call('op', north + '/trials', {
    id: 'ghost', policyId: 'missing-policy',
    scope: { gateways: ['north-edge'], cohorts: ['middle'], hosts: [HOST] }
  }, 404);
  // 要求由审批人设置；一方签署后要求变化会使签署失效。
  await call('net', north + '/trials/tls13-pilot/requirements', {
    requirements: { ...LENIENT, minUsablePerCell: 2 }
  }, 200);
  const firstApproval = await call('net', north + '/trials/tls13-pilot/approvals',
    { comment: '先签一版' }, 200);
  assert.equal(firstApproval.status, 'draft');
  await call('privacy', north + '/trials/tls13-pilot/requirements', { requirements: LENIENT }, 200);
  const staleStart = await call('op', north + '/trials/tls13-pilot/start', {}, 409);
  assert.equal(staleStart.error, 'TRIAL_APPROVALS_REQUIRED');
  // 两方必须针对同一套要求签署；重复同角色签署被拒。
  await call('privacy', north + '/trials/tls13-pilot/approvals', { comment: '确认宽松门槛' }, 200);
  // 同一审批主体重复签署按独立性拒绝（与策略审批一致返回 403）。
  const duplicate = await call('privacy', north + '/trials/tls13-pilot/approvals',
    { comment: '再签一次' }, 403);
  assert.equal(duplicate.error, 'FORBIDDEN');
  await call('net', north + '/trials/tls13-pilot/approvals', { comment: '共同确认' }, 200);
  const started = await call('op', north + '/trials/tls13-pilot/start', {}, 200);
  assert.equal(started.status, 'running');
  assert.ok(started.startedAt > 0);
  // 网关身份无权查看试行清单。
  await call('gateway', north + '/trials', undefined, 403);

  void clock;
  const clockTime = advance(1000);
  // 试行组：north-edge / middle / HOST 适用 strict（TLS1.3），TLS1.3 合规。
  const trialConn = await sendConnection(call, 'gateway', 1, {
    id: 'trial-ok', dnsId: 'trial-dns', at: clockTime
  });
  assert.equal(trialConn.decision.status, 'allowed');
  assert.equal(trialConn.decision.policyId, 'strict');
  assert.equal(trialConn.decision.ruleRegime, 'trial');
  assert.equal(trialConn.decision.trialId, 'tls13-pilot');
  assert.equal(trialConn.decision.grantId, 'tls13-pilot');
  assert.equal(trialConn.decision.arm, 'treatment');
  // 对照组：north-backup / middle 仍按 spring（最低 1.2）办理，TLS1.2 合规。
  const controlOk = await sendConnection(call, 'backup', 1, {
    id: 'control-ok', dnsId: 'control-dns', at: clockTime + 10, protocol: 'TLSv1.2'
  });
  assert.equal(controlOk.decision.status, 'allowed');
  assert.equal(controlOk.decision.policyId, 'spring');
  assert.equal(controlOk.decision.ruleRegime, 'regular');
  assert.equal(controlOk.decision.arm, 'control');
  assert.equal(controlOk.decision.trialId, null);
  // 对照组上的 TLS1.1 按旧策略拒绝。
  const controlOld = await sendConnection(call, 'backup', 3, {
    id: 'control-old', dnsId: 'control-old-dns', at: clockTime + 20, protocol: 'TLSv1.1'
  });
  assert.equal(controlOld.decision.status, 'denied');
  assert.equal(controlOld.decision.reason, 'tls_too_old');
  assert.equal(controlOld.decision.policyId, 'spring');
  // 未参与试行的 secondary 课堂照常适用原生效策略。
  const otherCohort = await sendConnection(call, 'gateway', 5, {
    id: 'secondary-regular', dnsId: 'secondary-dns', at: clockTime + 30,
    cohort: 'secondary', protocol: 'TLSv1.2'
  });
  assert.equal(otherCohort.decision.policyId, 'spring');
  assert.equal(otherCohort.decision.ruleRegime, 'regular');
  assert.equal(otherCohort.decision.arm, 'unspecified');
  assert.equal(otherCohort.decision.status, 'allowed');
  // 列表可按试行与规则组筛选。
  const trialDecisions = await call('observer',
    north + '/decisions?trial=tls13-pilot&limit=50');
  assert.deepEqual(trialDecisions.items.map(d => d.evidenceId).sort(), ['trial-ok']);
  const regularDecisions = await call('observer',
    north + '/decisions?regime=regular&limit=50');
  assert.ok(regularDecisions.items.some(d => d.evidenceId === 'control-ok'));
  assert.ok(regularDecisions.items.some(d => d.evidenceId === 'secondary-regular'));
  void clock;
});

test('同期核对按覆盖与可比要求判定；满足的学段范围可先扩大，跨学段证据不可替代', async t => {
  const { call, advance, restart } = await harness(t);
  await setupTrial(call, {
    requirements: { ...LENIENT, minUsablePerCell: 2 },
    // 两个学段暂时只能共用 north-backup 这一台对照网关。
    scope: { gateways: ['north-edge'], cohorts: ['middle', 'secondary'], hosts: [HOST] },
    control: { gateways: ['north-backup'], cohorts: ['middle', 'secondary'], hosts: [HOST] }
  });
  await confirmTrial(call, 'tls13-pilot', { ...LENIENT, minUsablePerCell: 2 });
  const t0 = advance(1000);
  // middle：试行网关两条、对照网关（同一台 north-backup 同时承担两个学段对照）两条。
  await sendConnection(call, 'gateway', 1, { id: 'm-t1', dnsId: 'm-td1', at: t0 });
  await sendConnection(call, 'gateway', 3, { id: 'm-t2', dnsId: 'm-td2', at: t0 + 10 });
  await sendConnection(call, 'backup', 1, { id: 'm-c1', dnsId: 'm-cd1', at: t0 + 20, protocol: 'TLSv1.2' });
  await sendConnection(call, 'backup', 3, { id: 'm-c2', dnsId: 'm-cd2', at: t0 + 30, protocol: 'TLSv1.2' });
  // secondary：试行侧有两条，共享对照网关 north-backup 上恰好没有 secondary 的课。
  await sendConnection(call, 'gateway', 5, {
    id: 's-t1', dnsId: 's-td1', at: t0 + 40, cohort: 'secondary'
  });
  await sendConnection(call, 'gateway', 7, {
    id: 's-t2', dnsId: 's-td2', at: t0 + 50, cohort: 'secondary'
  });
  const window = { from: t0 - 60000, until: advance(100) };
  const revMid = await call('op', north + '/trials/tls13-pilot/reviews', {
    id: 'rev-middle', from: window.from, until: window.until,
    target: { gateways: ['north-backup'], cohorts: ['middle'], hosts: [HOST] }
  }, 201);
  assert.equal(revMid.satisfied, true, JSON.stringify(revMid.blockers));
  const midPair = revMid.pairs.find(p => p.cohort === 'middle');
  assert.equal(midPair.eligible, true);
  assert.equal(midPair.trialEvidence.usable, 2);
  assert.equal(midPair.controlEvidence.usable, 2);

  // 扩大范围必须与核对目标逐维一致；借另一范围的证据被拒。
  const wrongScope = { gateways: ['north-backup'], cohorts: ['secondary'], hosts: [HOST] };
  const mismatch = await call('op', north + '/trials/tls13-pilot/expansions', {
    id: 'e-secondary-early', scope: wrongScope, reviewId: 'rev-middle'
  }, 409);
  assert.equal(mismatch.error, 'REVIEW_SCOPE_MISMATCH');
  // 先办已经满足条件的 middle 扩大（与既有对照单元部分重叠）。
  const e1 = await call('op', north + '/trials/tls13-pilot/expansions', {
    id: 'e-middle-backup',
    scope: { gateways: ['north-backup'], cohorts: ['middle'], hosts: [HOST] },
    reviewId: 'rev-middle', comment: 'middle 同期证据满足要求'
  }, 201);
  assert.equal(e1.status, 'requested');
  assert.deepEqual(e1.overlapGrantCells, []);
  await call('net', north + '/expansions/e-middle-backup/approvals',
    { comment: '依据 rev-middle', reviewId: 'rev-middle' }, 200);
  const badReviewApproval = await call('privacy',
    north + '/expansions/e-middle-backup/approvals',
    { comment: '引用别的核对', reviewId: 'rev-secondary-missing' }, 409);
  assert.equal(badReviewApproval.error, 'EXPANSION_REVIEW_MISMATCH');
  await call('privacy', north + '/expansions/e-middle-backup/approvals',
    { comment: '同意扩大 middle', reviewId: 'rev-middle' }, 200);
  const applied = await call('op', north + '/expansions/e-middle-backup/apply', {}, 200);
  assert.equal(applied.status, 'applied');
  assert.ok(applied.appliedAt > 0);

  // 扩大后该网关 middle 的新连接按新规办理，不再算作旧规对照。
  const after = advance(2000);
  const flipped = await sendConnection(call, 'backup', 5, {
    id: 'm-after-expand', dnsId: 'm-after-dns', at: after, protocol: 'TLSv1.2'
  });
  assert.equal(flipped.decision.status, 'denied');
  assert.equal(flipped.decision.reason, 'tls_too_old');
  assert.equal(flipped.decision.ruleRegime, 'trial');
  assert.equal(flipped.decision.grantId, 'e-middle-backup');
  assert.equal(flipped.decision.policyId, 'strict');
  // 扩大前的对照连接归属不变，且核对记录是固定证据。
  const oldControl = await call('observer', routeDecision('m-c1', 'north-backup'));
  assert.equal(oldControl.ruleRegime, 'regular');
  assert.equal(oldControl.arm, 'control');
  const frozen = await call('observer',
    north + '/trials/tls13-pilot/reviews/rev-middle');
  assert.equal(frozen.satisfied, true);
  assert.equal(frozen.pairs[0].controlEvidence.usable, 2);

  // 核对窗口横跨 e1 生效点：共享网关上的 middle 单元发生组别变化，
  // 严格稳定性要求下整体不足，但两侧稳定分段仍可查明和使用。
  const overlapUntil = advance(500);
  const revOverlap = await call('op', north + '/trials/tls13-pilot/reviews', {
    id: 'rev-overlap-change', from: window.from, until: overlapUntil,
    target: { gateways: ['north-backup'], cohorts: ['middle'], hosts: [HOST] }
  }, 201);
  assert.equal(revOverlap.satisfied, false);
  const overlapPair = revOverlap.pairs.find(p => p.cohort === 'middle');
  assert.ok(overlapPair.reasons.includes('stable_group'));
  const changedCell = revOverlap.cells.find(c =>
    c.gatewayId === 'north-backup' && c.cohort === 'middle');
  assert.equal(changedCell.groupChanges.length, 1);
  assert.equal(changedCell.groupChanges[0].toGrantId, 'e-middle-backup');
  const overlapSegments = revOverlap.usableBasis.filter(u =>
    u.gatewayId === 'north-backup' && u.cohort === 'middle');
  assert.ok(overlapSegments.some(u => u.regime === 'regular' && u.usable === 2));
  assert.ok(overlapSegments.some(u => u.grantId === 'e-middle-backup' && u.usable === 1));
  // 取消稳定性硬性门槛后，同一批分段证据满足要求——可用部分没有因组别变化被丢弃。
  const revOverlapSplit = await call('op', north + '/trials/tls13-pilot/reviews', {
    id: 'rev-overlap-split', from: window.from, until: overlapUntil,
    requirements: { ...LENIENT, minUsablePerCell: 1, requireStableGroup: false },
    target: { gateways: ['north-backup'], cohorts: ['middle'], hosts: [HOST] }
  }, 201);
  assert.equal(revOverlapSplit.satisfied, true, JSON.stringify(revOverlapSplit.blockers));

  // secondary 对照缺失：核对不通过，不能据此扩大 secondary。
  const revSec = await call('op', north + '/trials/tls13-pilot/reviews', {
    id: 'rev-secondary-gap', from: window.from, until: window.until,
    target: { gateways: ['north-backup'], cohorts: ['secondary'], hosts: [HOST] }
  }, 201);
  assert.equal(revSec.satisfied, false);
  const secPair = revSec.pairs.find(p => p.cohort === 'secondary');
  assert.ok(secPair.reasons.includes('control_observations'));
  assert.ok(secPair.reasons.includes('paired_cohort_host'));
  const blocked = await call('op', north + '/trials/tls13-pilot/expansions', {
    id: 'e-secondary', scope: wrongScope, reviewId: 'rev-secondary-gap'
  }, 409);
  assert.equal(blocked.error, 'REVIEW_NOT_SATISFIED');

  // 下一次审查前，值班/审批可查尚未扩大范围仍可依据什么。
  const basis = await call('observer',
    north + `/trials/tls13-pilot/basis?from=${window.from}&until=${window.until}`);
  const secBasis = basis.remainingBasis.find(b => b.cohort === 'secondary' &&
    b.gatewayId === 'north-backup');
  assert.ok(secBasis, '尚未扩大的 secondary 对照单元应出现在依据地图中');
  assert.equal(secBasis.usable, 0);
  const middleBasis = basis.remainingBasis.find(b => b.cohort === 'middle' &&
    b.gatewayId === 'north-backup');
  assert.equal(middleBasis, undefined, '已扩大覆盖的单元不应再列为待扩大依据');

  // 共享对照网关补上 secondary 课堂后，新的同期核对通过并完成扩大。
  const secTime = advance(1000);
  await sendConnection(call, 'backup', 7, {
    id: 's-c1', dnsId: 's-cd1', at: secTime, cohort: 'secondary', protocol: 'TLSv1.2'
  });
  await sendConnection(call, 'backup', 9, {
    id: 's-c2', dnsId: 's-cd2', at: secTime + 10, cohort: 'secondary', protocol: 'TLSv1.2'
  });
  const revSec2 = await call('op', north + '/trials/tls13-pilot/reviews', {
    id: 'rev-secondary-ok', from: window.from, until: advance(100),
    target: wrongScope
  }, 201);
  assert.equal(revSec2.satisfied, true, JSON.stringify(revSec2.blockers));
  await call('op', north + '/trials/tls13-pilot/expansions', {
    id: 'e-secondary', scope: wrongScope, reviewId: 'rev-secondary-ok'
  }, 201);
  await call('net', north + '/expansions/e-secondary/approvals',
    { comment: 'secondary 同期对照补齐', reviewId: 'rev-secondary-ok' }, 200);
  await call('privacy', north + '/expansions/e-secondary/approvals',
    { comment: '同意', reviewId: 'rev-secondary-ok' }, 200);
  await call('op', north + '/expansions/e-secondary/apply', {}, 200);
  // 扩大详情让值班查清为何获准、影响哪些课堂。
  const detail = await call('responder', north + '/expansions/e-secondary');
  assert.equal(detail.reviewId, 'rev-secondary-ok');
  assert.equal(detail.review.satisfied, true);
  assert.deepEqual(detail.scope.cohorts, ['secondary']);
  assert.equal(detail.trial.policyId, 'strict');
  // 重启后试行、核对快照与扩大记录均可重复读取。
  await restart();
  const reviewAfterRestart = await call('observer',
    north + '/trials/tls13-pilot/reviews/rev-secondary-ok');
  assert.equal(reviewAfterRestart.satisfied, true);
  assert.equal(reviewAfterRestart.id, 'rev-secondary-ok');
  const expansionAfterRestart = await call('observer', north + '/expansions/e-secondary');
  assert.equal(expansionAfterRestart.status, 'applied');
  const trialAfterRestart = await call('observer', north + '/trials/tls13-pilot');
  assert.equal(trialAfterRestart.status, 'running');
});

test('覆盖申报缺口与待核连接会使核对不足，并指认仍可使用的分段', async t => {
  const { call, advance } = await harness(t);
  await setupTrial(call, { requirements: { ...LENIENT, minUsablePerCell: 1 } });
  await confirmTrial(call);
  // 不提交任何覆盖申报：两个网关覆盖比例为 0，高合规率也不能通过扩大核对。
  const early = advance(60 * 60 * 1000);
  const cpUntil = early - 120000;
  const cpFrom = cpUntil - 600000;
  const window = { from: cpFrom, until: cpUntil };
  const strictCoverage = {
    minCoverageRatio: 0.9, minUsablePerCell: 1, maxUnresolvedRatio: 1,
    requirePairedCohortHost: true, requireStableGroup: true
  };
  const noCoverage = await call('op', north + '/trials/tls13-pilot/reviews', {
    id: 'rev-no-coverage', from: cpFrom, until: cpUntil, requirements: strictCoverage,
    target: { gateways: ['north-edge'], cohorts: ['middle'], hosts: [HOST] }
  }, 201);
  assert.equal(noCoverage.satisfied, false);
  const coverageCheck = noCoverage.pairs[0].checks.find(c => c.code === 'coverage');
  assert.equal(coverageCheck.pass, false);
  assert.ok(coverageCheck.actual.failures.some(f => f.gatewayId === 'north-edge'));
  assert.ok(coverageCheck.actual.failures.some(f => f.gatewayId === 'north-backup'));

  // 补齐两端完整申报（序号 1-2 对应 DNS+TLS），覆盖比例达标。
  await call('gateway', north + '/observations', dns('e-dns', 1, cpFrom + 10000), 201);
  await call('gateway', north + '/observations',
    tls('e-ok', 2, cpFrom + 20000, 'e-dns'), 201);
  await call('backup', north + '/observations',
    dns('b-dns', 1, cpFrom + 10000, { addresses: ['192.0.2.9'] }), 201);
  await call('backup', north + '/observations',
    tls('b-ok', 2, cpFrom + 20000, 'b-dns', { protocol: 'TLSv1.2' }), 201);
  await call('gateway', north + '/observation-checkpoints', {
    id: 'cp-edge', fromSequence: 1, throughSequence: 2, from: cpFrom, until: cpUntil
  }, 201);
  await call('backup', north + '/observation-checkpoints', {
    id: 'cp-backup', fromSequence: 1, throughSequence: 2, from: cpFrom, until: cpUntil
  }, 201);
  // 各留一条缺 DNS 的待核连接，结算后成为 indeterminate。
  await call('gateway', north + '/observations',
    tls('e-pending', 3, cpFrom + 30000, 'missing-e'), 201);
  await call('backup', north + '/observations',
    tls('b-pending', 3, cpFrom + 30000, 'missing-b', { protocol: 'TLSv1.2' }), 201);
  advance(SETTLEMENT_WINDOW + 5000);
  const settled = await call('responder', north + '/settlements', { limit: 100 }, 200);
  assert.equal(settled.settled, 2);

  const strictReq = {
    minCoverageRatio: 0.9, minUsablePerCell: 1, maxUnresolvedRatio: 0.25,
    requirePairedCohortHost: true, requireStableGroup: true
  };
  const review = await call('op', north + '/trials/tls13-pilot/reviews', {
    id: 'rev-quality', from: cpFrom, until: cpUntil, requirements: strictReq,
    target: { gateways: ['north-edge'], cohorts: ['middle'], hosts: [HOST] }
  }, 201);
  assert.equal(review.pairs[0].checks.find(c => c.code === 'coverage').pass, true);
  const unresolvedCheck = review.pairs[0].checks.find(c => c.code === 'unresolved_ratio');
  assert.equal(unresolvedCheck.pass, false);
  assert.equal(review.satisfied, false);
  // 已有终态连接对应的稳定分段仍可用于判断。
  const usable = review.usableBasis.filter(u => u.usable > 0);
  assert.ok(usable.some(u => u.gatewayId === 'north-edge' && u.grantId === 'tls13-pilot'));
  assert.ok(usable.some(u => u.gatewayId === 'north-backup' && u.regime === 'regular'));
  const edgeCell = review.cells.find(c => c.gatewayId === 'north-edge');
  assert.equal(edgeCell.indeterminate, 1);
  assert.equal(edgeCell.usable, 1);
  // 放宽待核比例后同一批证据即可满足（要求由审批人设置，核对按快照执行）。
  const relaxed = await call('op', north + '/trials/tls13-pilot/reviews', {
    id: 'rev-quality-relaxed', from: cpFrom, until: cpUntil,
    requirements: { ...strictReq, maxUnresolvedRatio: 1 },
    target: { gateways: ['north-edge'], cohorts: ['middle'], hosts: [HOST] }
  }, 201);
  assert.equal(relaxed.satisfied, true, JSON.stringify(relaxed.blockers));
});

test('轮次中止或扩大后才抵达的证据按发生时组别办完，支持复查与离线核验；中止后回归常规政策且暂停优先', async t => {
  const scenario = await harness(t);
  const { call, advance, restart, publicKey } = scenario;
  await setupTrial(call);
  await confirmTrial(call);
  const during = advance(1000);
  // TLS 先到、DNS 未到：连接在试行轮中产生并处于待核。
  const waiting = await call('gateway', north + '/observations',
    tls('late-wait', 1, during, 'late-dns'), 201);
  assert.equal(waiting.decision.status, 'pending');
  // 中止发生在补证抵达之前。
  const aborted = await call('op', north + '/trials/tls13-pilot/abort',
    { reason: '试用窗口结束，回归常规策略观察' }, 200);
  assert.equal(aborted.status, 'aborted');
  assert.ok(aborted.abortedAt >= during);
  // DNS 补证在中止后抵达，但仍在既有 30 秒证据时限内：按发生时试行组办完。
  const completed = await call('gateway', north + '/observations',
    dns('late-dns', 2, during - 20), 201);
  assert.equal(completed.completedWaiting, 1);
  const lateDecision = await call('observer', routeDecision('late-wait'));
  assert.equal(lateDecision.status, 'allowed');
  assert.equal(lateDecision.ruleRegime, 'trial');
  assert.equal(lateDecision.trialId, 'tls13-pilot');
  assert.equal(lateDecision.policyId, 'strict');

  // TLS 上报本身在中止后才抵达，但其观测时间早于中止且与补证时序一致：同样按试行组判定。
  const lateReportAt = aborted.abortedAt - 500;
  await call('gateway', north + '/observations',
    dns('before-stop-dns', 3, lateReportAt - 20), 201);
  const lateTls = await call('gateway', north + '/observations',
    tls('late-tls-report', 4, lateReportAt, 'before-stop-dns'), 201);
  assert.equal(lateTls.decision.ruleRegime, 'trial');
  assert.equal(lateTls.decision.grantId, 'tls13-pilot');
  assert.equal(lateTls.decision.status, 'allowed');

  // 为晚到连接签发证据包并做独立重算核验。
  const packet = await call('responder', routeDecision('late-wait') + '/exports', {
    id: 'late-wait-witness', purpose: '值班复查中止轮次的晚到补证'
  }, 201);
  const verified = verifyWitness(authenticatePackage(packet, publicKey));
  assert.equal(verified.status, 'allowed');
  assert.equal(verified.ruleRegime, 'trial');
  assert.equal(verified.trialId, 'tls13-pilot');

  // 中止后的新连接回到当时获准的常规政策（spring，TLS1.2 允许）。
  const afterAbort = advance(2000);
  const backToRegular = await sendConnection(call, 'gateway', 5, {
    id: 'after-abort', dnsId: 'after-dns', at: afterAbort, protocol: 'TLSv1.2'
  });
  assert.equal(backToRegular.decision.policyId, 'spring');
  assert.equal(backToRegular.decision.ruleRegime, 'regular');
  assert.equal(backToRegular.decision.status, 'allowed');
  // 既有紧急暂停仍优先于常规规则。
  const hold = await call('responder', north + '/suspensions', {
    id: 'emergency-stop', routeId: 'classroom', durationMs: 60000, reason: '紧急暂停课堂域名'
  }, 201);
  const blocked = await sendConnection(call, 'gateway', 7, {
    id: 'during-hold', dnsId: 'hold-dns', at: advance(100), protocol: 'TLSv1.3'
  });
  assert.equal(blocked.decision.status, 'denied');
  assert.equal(blocked.decision.reason, 'suspended');
  assert.equal(blocked.decision.suspensionId, hold.id);

  // 审计流可查到试行全生命周期与证据签发。
  const audit = await call('observer', north + '/audit?limit=200');
  const types = audit.items.flatMap(item => item.events.map(e => e.type));
  for (const expected of ['trial.created', 'trial.approved', 'trial.started', 'trial.aborted',
    'custody.issued', 'decision.recorded']) {
    assert.ok(types.includes(expected), '审计缺少 ' + expected);
  }
  const abortAudit = audit.items.flatMap(item => item.events).find(e => e.type === 'trial.aborted');
  assert.equal(abortAudit.objectId, 'tls13-pilot');

  // 重启后试行、判定与证据包均可重复读取，账本重放不改变归属。
  await restart();
  const trialAfter = await call('observer', north + '/trials/tls13-pilot');
  assert.equal(trialAfter.status, 'aborted');
  assert.equal(trialAfter.abortReason, '试用窗口结束，回归常规策略观察');
  assert.deepEqual(await call('observer', routeDecision('late-wait')), lateDecision);
  const fetched = await call('responder', north + '/exports/late-wait-witness');
  assert.deepEqual(fetched, packet);
  assert.equal(verifyWitness(authenticatePackage(fetched, publicKey)).reason, 'allowed');
});

test('试行审批不可借用：扩大必须独立双签，中止后不能再办理扩大', async t => {
  const { call, advance } = await harness(t);
  await setupTrial(call);
  await confirmTrial(call);
  const at = advance(1000);
  await sendConnection(call, 'gateway', 1, { id: 'a1', dnsId: 'ad1', at });
  await sendConnection(call, 'backup', 1, { id: 'c1', dnsId: 'cd1', at: at + 10, protocol: 'TLSv1.2' });
  const review = await call('op', north + '/trials/tls13-pilot/reviews', {
    id: 'rev-one', from: at - 60000, until: advance(100),
    target: { gateways: ['north-backup'], cohorts: ['middle'], hosts: [HOST] }
  }, 201);
  assert.equal(review.satisfied, true);
  const expansion = await call('op', north + '/trials/tls13-pilot/expansions', {
    id: 'e1', scope: { gateways: ['north-backup'], cohorts: ['middle'], hosts: [HOST] },
    reviewId: 'rev-one'
  }, 201);
  // 没有扩大自己的两份审批不能办理。
  const applyBlocked = await call('op', north + '/expansions/e1/apply', {}, 409);
  assert.equal(applyBlocked.error, 'EXPANSION_APPROVALS_REQUIRED');
  // 试行的审批不能被扩大借用：扩大审批仍需两个审批角色各自签署。
  await call('net', north + '/expansions/e1/approvals',
    { comment: '网络侧同意', reviewId: 'rev-one' }, 200);
  await call('op', north + '/expansions/e1/apply', {}, 409);
  await call('privacy', north + '/expansions/e1/approvals',
    { comment: '隐私侧同意', reviewId: 'rev-one' }, 200);
  await call('op', north + '/expansions/e1/apply', {}, 200);
  // 中止试行后，已申请但未办理的扩大不得生效。
  const review2 = await call('op', north + '/trials/tls13-pilot/reviews', {
    id: 'rev-two', from: at - 60000, until: advance(100),
    target: { gateways: ['north-edge'], cohorts: ['middle'], hosts: [HOST] }
  }, 201);
  await call('op', north + '/trials/tls13-pilot/expansions', {
    id: 'e2', scope: { gateways: ['north-edge'], cohorts: ['middle'], hosts: [HOST] },
    reviewId: 'rev-two'
  }, 201);
  await call('net', north + '/expansions/e2/approvals',
    { comment: 'ok', reviewId: 'rev-two' }, 200);
  await call('privacy', north + '/expansions/e2/approvals',
    { comment: 'ok', reviewId: 'rev-two' }, 200);
  await call('op', north + '/trials/tls13-pilot/abort', { reason: '结束' }, 200);
  const abortedApply = await call('op', north + '/expansions/e2/apply', {}, 409);
  assert.equal(abortedApply.error, 'TRIAL_NOT_RUNNING');
  // 已生效的 e1 授予作为历史事实保留；其影响课堂可在详情中查到。
  const detail = await call('observer', north + '/expansions/e1');
  assert.equal(detail.status, 'applied');
  assert.deepEqual(detail.scope.gateways, ['north-backup']);
  assert.equal(detail.reviewDetail.verdict, 'SATISFIED');
  // 别名路径与嵌套扩大路由指向同一套事实。
  const pilotDetail = await call('observer', north + '/pilots/tls13-pilot');
  assert.equal(pilotDetail.id, 'tls13-pilot');
  const aliasReview = await call('observer', north + '/trials/tls13-pilot/checks/rev-one');
  assert.equal(aliasReview.id, 'rev-one');
  const nestedExp = await call('observer', north + '/trials/tls13-pilot/expansions/e1');
  assert.equal(nestedExp.status, 'applied');
  const pilotList = await call('observer', north + '/rollouts');
  assert.ok(pilotList.some(item => item.id === 'tls13-pilot'));
});

test('试行产生的高风险案件按试行策略复查结案，紧急暂停仍优先', async t => {
  const { call, advance } = await harness(t);
  await setupTrial(call);
  await confirmTrial(call);
  const at = advance(1000);
  await call('gateway', north + '/observations', dns('case-dns', 1, at), 201);
  const bad = await call('gateway', north + '/observations',
    tls('case-bad', 2, at, 'case-dns', { peerVerified: false }), 201);
  assert.equal(bad.decision.reason, 'peer_unverified');
  const cases = await call('observer', north + '/cases');
  const current = cases.items[0];
  assert.equal(current.policyId, 'strict');
  assert.equal(current.severity, 'high');
  const ack = await call('responder', north + `/cases/${current.id}/dispositions`,
    { action: 'acknowledge', version: current.version, note: '值班接手试行告警' }, 200);
  const goodAt = advance(1000);
  await call('gateway', north + '/observations', dns('good-dns', 3, goodAt), 201);
  const good = await call('gateway', north + '/observations',
    tls('case-good', 4, goodAt, 'good-dns'), 201);
  assert.equal(good.decision.status, 'allowed');
  assert.equal(good.decision.policyId, 'strict');
  const remedy = await call('responder', north + `/cases/${current.id}/remediation`);
  assert.deepEqual(remedy.missing, []);
  const resolved = await call('responder', north + `/cases/${current.id}/dispositions`, {
    action: 'resolve', version: ack.version, note: '试行网关已凭 TLS1.3 合规复查恢复',
    proof: [{ gatewayId: 'north-edge', evidenceId: 'case-good' }]
  }, 200);
  assert.equal(resolved.status, 'resolved');
});
