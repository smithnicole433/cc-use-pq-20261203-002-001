import { createHash } from 'node:crypto';
import { evaluateConnection } from '../admission/decision.js';
import { COHORTS } from './contract.js';
import { getPolicy, policyAt } from './releases.js';
import { choice, conflict, epoch, identifier, invalid, missing, requireShape,
  scopeKey } from '../service/values.js';

const MAX_WINDOW = 72 * 60 * 60 * 1000;
const LIMIT = 2000;
const EXAMPLES = 12;

function assessmentWindow(raw, now) {
  const from = epoch(raw.from, '核对起点');
  const until = epoch(raw.until, '核对终点');
  if (from >= until || until > now || until - from > MAX_WINDOW) {
    invalid('核对窗口必须在当前时间之前且最长为 72 小时');
  }
  return { from, until };
}

function compared({ status, reason }) {
  return { status, reason };
}

function policyDifference(before, after) {
  if (before.status === 'pending' || after.status === 'pending' ||
      before.status === 'indeterminate' || after.status === 'indeterminate') {
    return 'unresolved';
  }
  if (before.status === 'denied' && after.status === 'allowed') return 'newlyAllowed';
  if (before.status === 'allowed' && after.status === 'denied') return 'newlyDenied';
  if (before.reason !== after.reason) return 'changedDenial';
  return 'unchanged';
}

function collectEntries(site, window, cohort) {
  const entries = [];
  for (const decision of site.decisions.values()) {
    if (decision.observedAt < window.from || decision.observedAt >= window.until ||
        (cohort && cohort !== decision.cohort)) continue;
    if (entries.length === LIMIT) {
      conflict('ASSESSMENT_TOO_LARGE', '影响核对区间包含过多连接，请缩短区间或指定学段');
    }
    const stream = site.streams.get(decision.gatewayId);
    entries.push({
      decision,
      tls: stream.records.get(decision.evidenceId),
      dns: stream.records.get(decision.dnsId)
    });
  }
  return entries.sort((a, b) => a.decision.observedAt - b.decision.observedAt ||
    scopeKey(a.decision.gatewayId, a.decision.evidenceId)
      .localeCompare(scopeKey(b.decision.gatewayId, b.decision.evidenceId)));
}

function bucket(cohort, host) {
  return { cohort, host, total: 0, newlyAllowed: 0, newlyDenied: 0,
    changedDenial: 0, unchanged: 0, unresolved: 0, evidenceMissing: 0,
    observationsWithOpenCase: 0, actuallySuspended: 0 };
}

function summarizeComparison(site, entries, current, policy, now) {
  const grouped = new Map();
  const examples = new Map();
  const hash = createHash('sha256');
  const totals = bucket(null, null);
  const openGroups = new Set();
  for (const active of site.cases.values()) {
    if (active.status !== 'resolved') openGroups.add(active.group);
  }
  for (const { decision, tls, dns } of entries) {
    const { gatewayId, observedAt, evidenceId, cohort, host } = decision;
    // 对照只比较规则效果；紧急暂停作为实际观察属性保留。
    const before = compared(evaluateConnection(current, undefined, gatewayId, tls, dns, now));
    const after = compared(evaluateConnection(policy, undefined, gatewayId, tls, dns, now));
    const actual = compared(decision);
    const effect = policyDifference(before, after);
    const group = scopeKey(cohort, host);
    if (!grouped.has(group)) grouped.set(group, bucket(cohort, host));
    const counts = grouped.get(group);
    const relevantOpenCase = openGroups.has(scopeKey(decision.policyId, cohort, host, decision.reason));
    const evidenceMissing = !dns || dns.receivedAt >= decision.deadline ||
      dns.record.kind !== 'dns';
    for (const target of [counts, totals]) {
      target.total += 1;
      target[effect] += 1;
      if (evidenceMissing) target.evidenceMissing += 1;
      if (relevantOpenCase) target.observationsWithOpenCase += 1;
      if (actual.reason === 'suspended') target.actuallySuspended += 1;
    }
    const observation = { gatewayId, evidenceId, observedAt, cohort, host, before, after, actual, effect };
    hash.update(JSON.stringify(observation) + '\n');
    if (effect !== 'unchanged') {
      if (!examples.has(effect)) examples.set(effect, []);
      const items = examples.get(effect);
      if (items.length < EXAMPLES) items.push(observation);
    }
  }
  return {
    totals,
    groups: [...grouped.values()].sort((a, b) =>
      a.cohort.localeCompare(b.cohort) || a.host.localeCompare(b.host)),
    examples: Object.fromEntries(examples),
    samplesDigest: hash.digest('hex')
  };
}

export function assessPolicy(site, policyId, raw, actor, time, revision) {
  requireShape(raw, ['id', 'from', 'until'], '策略影响核对', ['cohort']);
  const id = identifier(raw.id, '核对记录标识');
  const policy = getPolicy(site, policyId);
  const base = policyAt(site, time);
  if (policy.activatedAt !== null || policy.base !== (base?.id ?? null)) {
    conflict('POLICY_NOT_REVIEWABLE', '只有当前基线上的草稿可核对');
  }
  if (site.assessments.has(id)) conflict('ASSESSMENT_EXISTS', '核对记录标识已经使用');
  const window = assessmentWindow(raw, time);
  const cohort = raw.cohort === undefined ? null : choice(raw.cohort, COHORTS, '学段');
  const entries = collectEntries(site, window, cohort);
  return {
    id, policyId, base: policy.base, actor: actor.id, assessedAt: time, sourceRevision: revision,
    window, cohort, ...summarizeComparison(site, entries, base, policy, time)
  };
}

export function getAssessment(site, policyId, id) {
  getPolicy(site, policyId);
  const record = site.assessments.get(id);
  if (!record || record.policyId !== policyId) missing('影响核对记录不存在');
  return record;
}

export function assessmentSummary(site, policyId) {
  const policy = getPolicy(site, policyId);
  const records = [];
  for (const record of site.assessments.values()) {
    if (record.policyId !== policyId) continue;
    records.push({
      id: record.id, assessedAt: record.assessedAt, base: record.base,
      current: policy.assessmentId === record.id,
      actor: record.actor, sourceRevision: record.sourceRevision, window: record.window,
      cohort: record.cohort, samplesDigest: record.samplesDigest, totals: record.totals
    });
  }
  return records;
}
