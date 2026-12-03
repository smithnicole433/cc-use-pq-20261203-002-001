import { createHash } from 'node:crypto';
import { COHORTS, REVIEW_ROLES } from './contract.js';
import { policyAt } from './releases.js';
import { dnsName } from '../evidence/network.js';
import { boundedInteger, choice, conflict, distinct, forbidden, identifier,
  invalid, labelText, list, missing, requireShape, scopeKey } from '../service/values.js';

export const TRIAL_STATUSES = Object.freeze(['draft', 'approved', 'running', 'aborted']);
export const EXPANSION_STATUSES = Object.freeze(['requested', 'approved', 'applied']);
export const REGIMES = Object.freeze(['trial', 'regular']);
export const ARMS = Object.freeze(['treatment', 'control', 'unspecified']);

export const DEFAULT_REQUIREMENTS = Object.freeze({
  minCoverageRatio: 0.8,
  minUsablePerCell: 3,
  maxUnresolvedRatio: 0.25,
  requirePairedCohortHost: true,
  requireStableGroup: true
});

export function hashJson(value) {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}

export function cellKey(gatewayId, cohort, host) {
  return scopeKey(gatewayId, cohort, host);
}

function asDimension(value, label, transform, max) {
  const items = Array.isArray(value) ? value : [value];
  return distinct(list(items, 1, max, label, transform), label);
}

export function normalizeScope(raw, label = '范围') {
  if (raw === undefined || raw === null) invalid(label + '必须提供网关、学段和域名');
  if (typeof raw !== 'object' || Array.isArray(raw)) invalid(label + '必须是对象');
  const gatewayRaw = raw.gateways ?? raw.gatewayIds ?? raw.gateway;
  const cohortRaw = raw.cohorts ?? raw.cohort;
  const hostRaw = raw.hosts ?? raw.domains ?? raw.domain ?? raw.host;
  if (gatewayRaw === undefined || cohortRaw === undefined || hostRaw === undefined) {
    invalid(label + '须包含 gateways、cohorts、hosts 三个维度');
  }
  const gateways = asDimension(gatewayRaw, label + '网关',
    value => identifier(value, '网关标识'), 64).sort();
  const cohorts = asDimension(cohortRaw, label + '学段',
    value => choice(value, COHORTS, '学段'), COHORTS.length).sort();
  const hosts = asDimension(hostRaw, label + '域名',
    value => dnsName(value, '服务域名'), 64).sort();
  return { gateways, cohorts, hosts };
}

export function scopeCells(scope) {
  const cells = [];
  for (const gatewayId of scope.gateways) {
    for (const cohort of scope.cohorts) {
      for (const host of scope.hosts) {
        cells.push({ gatewayId, cohort, host });
      }
    }
  }
  return cells.sort((a, b) =>
    a.gatewayId.localeCompare(b.gatewayId) ||
    a.cohort.localeCompare(b.cohort) || a.host.localeCompare(b.host));
}

export function scopeContains(scope, gatewayId, cohort, host) {
  return Boolean(scope) && scope.gateways.includes(gatewayId) &&
    scope.cohorts.includes(cohort) && scope.hosts.includes(host);
}

export function scopeDigest(scope) {
  return hashJson({ gateways: scope.gateways, cohorts: scope.cohorts, hosts: scope.hosts });
}

export function normalizeRequirements(raw) {
  if (raw === undefined || raw === null) return { ...DEFAULT_REQUIREMENTS };
  if (typeof raw !== 'object' || Array.isArray(raw)) invalid('覆盖与可比较性要求必须是对象');
  for (const key of Object.keys(raw)) {
    if (!Object.hasOwn(DEFAULT_REQUIREMENTS, key)) invalid('覆盖与可比较性要求含有未定义字段 ' + key);
  }
  const ratio = (value, label) => {
    if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > 1) {
      invalid(label + '须为 0 到 1 之间的数值比例');
    }
    return value;
  };
  const booleanFlag = (value, label) => {
    if (typeof value !== 'boolean') invalid(label + '须为布尔值');
    return value;
  };
  return {
    minCoverageRatio: raw.minCoverageRatio === undefined
      ? DEFAULT_REQUIREMENTS.minCoverageRatio : ratio(raw.minCoverageRatio, '最低完整覆盖比例'),
    minUsablePerCell: raw.minUsablePerCell === undefined
      ? DEFAULT_REQUIREMENTS.minUsablePerCell
      : boundedInteger(raw.minUsablePerCell, 1, 1000, '每个单元最少可用连接数'),
    maxUnresolvedRatio: raw.maxUnresolvedRatio === undefined
      ? DEFAULT_REQUIREMENTS.maxUnresolvedRatio
      : ratio(raw.maxUnresolvedRatio, '待核与未定占比上限'),
    requirePairedCohortHost: raw.requirePairedCohortHost === undefined
      ? DEFAULT_REQUIREMENTS.requirePairedCohortHost
      : booleanFlag(raw.requirePairedCohortHost, '同学段同域名配对要求'),
    requireStableGroup: raw.requireStableGroup === undefined
      ? DEFAULT_REQUIREMENTS.requireStableGroup
      : booleanFlag(raw.requireStableGroup, '组别稳定要求')
  };
}

export function requirementsDigest(requirements) {
  return hashJson(requirements);
}

export function getTrial(site, id) {
  const trial = site.trials.get(id);
  if (!trial) missing('试行记录不存在');
  return trial;
}

export function getExpansion(site, id) {
  const expansion = site.expansions.get(id);
  if (!expansion) missing('扩大记录不存在');
  return expansion;
}

export function listTrials(site) {
  return [...site.trials.values()].map(trial => ({
    id: trial.id, policyId: trial.policyId, description: trial.description,
    status: trial.status, createdAt: trial.createdAt, createdBy: trial.createdBy,
    startedAt: trial.startedAt, abortedAt: trial.abortedAt,
    scope: trial.scope, control: trial.control,
    requirementsDigest: requirementsDigest(trial.requirements),
    approvals: Object.keys(trial.approvals),
    expansionCount: [...site.expansions.values()].filter(e => e.trialId === trial.id).length,
    reviewCount: [...site.trialReviews.values()].filter(r => r.trialId === trial.id).length
  })).sort((a, b) => a.createdAt - b.createdAt || a.id.localeCompare(b.id));
}

export function trialDetail(site, id) {
  const trial = getTrial(site, id);
  const expansions = [...site.expansions.values()]
    .filter(e => e.trialId === id)
    .sort((a, b) => a.requestedAt - b.requestedAt || a.id.localeCompare(b.id));
  const reviews = [...site.trialReviews.values()]
    .filter(r => r.trialId === id)
    .sort((a, b) => a.createdAt - b.createdAt || a.id.localeCompare(b.id))
    .map(reviewSummary);
  return { ...trial, requirementsDigest: requirementsDigest(trial.requirements), expansions, reviews };
}

export function reviewSummary(review) {
  return {
    id: review.id, trialId: review.trialId, createdAt: review.createdAt, actor: review.actor,
    window: review.window, target: review.target, control: review.control,
    requirementsDigest: review.requirementsDigest, satisfied: review.satisfied,
    verdict: review.verdict, blockers: review.blockers,
    pairs: review.pairs.map(pair => ({
      cohort: pair.cohort, host: pair.host, eligible: pair.eligible,
      reasons: pair.reasons,
      trialUsable: pair.trialEvidence.usable, controlUsable: pair.controlEvidence.usable
    })),
    samplesDigest: review.samplesDigest
  };
}

export function createTrial(site, input, actor, now) {
  requireShape(input, ['id', 'policyId', 'scope'], '试行申请',
    ['description', 'control', 'requirements', 'criteria', 'gateways', 'cohorts', 'hosts', 'policy']);
  const id = identifier(input.id, '试行标识');
  const policyId = identifier(input.policyId ?? input.policy, '新策略版本标识');
  const policy = site.policies.get(policyId);
  if (!policy) missing('试行引用的策略版本不存在');
  if (site.trials.has(id)) conflict('TRIAL_EXISTS', '试行标识已经使用');
  const scopeRaw = input.scope ?? {
    gateways: input.gateways, cohorts: input.cohorts, hosts: input.hosts
  };
  const scope = normalizeScope(scopeRaw, '试行批准范围');
  const controlRaw = input.control ?? input.controlScope ?? null;
  const control = controlRaw === null || controlRaw === undefined
    ? null : normalizeScope(controlRaw, '对照范围');
  const requirements = normalizeRequirements(input.requirements ?? input.criteria);
  const description = input.description === undefined
    ? 'TLS 最低版本新策略网关试行' : labelText(input.description, '试行说明', 400);
  return {
    id, policyId, description, scope, control, requirements,
    status: 'draft', createdBy: actor.id, createdAt: now,
    approvals: {}, startedAt: null, startedBy: null,
    abortedAt: null, abortedBy: null, abortReason: null
  };
}

export function setTrialRequirements(site, id, input, actor, now) {
  requireShape(input, ['requirements'], '试行覆盖与可比较性要求');
  const trial = getTrial(site, id);
  choice(actor.role, REVIEW_ROLES, '审批角色');
  if (trial.status === 'running' || trial.status === 'aborted') {
    conflict('TRIAL_LOCKED', '试行开始后要求已随审批锁定，如需调整请中止后另行办理');
  }
  const requirements = normalizeRequirements(input.requirements);
  return {
    ...trial,
    requirements,
    // 要求变化后原有签署不再指向同一套共同确认条件，必须重新独立审批。
    approvals: {},
    status: 'draft',
    requirementsLog: [...(trial.requirementsLog ?? []),
      { actor: actor.id, role: actor.role, at: now, digest: requirementsDigest(requirements) }]
  };
}

export function approveTrial(site, id, input, actor, now) {
  requireShape(input, ['comment'], '试行审批', ['requirements']);
  const comment = labelText(input.comment, '审批说明');
  const trial = getTrial(site, id);
  choice(actor.role, REVIEW_ROLES, '审批角色');
  if (trial.status === 'running' || trial.status === 'aborted') {
    conflict('TRIAL_NOT_REVIEWABLE', '试行已经开始或中止，不能再签署试行审批');
  }
  let requirements = trial.requirements;
  let approvals = trial.approvals;
  if (input.requirements !== undefined) {
    const next = normalizeRequirements(input.requirements);
    requirements = next;
    // 审批中带来的要求若与当前共同条件不同，旧签署不再指向同一套要求，全部失效。
    if (requirementsDigest(next) !== requirementsDigest(trial.requirements)) {
      approvals = {};
    }
  }
  if (trial.createdBy === actor.id ||
      Object.values(approvals).some(approval => approval.actor === actor.id)) {
    forbidden('需要独立审批人');
  }
  if (Object.hasOwn(approvals, actor.role)) {
    conflict('ALREADY_APPROVED', '该审批职责已签署本次试行');
  }
  const digest = requirementsDigest(requirements);
  approvals = {
    ...approvals,
    [actor.role]: { actor: actor.id, comment, at: now, requirementsDigest: digest }
  };
  const bothConfirmed = REVIEW_ROLES.every(role =>
    approvals[role] && approvals[role].requirementsDigest === digest);
  return {
    ...trial,
    requirements,
    approvals,
    status: bothConfirmed ? 'approved' : 'draft'
  };
}

export function startTrial(site, id, input, actor, now) {
  requireShape(input, [], '试行启动', ['comment']);
  const trial = getTrial(site, id);
  if (trial.status !== 'approved') {
    conflict('TRIAL_APPROVALS_REQUIRED', '需要网络和隐私两方针对同一范围与要求完成独立审批',
      { status: trial.status, approvals: Object.keys(trial.approvals) });
  }
  const digest = requirementsDigest(trial.requirements);
  const confirmed = REVIEW_ROLES.every(role =>
    trial.approvals[role]?.requirementsDigest === digest);
  if (!confirmed) {
    conflict('REQUIREMENTS_NOT_CONFIRMED', '两方审批确认的覆盖与可比较性要求不一致', {
      requirementsDigest: digest,
      approvalDigests: Object.fromEntries(REVIEW_ROLES.map(role =>
        [role, trial.approvals[role]?.requirementsDigest ?? null]))
    });
  }
  return { ...trial, status: 'running', startedAt: now, startedBy: actor.id };
}

export function abortTrial(site, id, input, actor, now) {
  requireShape(input, ['reason'], '试行中止');
  const reason = labelText(input.reason, '中止原因', 400);
  const trial = getTrial(site, id);
  if (trial.status !== 'running') {
    conflict('TRIAL_NOT_RUNNING', '只有进行中的试行可以中止', { status: trial.status });
  }
  return {
    ...trial, status: 'aborted', abortedAt: now, abortedBy: actor.id, abortReason: reason
  };
}

/**
 * 按连接发生时点解析当时适用的规则组。
 * 试行/扩大授予按生效时间追加，只影响生效之后发生的连接；
 * 历史连接始终按 observedAt 落在哪个授予区间判定，晚到补证不会改变归属。
 */
export function resolveRuleAssignment(site, gatewayId, cohort, host, at) {
  let best = null;
  const consider = (candidate) => {
    if (!best || candidate.effectiveAt > best.effectiveAt ||
        (candidate.effectiveAt === best.effectiveAt && candidate.grantId > best.grantId)) {
      best = candidate;
    }
  };
  for (const trial of site.trials.values()) {
    if (trial.status !== 'running' && trial.status !== 'aborted') continue;
    const trialEnd = trial.abortedAt ?? Number.MAX_SAFE_INTEGER;
    if (trial.startedAt !== null && trial.startedAt <= at && at < trialEnd &&
        scopeContains(trial.scope, gatewayId, cohort, host)) {
      consider({ effectiveAt: trial.startedAt, grantId: trial.id, grantKind: 'trial',
        trialId: trial.id, policyId: trial.policyId });
    }
    for (const expansion of site.expansions.values()) {
      if (expansion.trialId !== trial.id || expansion.status !== 'applied' ||
          expansion.appliedAt === null) continue;
      if (expansion.appliedAt <= at && at < trialEnd &&
          scopeContains(expansion.scope, gatewayId, cohort, host)) {
        consider({ effectiveAt: expansion.appliedAt, grantId: expansion.id, grantKind: 'expansion',
          trialId: trial.id, policyId: trial.policyId });
      }
    }
  }
  if (best) {
    return {
      regime: 'trial', arm: 'treatment', policy: site.policies.get(best.policyId),
      trialId: best.trialId, grantId: best.grantId, grantKind: best.grantKind
    };
  }
  const policy = policyAt(site, at);
  let arm = 'unspecified';
  for (const trial of site.trials.values()) {
    if (scopeContains(trial.control, gatewayId, cohort, host)) {
      arm = 'control';
      break;
    }
  }
  return { regime: 'regular', arm, policy, trialId: null, grantId: null, grantKind: null };
}

export function ruleBasisDocument(assignment) {
  return {
    regime: assignment.regime,
    arm: assignment.arm,
    trialId: assignment.trialId,
    grantId: assignment.grantId
  };
}

/** 证据包中按判定所用规则组还原策略审批证据：试行规则用试行/扩大的两方签署与生效时间。 */
export function trialPolicyDocument(site, assignment, policy) {
  const trial = site.trials.get(assignment.trialId);
  const grant = assignment.grantKind === 'expansion'
    ? site.expansions.get(assignment.grantId) : null;
  const reviewsSource = grant ? grant.approvals : trial.approvals;
  const effectiveAt = grant ? grant.appliedAt : trial.startedAt;
  return {
    id: policy.id, base: policy.base, description: policy.description, routes: policy.routes,
    activatedAt: effectiveAt,
    assessmentId: policy.assessmentId ?? trial.id,
    reviews: Object.fromEntries(REVIEW_ROLES.map(role => {
      const review = reviewsSource[role];
      if (!review) throw new Error('试行审批证据不完整');
      return [role, { actor: review.actor, at: review.at }];
    }))
  };
}

export { requireShape };
