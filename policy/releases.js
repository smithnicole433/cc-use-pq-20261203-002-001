import { boundedInteger, choice, conflict, forbidden, identifier, labelText,
  missing, requireShape } from '../service/values.js';
import { diffRoutes, normalizeDraft, REVIEW_ROLES } from './contract.js';

const MAX_SUSPENSION = 12 * 60 * 60 * 1000;

export function policyAt(site, time) {
  const releases = site.releases;
  let left = 0;
  let right = releases.length;
  while (left < right) {
    const middle = Math.floor((left + right) / 2);
    if (releases[middle].activatedAt <= time) left = middle + 1;
    else right = middle;
  }
  return left === 0 ? null : site.policies.get(releases[left - 1].id);
}

export function getPolicy(site, id) {
  const policy = site.policies.get(id);
  if (!policy) missing('策略版本不存在');
  return policy;
}

export function listPolicies(site) {
  return [...site.policies.values()].map(policy => ({
    id: policy.id,
    base: policy.base,
    description: policy.description,
    submittedAt: policy.submittedAt,
    activatedAt: policy.activatedAt,
    routeCount: policy.routes.length,
    assessmentId: policy.assessmentId,
    approvals: Object.keys(policy.approvals)
  }));
}

export function draftPolicy(site, input, actor, now) {
  const data = normalizeDraft(input);
  if (site.policies.has(data.id)) conflict('POLICY_EXISTS', '策略版本标识已存在');
  const current = policyAt(site, now);
  if (data.base !== (current?.id ?? null)) {
    conflict('STALE_BASE', '草稿基线已经变化', { active: current?.id ?? null });
  }
  return {
    ...data,
    submittedAt: now,
    author: actor.id,
    activatedAt: null,
    approvals: {},
    assessmentId: null,
    changes: diffRoutes(current, data)
  };
}

export function policyApproval(site, id, input, actor, now) {
  requireShape(input, ['comment', 'assessmentId'], '审批');
  const comment = labelText(input.comment, '审批说明');
  const assessmentId = identifier(input.assessmentId, '评审记录标识');
  const policy = getPolicy(site, id);
  choice(actor.role, REVIEW_ROLES, '审批角色');
  if (policy.activatedAt !== null || policy.base !== (policyAt(site, now)?.id ?? null)) {
    conflict('POLICY_NOT_REVIEWABLE', '只有当前基线上的草稿可审批');
  }
  if (policy.assessmentId !== assessmentId) {
    conflict('ASSESSMENT_REQUIRED', '审批必须引用草稿当前的影响核对记录', {
      assessmentId: policy.assessmentId
    });
  }
  if (policy.author === actor.id ||
      Object.values(policy.approvals).some(approval => approval.actor === actor.id)) {
    forbidden('需要独立审批人');
  }
  if (Object.hasOwn(policy.approvals, actor.role)) {
    conflict('ALREADY_APPROVED', '该审批职责已签署');
  }
  return { id, role: actor.role, actor: actor.id, comment, assessmentId, at: now };
}

export function activatePolicy(site, id, input, actor, now) {
  requireShape(input, ['expectedBase'], '激活');
  const expectedBase = input.expectedBase === null ? null : identifier(input.expectedBase, '预期基线');
  const policy = getPolicy(site, id);
  const current = policyAt(site, now);
  if (policy.activatedAt !== null || expectedBase !== (current?.id ?? null) || policy.base !== expectedBase) {
    conflict('STALE_BASE', '激活基线已变化或版本已经激活', { active: current?.id ?? null });
  }
  if (!policy.assessmentId || !REVIEW_ROLES.every(role =>
    policy.approvals[role]?.assessmentId === policy.assessmentId)) {
    conflict('APPROVALS_REQUIRED', '需要网络和隐私两方审批');
  }
  if (current?.activatedAt === now) {
    conflict('ACTIVATION_TIME_COLLISION', '同一校区同一毫秒仅能激活一个版本');
  }
  return { id, actor: actor.id, assessmentId: policy.assessmentId, activatedAt: now };
}

function getSuspension(site, id) {
  const hold = site.suspensions.get(id);
  if (!hold) missing('暂停记录不存在');
  return hold;
}

export function suspensionAt(site, host, time) {
  const entries = site.suspensionsByHost.get(host) ?? [];
  return entries.findLast(entry => entry.startsAt <= time &&
    time < Math.min(entry.endsAt, entry.cancelledAt ?? Number.MAX_SAFE_INTEGER));
}

export function openSuspension(site, input, actor, now) {
  requireShape(input, ['id', 'routeId', 'durationMs', 'reason'], '紧急暂停');
  const id = identifier(input.id, '暂停标识');
  const routeId = identifier(input.routeId, '规则标识');
  const duration = boundedInteger(input.durationMs, 1, MAX_SUSPENSION, '暂停时长');
  const reason = labelText(input.reason, '暂停原因');
  if (site.suspensions.has(id)) conflict('SUSPENSION_EXISTS', '暂停标识已经使用');
  const policy = policyAt(site, now);
  const route = policy?.routes.find(candidate => candidate.id === routeId);
  if (!route) missing('当前版本的规则不存在');
  if (suspensionAt(site, route.host, now)) conflict('ALREADY_SUSPENDED', '服务已暂停');
  return {
    id, routeId, host: route.host, policyId: policy.id, reason, actor: actor.id,
    startsAt: now, endsAt: now + duration, cancelledAt: null, cancelledBy: null
  };
}

export function cancelSuspension(site, id, input, actor, now) {
  requireShape(input, ['reason'], '提前解除');
  const reason = labelText(input.reason, '解除原因');
  const entry = getSuspension(site, id);
  if (entry.cancelledAt !== null || entry.endsAt <= now) {
    conflict('SUSPENSION_ENDED', '暂停已经结束');
  }
  return { id, cancelledAt: now, cancelledBy: actor.id, cancellationReason: reason };
}
