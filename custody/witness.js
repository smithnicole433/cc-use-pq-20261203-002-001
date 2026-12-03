import { isDeepStrictEqual } from 'node:util';
import { DECISION_REASONS, evaluateConnection } from '../admission/decision.js';
import { normalizeEvidence, SETTLEMENT_WINDOW } from '../evidence/contract.js';
import { normalizeDraft, REVIEW_ROLES } from '../policy/contract.js';
import { BusinessError, choice, epoch, identifier, invalid, labelText, requireShape } from '../service/values.js';

function evidenceEntry(input, label) {
  requireShape(input, ['gatewayId', 'receivedAt', 'record'], label);
  const receivedAt = epoch(input.receivedAt, label + '收件时间');
  const record = normalizeEvidence(input.record);
  if (record.observedAt > receivedAt) invalid(label + '观测时间晚于收件时间');
  return { gatewayId: identifier(input.gatewayId, '网关'), receivedAt, record };
}

function policyWitness(raw, observedAt) {
  if (raw === null) return null;
  requireShape(raw, ['id', 'base', 'description', 'routes', 'activatedAt',
    'assessmentId', 'reviews'], '策略证据');
  const policy = normalizeDraft({ id: raw.id, base: raw.base, description: raw.description, routes: raw.routes });
  const activatedAt = epoch(raw.activatedAt, '策略生效时间');
  if (activatedAt > observedAt) invalid('策略生效晚于连接');
  const assessmentId = identifier(raw.assessmentId, '策略核对记录');
  requireShape(raw.reviews, REVIEW_ROLES, '策略审批证据');
  const reviewers = new Set();
  for (const role of REVIEW_ROLES) {
    const review = raw.reviews[role];
    requireShape(review, ['actor', 'at'], '策略审批证明');
    if (epoch(review.at, '策略审批时间') >= activatedAt) invalid('策略审批未先于生效');
    reviewers.add(identifier(review.actor, '策略审批人'));
  }
  if (reviewers.size !== REVIEW_ROLES.length) invalid('策略审批主体不独立');
  return { ...policy, activatedAt, assessmentId };
}

function suspensionWitness(raw, observedAt, host) {
  if (raw === null) return null;
  requireShape(raw, ['id', 'host', 'startsAt', 'endsAt', 'cancelledAt'], '暂停证据');
  const starts = epoch(raw.startsAt, '暂停起点');
  const end = epoch(raw.endsAt, '暂停终点');
  const cancelled = raw.cancelledAt === null ? end : epoch(raw.cancelledAt, '提前结束时间');
  if (raw.host !== host || starts > observedAt || Math.min(end, cancelled) <= observedAt) {
    invalid('暂停记录未覆盖连接时点和域名');
  }
  return { id: identifier(raw.id, '暂停标识'), host, startsAt: starts,
    endsAt: end, cancelledAt: raw.cancelledAt };
}

function verifyDecision(input) {
  requireShape(input, ['gatewayId', 'evidenceId', 'dnsId', 'cohort', 'observedAt', 'host',
    'policyId', 'routeId', 'suspensionId', 'deadline', 'status', 'reason', 'explanation', 'decidedAt',
    'ruleRegime', 'trialId', 'grantId', 'arm'], '已有判定');
  choice(input.status, ['allowed', 'denied', 'indeterminate'], '已有判定状态');
  if (!Object.hasOwn(DECISION_REASONS, input.reason)) invalid('已有判定原因无效');
  epoch(input.decidedAt, '判定时间');
  choice(input.ruleRegime, ['trial', 'regular'], '判定适用规则组');
  choice(input.arm, ['treatment', 'control', 'unspecified'], '判定试验分组');
  if (input.ruleRegime === 'trial') {
    identifier(input.trialId, '试行标识');
    identifier(input.grantId, '扩大或试行授予标识');
  } else if (input.trialId !== null || input.grantId !== null) {
    invalid('常规政策判定不应携带试行授予标识');
  }
}

function verifyRuleBasis(raw, decision) {
  if (raw === undefined || raw === null) {
    if (decision.ruleRegime !== 'regular') invalid('试行判定缺少规则组依据');
    return undefined;
  }
  requireShape(raw, ['regime', 'arm', 'trialId', 'grantId'], '规则组依据');
  choice(raw.regime, ['trial', 'regular'], '规则组');
  choice(raw.arm, ['treatment', 'control', 'unspecified'], '试验分组');
  if (raw.regime !== decision.ruleRegime || raw.arm !== decision.arm ||
      raw.trialId !== decision.trialId || raw.grantId !== decision.grantId) {
    invalid('规则组依据与判定记录不一致');
  }
  if (raw.regime === 'trial') {
    identifier(raw.trialId, '试行标识');
    identifier(raw.grantId, '授予标识');
  }
  return { regime: raw.regime, trialId: raw.trialId, grantId: raw.grantId, arm: raw.arm };
}

export function verifyWitness(document) {
  requireShape(document, ['siteId', 'id', 'actor', 'purpose', 'sourceRevision', 'issuedAt',
    'decision', 'tls', 'dns', 'policy', 'suspension'], '判定证据正文', ['ruleBasis']);
  const siteId = identifier(document.siteId, '校区');
  const id = identifier(document.id, '证据包标识');
  identifier(document.actor, '签发操作人');
  labelText(document.purpose, '证据用途');
  if (!Number.isSafeInteger(document.sourceRevision) || document.sourceRevision < 1) {
    invalid('账本取证位置无效');
  }
  const issuedAt = epoch(document.issuedAt, '签发时间');
  verifyDecision(document.decision);
  const assignment = verifyRuleBasis(document.ruleBasis, document.decision);
  const decision = document.decision;
  const tls = evidenceEntry(document.tls, 'TLS 证据');
  if (tls.record.kind !== 'tls' || tls.receivedAt > decision.decidedAt || decision.decidedAt > issuedAt) {
    invalid('连接证据、判定和签发的时间顺序无效');
  }
  const dns = document.dns === null ? undefined : evidenceEntry(document.dns, '引用证据');
  if (dns && (dns.gatewayId !== tls.gatewayId || dns.record.id !== tls.record.dnsId ||
      dns.receivedAt > decision.decidedAt || dns.receivedAt >= tls.receivedAt + SETTLEMENT_WINDOW)) {
    invalid('引用证据归属不符或在判定后才抵达');
  }
  const policy = policyWitness(document.policy, tls.record.observedAt);
  const suspension = suspensionWitness(document.suspension, tls.record.observedAt, tls.record.requestedHost);
  const computed = evaluateConnection(policy, suspension, tls.gatewayId, tls, dns, decision.decidedAt, assignment);
  if (!isDeepStrictEqual(computed, decision)) {
    throw new BusinessError(422, 'WITNESS_MISMATCH', '证据重算结果与签发内容不一致');
  }
  return { siteId, id, sourceRevision: document.sourceRevision, issuedAt,
    gatewayId: computed.gatewayId, evidenceId: computed.evidenceId,
    status: computed.status, reason: computed.reason,
    ruleRegime: computed.ruleRegime, trialId: computed.trialId, grantId: computed.grantId };
}
