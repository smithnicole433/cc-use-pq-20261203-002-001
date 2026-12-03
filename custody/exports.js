import { getEvidence } from '../evidence/intake.js';
import { oneDecision } from '../admission/reports.js';
import { getPolicy } from '../policy/releases.js';
import { REVIEW_ROLES } from '../policy/contract.js';
import { resolveRuleAssignment, ruleBasisDocument, trialPolicyDocument } from '../policy/trial.js';
import { BusinessError, conflict, identifier, labelText, missing, requireShape } from '../service/values.js';
import { seal } from './format.js';
import { verifyWitness } from './witness.js';

function historicalPolicy(site, id) {
  if (id === null) return null;
  const policy = getPolicy(site, id);
  const reviews = Object.fromEntries(REVIEW_ROLES.map(role => [role, {
    actor: policy.approvals[role].actor,
    at: policy.approvals[role].at
  }]));
  return {
    id, base: policy.base, description: policy.description, routes: policy.routes,
    activatedAt: policy.activatedAt, assessmentId: policy.assessmentId, reviews
  };
}

function historicalSuspension(site, id, asOf) {
  if (id === null) return null;
  const { host, startsAt, endsAt, cancelledAt } = site.suspensions.get(id);
  return { id, host, startsAt, endsAt, cancelledAt: cancelledAt !== null && cancelledAt <= asOf ? cancelledAt : null };
}

function dnsAvailableAtDecision(site, decision) {
  const value = site.streams.get(decision.gatewayId)?.records.get(decision.dnsId);
  return value && value.receivedAt <= decision.decidedAt && value.receivedAt < decision.deadline
    ? value : null;
}

export function buildExport(context, gatewayId, evidenceId, raw) {
  requireShape(raw, ['id', 'purpose'], '证据签发');
  const id = identifier(raw.id, '证据包标识');
  const purpose = labelText(raw.purpose, '使用用途');
  const { site, actor, revision, now, catalog, signingKey } = context;
  const known = site.exports.get(id);
  if (known) {
    if (known.gatewayId !== gatewayId || known.evidenceId !== evidenceId ||
        known.actor !== actor.id || known.purpose !== purpose) {
      conflict('EXPORT_ID_REUSED', '证据包标识已用于其他请求');
    }
    return { entry: known, replay: true };
  }
  if (!signingKey) throw new BusinessError(503, 'SIGNER_UNAVAILABLE', '服务未配置证据签发密钥');
  const decision = oneDecision(site, gatewayId, evidenceId);
  if (decision.status === 'pending') conflict('DECISION_UNSETTLED', '待定连接尚未形成可签发判定');
  const assignment = resolveRuleAssignment(site, gatewayId, decision.cohort,
    decision.host, decision.observedAt);
  const policyDocument = assignment.regime === 'trial'
    ? trialPolicyDocument(site, assignment, site.policies.get(decision.policyId))
    : historicalPolicy(site, decision.policyId);
  const document = {
    siteId: catalog.id,
    id,
    actor: actor.id,
    purpose,
    sourceRevision: revision,
    issuedAt: now,
    decision,
    tls: getEvidence(site, gatewayId, evidenceId),
    dns: dnsAvailableAtDecision(site, decision),
    policy: policyDocument,
    ruleBasis: ruleBasisDocument(assignment),
    suspension: historicalSuspension(site, decision.suspensionId, decision.decidedAt)
  };
  verifyWitness(document);
  return {
    replay: false,
    entry: { id, gatewayId, evidenceId, actor: actor.id, purpose, package: seal(document, signingKey) }
  };
}

export function fetchExport(site, id) {
  const artifact = site.exports.get(id);
  if (!artifact) missing('已签发证据包不存在');
  return artifact.package;
}
