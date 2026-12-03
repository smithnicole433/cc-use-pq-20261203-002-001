import { policyAt, suspensionAt } from '../policy/releases.js';
import { distinct, identifier, invalid, list, requireShape, scopeKey } from '../service/values.js';

const PROOF_LIMIT = 300;

function normalizeReference(raw) {
  requireShape(raw, ['gatewayId', 'evidenceId'], '复核证据');
  return {
    gatewayId: identifier(raw.gatewayId, '网关标识'),
    evidenceId: identifier(raw.evidenceId, '连接证据标识')
  };
}

export function proofReferences(raw) {
  return distinct(list(raw, 0, PROOF_LIMIT, '复核证据', normalizeReference),
    '复核网关', item => item.gatewayId);
}

function eligibleDecision(value, current, policyId) {
  if (!value) return 'evidence_missing';
  if (value.status !== 'allowed') return 'connection_not_allowed';
  if (value.host !== current.host || value.cohort !== current.cohort) return 'scope_mismatch';
  if (value.policyId !== policyId) return 'policy_changed';
  if (value.observedAt <= Math.max(current.last.decidedAt, current.lastAction?.at ?? 0)) {
    return 'recheck_too_early';
  }
  return null;
}

function proofSummary(value) {
  return { gatewayId: value.gatewayId, evidenceId: value.evidenceId,
    policyId: value.policyId, observedAt: value.observedAt, routeId: value.routeId };
}

// 试行期间产生的案件归属于试行策略版本；其合规复查应按同一规则组判定。
// 常规已激活版本的案件仍沿用“当前生效策略”的既有语义。
function casePolicy(site, current, now) {
  const active = policyAt(site, now);
  const trialBacked = [...site.trials.values()].some(trial => trial.policyId === current.policyId);
  if (trialBacked && site.policies.has(current.policyId)) {
    return site.policies.get(current.policyId);
  }
  return active;
}

export function remediationStatus(site, current, now) {
  const policy = casePolicy(site, current, now);
  const hold = suspensionAt(site, current.host, now);
  const required = current.severity === 'high' ? current.episodeGateways : [];
  const best = new Map();
  if (policy && !hold && current.status === 'acknowledged' && required.length > 0) {
    const scoped = new Set(required);
    for (const decision of site.decisions.values()) {
      if (!scoped.has(decision.gatewayId) || eligibleDecision(decision, current, policy.id)) continue;
      const previous = best.get(decision.gatewayId);
      if (!previous || decision.observedAt > previous.observedAt ||
          (decision.observedAt === previous.observedAt && decision.evidenceId < previous.evidenceId)) {
        best.set(decision.gatewayId, decision);
      }
    }
  }
  return {
    caseId: current.id,
    version: current.version,
    policyId: policy?.id ?? null,
    suspendedBy: hold?.id ?? null,
    status: current.status,
    required,
    candidates: required.filter(gateway => best.has(gateway)).map(gateway => proofSummary(best.get(gateway))),
    missing: required.filter(gateway => !best.has(gateway))
  };
}

export function checkResolution(site, current, raw, now) {
  const references = proofReferences(raw ?? []);
  if (current.severity !== 'high') {
    if (references.length > 0) invalid('标准案件无需提交恢复证据');
    return { accepted: true, evidence: [] };
  }
  const policy = casePolicy(site, current, now);
  const hold = suspensionAt(site, current.host, now);
  const present = new Set();
  const failures = [];
  const evidence = [];
  for (const ref of references) {
    present.add(ref.gatewayId);
    if (!current.episodeGateways.includes(ref.gatewayId)) {
      failures.push({ ...ref, cause: 'gateway_not_affected' });
      continue;
    }
    const decision = site.decisions.get(scopeKey(ref.gatewayId, ref.evidenceId));
    const cause = eligibleDecision(decision, current, policy?.id ?? null);
    if (cause) failures.push({ ...ref, cause });
    else evidence.push(proofSummary(decision));
  }
  const missingGateways = current.episodeGateways.filter(gatewayId => !present.has(gatewayId));
  return {
    accepted: Boolean(policy) && !hold && missingGateways.length === 0 && failures.length === 0,
    evidence,
    missingGateways,
    failures,
    policyId: policy?.id ?? null,
    suspendedBy: hold?.id ?? null
  };
}
