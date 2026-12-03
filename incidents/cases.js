import { boundedInteger, choice, conflict, labelText, missing, requireShape,
  scopeKey, invalid } from '../service/values.js';

import { checkResolution } from './remediation.js';

export const CASE_STATES = Object.freeze(['open', 'acknowledged', 'resolved']);
const HIGH = new Set(['suspended', 'peer_unverified', 'pin_mismatch', 'address_outside_scope',
  'alias_outside_scope', 'certificate_name_mismatch']);

export function caseGroup(decision) {
  return scopeKey(decision.policyId, decision.cohort, decision.host, decision.reason);
}

function occurrence(decision) {
  return {
    gatewayId: decision.gatewayId,
    evidenceId: decision.evidenceId,
    observedAt: decision.observedAt,
    decidedAt: decision.decidedAt
  };
}

export function caseEvents(site, decisions, nextRevision) {
  const events = [];
  const working = new Map();
  for (const decision of decisions) {
    if (decision.status !== 'denied' && decision.status !== 'indeterminate') continue;
    const group = caseGroup(decision);
    const previous = working.get(group) ?? site.cases.get(site.caseGroups.get(group));
    const fact = occurrence(decision);
    const current = previous ? {
      ...previous,
      version: previous.version + 1,
      occurrences: previous.occurrences + 1,
      last: fact,
      episodeGateways: previous.status === 'resolved' ? [fact.gatewayId]
        : [...new Set([...previous.episodeGateways, fact.gatewayId])].sort(),
      status: previous.status === 'resolved' ? 'open' : previous.status,
      reopenCount: previous.reopenCount + (previous.status === 'resolved' ? 1 : 0)
    } : {
      id: 'case-' + nextRevision + '-' + (events.length + 1),
      group,
      policyId: decision.policyId,
      cohort: decision.cohort,
      host: decision.host,
      reason: decision.reason,
      severity: HIGH.has(decision.reason) ? 'high' : 'standard',
      version: 1,
      occurrences: 1,
      reopenCount: 0,
      status: 'open',
      episodeGateways: [fact.gatewayId],
      first: fact,
      last: fact,
      lastAction: null
    };
    working.set(group, current);
    events.push({
      type: 'case.recorded',
      data: { current, fact, reopened: previous?.status === 'resolved' }
    });
  }
  return events;
}

export function getCase(site, caseId) {
  const current = site.cases.get(caseId);
  if (!current) missing('告警案件不存在');
  return current;
}

export function changeCase(site, caseId, raw, actor, now) {
  requireShape(raw, ['action', 'version', 'note'], '值班处置', ['proof']);
  const current = getCase(site, caseId);
  const version = boundedInteger(raw.version, 1, Number.MAX_SAFE_INTEGER, '案件版本');
  const action = choice(raw.action, ['acknowledge', 'resolve'], '处置方式');
  const note = labelText(raw.note, '处置说明');
  if (version !== current.version) {
    conflict('STALE_CASE', '案件已有新证据或处置', { currentVersion: current.version });
  }
  const allowed = action === 'acknowledge' ? current.status === 'open' : current.status === 'acknowledged';
  if (!allowed) conflict('CASE_ACTION_INVALID', '当前案件状态不允许此处置', { status: current.status });
  let proof = [];
  if (action === 'resolve') {
    const result = checkResolution(site, current, raw.proof, now);
    if (!result.accepted) {
      conflict('REMEDIATION_UNPROVEN', '尚未证实受影响网关已恢复合规', {
        missingGateways: result.missingGateways, failures: result.failures,
        policyId: result.policyId, suspendedBy: result.suspendedBy
      });
    }
    proof = result.evidence;
  } else if (Object.hasOwn(raw, 'proof')) {
    invalid('确认接手时不能提交结案证据');
  }
  const lastAction = { action, note, actor: actor.id, at: now, proof };
  return {
    type: 'case.action',
    data: {
      current: { ...current, version: version + 1,
        status: action === 'acknowledge' ? 'acknowledged' : 'resolved', lastAction },
      action: lastAction
    }
  };
}

export function caseHistory(site, caseId) {
  getCase(site, caseId);
  return site.caseHistory.get(caseId);
}
