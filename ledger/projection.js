import { appendTo, scopeKey } from '../service/values.js';

export function newProjection() {
  return { sites: new Map(), revision: 0, time: 0 };
}

export function newSite() {
  return {
    policies: new Map(),
    releases: [],
    assessments: new Map(),
    suspensions: new Map(),
    suspensionsByHost: new Map(),
    streams: new Map(),
    decisions: new Map(),
    pending: new Map(),
    cases: new Map(),
    caseGroups: new Map(),
    caseHistory: new Map(),
    exports: new Map(),
    trials: new Map(),
    trialReviews: new Map(),
    expansions: new Map(),
    audit: []
  };
}

function streamFor(site, gatewayId) {
  let stream = site.streams.get(gatewayId);
  if (!stream) {
    stream = { highest: 0, records: new Map(), sequences: new Map(), waiting: new Map(), batches: new Map(), pendingCount: 0,
      checkpoints: [], checkpointIds: new Map() };
    site.streams.set(gatewayId, stream);
  }
  return stream;
}

function applyEvidence(site, entry) {
  const stream = streamFor(site, entry.gatewayId);
  const record = entry.record;
  stream.records.set(record.id, entry);
  stream.sequences.set(record.sequence, record.id);
  stream.highest = Math.max(stream.highest, record.sequence);
}

function applyDecision(site, value) {
  const key = scopeKey(value.gatewayId, value.evidenceId);
  const before = site.decisions.get(key);
  const stream = site.streams.get(value.gatewayId);
  if (before && before.status !== 'pending') throw new Error('终态连接证据出现再次判定');
  site.decisions.set(key, value);
  if (value.status === 'pending') {
    if (before) throw new Error('待核连接证据重复登记');
    site.pending.set(key, value);
    let waiting = stream.waiting.get(value.dnsId);
    if (!waiting) {
      waiting = new Set();
      stream.waiting.set(value.dnsId, waiting);
    }
    waiting.add(value.evidenceId);
    stream.pendingCount += 1;
  } else if (before) {
    const waiting = stream.waiting.get(value.dnsId);
    waiting.delete(value.evidenceId);
    if (waiting.size === 0) stream.waiting.delete(value.dnsId);
    site.pending.delete(key);
    stream.pendingCount -= 1;
  }
}

function applyCase(site, event) {
  const { current, fact, action, reopened } = event.data;
  site.cases.set(current.id, current);
  site.caseGroups.set(current.group, current.id);
  const entry = fact
    ? { version: current.version, type: 'observation', ...fact, reopened }
    : { version: current.version, type: 'disposition', ...action };
  appendTo(site.caseHistory, current.id, entry);
}

function applyEvent(site, event) {
  const data = event.data;
  switch (event.type) {
    case 'policy.drafted':
      site.policies.set(data.id, data);
      break;
    case 'policy.assessed': {
      const policy = site.policies.get(data.policyId);
      policy.assessmentId = data.id;
      policy.approvals = {};
      site.assessments.set(data.id, data);
      break;
    }
    case 'policy.approved':
      site.policies.get(data.id).approvals[data.role] = {
        actor: data.actor, comment: data.comment, assessmentId: data.assessmentId, at: data.at
      };
      break;
    case 'policy.activated':
      Object.assign(site.policies.get(data.id), {
        activatedAt: data.activatedAt,
        activatedBy: data.actor
      });
      site.releases.push(data);
      break;
    case 'suspension.opened':
      site.suspensions.set(data.id, data);
      appendTo(site.suspensionsByHost, data.host, data);
      break;
    case 'suspension.cancelled':
      Object.assign(site.suspensions.get(data.id), data);
      break;
    case 'evidence.checkpoint-declared': {
      const stream = streamFor(site, data.gatewayId);
      stream.checkpoints.push(data);
      stream.checkpointIds.set(data.id, data);
      break;
    }
    case 'evidence.batch-received':
      streamFor(site, data.gatewayId).batches.set(data.id, data);
      break;
    case 'evidence.received':
      applyEvidence(site, data);
      break;
    case 'decision.recorded':
      applyDecision(site, data);
      break;
    case 'custody.issued':
      site.exports.set(data.id, data);
      break;
    case 'trial.created':
    case 'trial.requirements-set':
    case 'trial.approved':
    case 'trial.started':
    case 'trial.aborted':
      site.trials.set(data.id, data);
      break;
    case 'trial-review.created':
      site.trialReviews.set(data.id, data);
      break;
    case 'expansion.requested':
    case 'expansion.approved':
    case 'expansion.applied':
      site.expansions.set(data.id, data);
      break;
    case 'case.recorded':
    case 'case.action':
      applyCase(site, event);
      break;
    default:
      throw new Error('账本中存在未知事件 ' + event.type);
  }
}

function eventSummary(event) {
  const { data } = event;
  if (event.type === 'evidence.checkpoint-declared') {
    return { type: event.type, objectId: data.id, gatewayId: data.gatewayId,
      fromSequence: data.fromSequence, throughSequence: data.throughSequence };
  }
  if (event.type === 'evidence.batch-received') {
    return { type: event.type, objectId: data.id, gatewayId: data.gatewayId, accepted: data.accepted };
  }
  if (event.type === 'evidence.received') {
    return { type: event.type, objectId: data.record.id, gatewayId: data.gatewayId };
  }
  if (event.type === 'decision.recorded') {
    return { type: event.type, objectId: data.evidenceId, gatewayId: data.gatewayId,
      status: data.status, reason: data.reason };
  }
  if (event.type === 'case.recorded' || event.type === 'case.action') {
    return { type: event.type, objectId: data.current.id, status: data.current.status };
  }
  if (event.type.startsWith('trial.')) {
    return { type: event.type, objectId: data.id, status: data.status,
      policyId: data.policyId, scope: data.scope ? scopeDigestShort(data.scope) : undefined };
  }
  if (event.type === 'trial-review.created') {
    return { type: event.type, objectId: data.id, trialId: data.trialId,
      satisfied: data.satisfied, verdict: data.verdict };
  }
  if (event.type.startsWith('expansion.')) {
    return { type: event.type, objectId: data.id, trialId: data.trialId,
      status: data.status, reviewId: data.reviewId };
  }
  return { type: event.type, objectId: data.id };
}

function scopeDigestShort(scope) {
  return scope.gateways.length + 'gw/' + scope.cohorts.join('|') + '/' + scope.hosts.length + 'host';
}

export function applyBatch(state, batch) {
  let site = state.sites.get(batch.siteId);
  if (!site) {
    site = newSite();
    state.sites.set(batch.siteId, site);
  }
  for (const event of batch.events) applyEvent(site, event);
  site.audit.push({
    revision: batch.revision,
    at: batch.time,
    actor: batch.actor,
    events: batch.events.map(eventSummary)
  });
  state.revision = batch.revision;
  state.time = batch.time;
}

export function stagedEvidence(site, gatewayId) {
  const stream = site.streams.get(gatewayId);
  const streams = new Map();
  if (stream) {
    const waiting = new Map();
    for (const [key, records] of stream.waiting) waiting.set(key, new Set(records));
    streams.set(gatewayId, {
      ...stream,
      waiting,
      records: new Map(stream.records),
      sequences: new Map(stream.sequences)
    });
  }
  return { ...site, streams, decisions: new Map(site.decisions),
    pending: new Map(site.pending) };
}

export function projectEvidence(site, entry, decisions) {
  applyEvidence(site, entry);
  for (const decision of decisions) applyDecision(site, decision);
}
