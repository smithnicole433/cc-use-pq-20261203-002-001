import { createHash } from 'node:crypto';
import { normalizeEvidence } from './contract.js';
import { intakeNormalized } from './intake.js';
import { projectEvidence, stagedEvidence } from '../ledger/projection.js';
import { boundedInteger, BusinessError, conflict, distinct, identifier,
  list, missing, requireShape, scopeKey } from '../service/values.js';

const MAX_BATCH = 32;

function envelope(raw) {
  requireShape(raw, ['id', 'expectedHighest', 'records'], '网关证据批次');
  const id = identifier(raw.id, '批次标识');
  const expectedHighest = boundedInteger(raw.expectedHighest, 0, Number.MAX_SAFE_INTEGER, '批次预期网关高水位');
  const records = distinct(list(raw.records, 1, MAX_BATCH, '批次观测', normalizeEvidence),
    '批次证据标识', entry => entry.id);
  distinct(records, '批次网关序号', entry => entry.sequence);
  const digest = createHash('sha256').update(JSON.stringify({ expectedHighest, records })).digest('hex');
  return { id, expectedHighest, records, digest };
}

export function getBatch(site, gatewayId, id) {
  const item = site.streams.get(gatewayId)?.batches.get(id);
  if (!item) missing('网关批次不存在');
  return item;
}

export function streamStatus(site, gatewayId) {
  const stream = site.streams.get(gatewayId);
  if (!stream) return { gatewayId, highest: 0, stored: 0, pending: 0, batches: 0, gaps: [] };
  const start = Math.max(1, stream.highest - 1023);
  const gaps = [];
  let gap = null;
  for (let sequence = start; sequence <= stream.highest; sequence += 1) {
    if (stream.sequences.has(sequence)) {
      gap = null;
    } else if (gap) {
      gap.untilInclusive = sequence;
    } else {
      gap = { from: sequence, untilInclusive: sequence };
      gaps.push(gap);
    }
  }
  return { gatewayId, highest: stream.highest, stored: stream.records.size,
    pending: stream.pendingCount, batches: stream.batches.size, windowStart: start, gaps };
}

export function receiveBatch(site, gatewayId, raw, now) {
  const batch = envelope(raw);
  const before = site.streams.get(gatewayId);
  const existing = before?.batches.get(batch.id);
  if (existing) {
    if (existing.digest !== batch.digest) {
      conflict('BATCH_ID_REUSED', '批次标识已用于其他内容');
    }
    return { replay: true, receipt: existing, events: [], decisions: [] };
  }
  const oldHighest = before?.highest ?? 0;
  if (oldHighest !== batch.expectedHighest) {
    conflict('STREAM_ADVANCED', '网关高水位已变化', { highest: oldHighest });
  }
  const staged = stagedEvidence(site, gatewayId);
  const events = [];
  const decisions = [];
  const outcomes = [];
  for (const [position, record] of batch.records.entries()) {
    let intake;
    try {
      intake = intakeNormalized(staged, gatewayId, record, now);
    } catch (error) {
      if (!(error instanceof BusinessError)) throw error;
      error.details = { ...error.details, recordIndex: position, evidenceId: record.id };
      throw error;
    }
    outcomes.push({ id: record.id, sequence: record.sequence, replay: intake.replay });
    if (!intake.replay) {
      projectEvidence(staged, intake.entry, intake.decisions);
      events.push({ type: 'evidence.received', data: intake.entry });
      for (const decision of intake.decisions) {
        events.push({ type: 'decision.recorded', data: decision });
        if (decision.status !== 'pending') decisions.push(decision);
      }
    }
  }
  const stream = staged.streams.get(gatewayId);
  const receipt = {
    id: batch.id,
    gatewayId,
    digest: batch.digest,
    receivedAt: now,
    previousHighest: oldHighest,
    highest: stream.highest,
    accepted: outcomes.filter(value => !value.replay).length,
    settled: decisions.length,
    outcomes: outcomes.map(value => ({
      ...value, decisionStatus: staged.decisions.get(scopeKey(gatewayId, value.id))?.status ?? null
    }))
  };
  events.push({ type: 'evidence.batch-received', data: receipt });
  return { replay: false, receipt, events, decisions };
}
