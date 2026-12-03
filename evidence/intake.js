import { enforceCheckpoint } from './checkpoints.js';
import { isDeepStrictEqual } from 'node:util';
import { conflict, missing, scopeKey } from '../service/values.js';
import { normalizeEvidence, validateFreshness, MAX_PENDING_PER_DNS,
  MAX_PENDING_PER_GATEWAY, REORDER_WINDOW } from './contract.js';
import { resolveConnection } from '../admission/decision.js';

export function getEvidence(site, gatewayId, id) {
  const entry = site.streams.get(gatewayId)?.records.get(id);
  if (!entry) missing('证据不存在');
  return entry;
}

export function intake(site, gatewayId, input, now) {
  return intakeNormalized(site, gatewayId, normalizeEvidence(input), now);
}

export function intakeNormalized(site, gatewayId, record, now) {
  const stream = site.streams.get(gatewayId);
  const old = stream?.records.get(record.id);
  if (old) {
    if (!isDeepStrictEqual(old.record, record)) {
      conflict('EVIDENCE_ID_REUSED', '证据标识已用于其他内容');
    }
    return { replay: true, entry: old, decisions: [] };
  }
  validateFreshness(record, now);
  if (stream?.sequences.has(record.sequence)) {
    conflict('SEQUENCE_REUSED', '同一网关序号已经使用');
  }
  if (stream && stream.highest - record.sequence >= REORDER_WINDOW) {
    conflict('SEQUENCE_TOO_OLD', '证据序号已超出乱序接收范围', { highest: stream.highest });
  }
  enforceCheckpoint(stream, record);
  const entry = { gatewayId, receivedAt: now, record };
  const waiting = stream?.waiting.get(record.id);
  const decisions = [];
  for (const tlsId of waiting ?? []) {
    const tlsEntry = stream.records.get(tlsId);
    decisions.push(resolveConnection(site, gatewayId, tlsEntry, entry, now));
  }
  if (record.kind === 'tls') {
    const decision = resolveConnection(site, gatewayId, entry, stream?.records.get(record.dnsId), now);
    if (decision.status === 'pending') {
      const gatewayPending = (stream?.pendingCount ?? 0) - (waiting?.size ?? 0);
      if (gatewayPending >= MAX_PENDING_PER_GATEWAY ||
          (stream?.waiting.get(record.dnsId)?.size ?? 0) >= MAX_PENDING_PER_DNS) {
        conflict('PENDING_CAPACITY', '网关待核证据已达上限，请先补齐或结算');
      }
    }
    decisions.push(decision);
  }
  return { replay: false, entry, decisions };
}

export function settlePending(site, now, limit) {
  const due = [];
  for (const item of site.pending.values()) {
    if (item.deadline <= now) due.push(item);
  }
  due.sort((a, b) => a.deadline - b.deadline ||
    scopeKey(a.gatewayId, a.evidenceId).localeCompare(scopeKey(b.gatewayId, b.evidenceId)));
  return {
    decisions: due.slice(0, limit).map(current => {
      const stream = site.streams.get(current.gatewayId);
      return resolveConnection(site, current.gatewayId, stream.records.get(current.evidenceId),
        stream.records.get(current.dnsId), now);
    }),
    remainingDue: Math.max(0, due.length - limit)
  };
}
