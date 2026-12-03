import { MAX_RECORD_AGE, REORDER_WINDOW } from './contract.js';
import { boundedInteger, conflict, epoch, identifier, invalid, missing,
  requireShape } from '../service/values.js';

const MAX_SPAN = 4096;
const MAX_PERIOD = 24 * 60 * 60 * 1000;

function timeIn(checkpoint, observedAt) {
  return observedAt >= checkpoint.from && observedAt < checkpoint.until;
}

function sequenceBounds(raw) {
  const fromSequence = boundedInteger(raw.fromSequence, 1, Number.MAX_SAFE_INTEGER, '起始序号');
  const throughSequence = boundedInteger(raw.throughSequence, fromSequence,
    Number.MAX_SAFE_INTEGER, '终止序号');
  if (throughSequence - fromSequence >= MAX_SPAN) invalid('申报区间含有过多序号');
  return { fromSequence, throughSequence };
}

function timeBounds(raw, now) {
  const from = epoch(raw.from, '申报起点');
  const until = epoch(raw.until, '申报终点');
  if (from >= until || until > now || until - from > MAX_PERIOD) {
    invalid('申报时间区间无效，必须已经结束且最多一天');
  }
  return { from, until };
}

function rangePosition(checkpoints, sequence) {
  let start = 0;
  let end = checkpoints.length;
  while (start < end) {
    const middle = Math.floor((start + end) / 2);
    if (checkpoints[middle].throughSequence < sequence) start = middle + 1;
    else end = middle;
  }
  return start;
}

function sequenceAt(stream, sequence) {
  const id = stream?.sequences.get(sequence);
  return id && stream.records.get(id);
}

export function enforceCheckpoint(stream, record) {
  const checkpoints = stream?.checkpoints ?? [];
  const range = checkpoints[rangePosition(checkpoints, record.sequence)];
  if (range && range.fromSequence <= record.sequence && !timeIn(range, record.observedAt)) {
    conflict('CHECKPOINT_TIME_CONFLICT', '观测时间与已申报区间不一致', { checkpointId: range.id });
  }
}

export function declareCheckpoint(site, gatewayId, input, now) {
  requireShape(input, ['id', 'fromSequence', 'throughSequence', 'from', 'until'], '网关区间申报');
  const id = identifier(input.id, '申报标识');
  const stream = site.streams.get(gatewayId);
  const checkpoint = {
    id, gatewayId, ...sequenceBounds(input), ...timeBounds(input, now), declaredAt: now
  };
  const existing = stream?.checkpointIds.get(id);
  if (existing) {
    const { declaredAt, ...original } = existing;
    const { declaredAt: attempt, ...candidate } = checkpoint;
    if (JSON.stringify(original) !== JSON.stringify(candidate)) {
      conflict('CHECKPOINT_ID_REUSED', '区间申报标识指向不同内容');
    }
    return { checkpoint: existing, replay: true };
  }
  const prior = stream?.checkpoints.at(-1);
  if (prior && (checkpoint.fromSequence !== prior.throughSequence + 1 || checkpoint.from < prior.until)) {
    conflict('CHECKPOINT_ORDER', '序号须接续前次申报，时间区间不得相交', {
      previousId: prior.id, nextSequence: prior.throughSequence + 1, earliestFrom: prior.until
    });
  }
  const highest = stream?.highest ?? 0;
  if (checkpoint.throughSequence - highest > REORDER_WINDOW) {
    conflict('CHECKPOINT_TOO_FAR_AHEAD', '申报序号超出可接收窗口', { highest });
  }
  for (let number = checkpoint.fromSequence; number <= checkpoint.throughSequence; number += 1) {
    const entry = sequenceAt(stream, number);
    if (entry && !timeIn(checkpoint, entry.record.observedAt)) {
      conflict('CHECKPOINT_TIME_CONFLICT', '申报区间与已入库观测时间不一致', {
        sequence: number, evidenceId: entry.record.id
      });
    }
  }
  return { checkpoint, replay: false };
}

function gapGroups(checkpoint, stream, now) {
  const missingGroups = [];
  const highest = stream.highest;
  let tail;
  let received = 0;
  for (let number = checkpoint.fromSequence; number <= checkpoint.throughSequence; number += 1) {
    if (stream.sequences.has(number)) {
      received += 1;
      tail = null;
    } else {
      const canBackfill = highest - number < REORDER_WINDOW && now - checkpoint.until < MAX_RECORD_AGE;
      if (tail && tail.backfillable === canBackfill) tail.throughSequence = number;
      else {
        tail = { fromSequence: number, throughSequence: number, backfillable: canBackfill };
        missingGroups.push(tail);
      }
    }
  }
  return { received, missingGroups };
}

function gapTotals(groups) {
  const result = { recoverable: 0, outsideWindow: 0 };
  for (const group of groups) {
    const size = group.throughSequence - group.fromSequence + 1;
    if (group.backfillable) result.recoverable += size;
    else result.outsideWindow += size;
  }
  return result;
}

function checkpointSummary(stream, checkpoint, now) {
  const { received, missingGroups } = gapGroups(checkpoint, stream, now);
  const { recoverable, outsideWindow } = gapTotals(missingGroups);
  return {
    ...checkpoint, received, missingGroups, recoverable, outsideWindow,
    status: outsideWindow > 0 ? 'unrecoverable' : recoverable > 0 ? 'incomplete' : 'complete'
  };
}

export function oneCheckpoint(site, gatewayId, id, now) {
  const stream = site.streams.get(gatewayId);
  const checkpoint = stream?.checkpointIds.get(id);
  if (!checkpoint) missing('网关区间申报不存在');
  return checkpointSummary(stream, checkpoint, now);
}

export function checkpointPage(site, gatewayId, after, limit, now) {
  const stream = site.streams.get(gatewayId);
  if (!stream) return { items: [], next: null };
  const checkpoints = stream.checkpoints;
  const index = after === 0 ? 0 : rangePosition(checkpoints, after + 1);
  const items = checkpoints.slice(index, index + limit).map(item => checkpointSummary(stream, item, now));
  return { items, next: index + limit < checkpoints.length ? items.at(-1).throughSequence : null };
}

function overlappingCheckpoints(stream, from, until) {
  if (!stream) return [];
  const checkpoints = stream.checkpoints;
  let start = 0;
  let end = checkpoints.length;
  while (start < end) {
    const middle = Math.floor((start + end) / 2);
    if (checkpoints[middle].until <= from) start = middle + 1;
    else end = middle;
  }
  const overlaps = [];
  for (let position = start; position < checkpoints.length; position += 1) {
    const checkpoint = checkpoints[position];
    if (checkpoint.from >= until) break;
    overlaps.push(checkpoint);
  }
  return overlaps;
}

export function gatewayCoverage(stream, requestedFrom, requestedUntil, now) {
  const spans = overlappingCheckpoints(stream, requestedFrom, requestedUntil);
  let next = requestedFrom;
  const result = { completeMs: 0, incompleteMs: 0, unrecoverableMs: 0,
    undeclaredMs: 0, declarations: 0 };
  for (const span of spans) {
    const from = Math.max(span.from, requestedFrom);
    const until = Math.min(span.until, requestedUntil);
    const summary = checkpointSummary(stream, span, now);
    result.undeclaredMs += from - next;
    if (summary.status === 'complete') result.completeMs += until - from;
    else if (summary.status === 'incomplete') result.incompleteMs += until - from;
    else result.unrecoverableMs += until - from;
    result.declarations += 1;
    next = until;
  }
  result.undeclaredMs += requestedUntil - next;
  return result;
}
