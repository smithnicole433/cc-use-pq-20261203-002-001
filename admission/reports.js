import { gatewayCoverage } from '../evidence/checkpoints.js';
import { CASE_STATES, getCase, caseHistory } from '../incidents/cases.js';
import { COHORTS } from '../policy/contract.js';
import { choice, identifier, invalid, missing, pageSize, queryNumber,
  scopeKey } from '../service/values.js';

const STATUSES = ['allowed', 'denied', 'pending', 'indeterminate'];
const REGIMES = ['trial', 'regular'];
const MAX_INTERVAL = 7 * 24 * 60 * 60 * 1000;

export function oneDecision(site, gatewayId, id) {
  const value = site.decisions.get(scopeKey(gatewayId, id));
  if (!value) missing('连接判定不存在');
  return value;
}

export function parseQuery(url, allowed) {
  const query = Object.create(null);
  const accepted = new Set(allowed);
  for (const [key, value] of url.searchParams) {
    if (!accepted.has(key) || Object.hasOwn(query, key)) invalid('查询参数无效 ' + key);
    query[key] = value;
  }
  return query;
}

export function readPage(query) {
  return {
    after: query.after === undefined ? 0 : queryNumber(query.after, '游标', Number.MAX_SAFE_INTEGER),
    limit: pageSize(query.limit)
  };
}

function byOrdinal(records, predicate, query, project = value => value) {
  const { after, limit } = readPage(query);
  const items = [];
  let offset = 0;
  let next = null;
  for (const value of records) {
    offset += 1;
    if (offset <= after || !predicate(value)) continue;
    if (items.length === limit) {
      next = offset - 1;
      break;
    }
    items.push(project(value));
  }
  return { items, next };
}

export function listDecisions(site, query, gateways) {
  const cohort = query.cohort === undefined ? null : choice(query.cohort, COHORTS, '学段');
  const status = query.status === undefined ? null : choice(query.status, STATUSES, '判定状态');
  const gateway = query.gateway === undefined ? null : identifier(query.gateway, '网关');
  const trial = query.trial === undefined ? null : identifier(query.trial, '试行标识');
  const regime = query.regime === undefined ? null : choice(query.regime, REGIMES, '规则组');
  if (gateway && !gateways.includes(gateway) && !site.streams.has(gateway)) missing('该校区没有此网关');
  return byOrdinal(site.decisions.values(), value =>
    (!cohort || value.cohort === cohort) && (!status || value.status === status) &&
    (!gateway || value.gatewayId === gateway) &&
    (!trial || value.trialId === trial) &&
    (!regime || (value.ruleRegime ?? 'regular') === regime), query);
}

function reportInterval(query) {
  const from = queryNumber(query.from, '窗口起点');
  const until = queryNumber(query.until, '窗口终点');
  if (until <= from || until - from > MAX_INTERVAL) invalid('窗口必须大于零且不超过七天');
  return { from, until };
}

function emptyGroup(gatewayId, cohort) {
  return {
    gatewayId, cohort, observed: 0, allowed: 0, denied: 0, pending: 0, indeterminate: 0,
    reasons: Object.create(null), firstObservedAt: null, lastObservedAt: null
  };
}

export function coverage(site, query, gateways, now) {
  const { from, until } = reportInterval(query);
  const groups = new Map();
  for (const gateway of gateways) {
    for (const cohort of COHORTS) {
      groups.set(scopeKey(gateway, cohort), emptyGroup(gateway, cohort));
    }
  }
  for (const value of site.decisions.values()) {
    if (value.observedAt < from || value.observedAt >= until) continue;
    // 已退役网关的历史事实仍计入其原网关，不混入当前可用网关。
    const key = scopeKey(value.gatewayId, value.cohort);
    if (!groups.has(key)) groups.set(key, emptyGroup(value.gatewayId, value.cohort));
    const group = groups.get(key);
    group.observed += 1;
    group[value.status] += 1;
    group.reasons[value.reason] = (group.reasons[value.reason] ?? 0) + 1;
    if (group.firstObservedAt === null || group.firstObservedAt > value.observedAt) {
      group.firstObservedAt = value.observedAt;
    }
    if (group.lastObservedAt === null || group.lastObservedAt < value.observedAt) {
      group.lastObservedAt = value.observedAt;
    }
  }
  return {
    from, until,
    gatewayCoverage: [...new Set([...gateways, ...site.streams.keys()])].sort().map(gatewayId => ({
      gatewayId,
      configured: gateways.includes(gatewayId),
      ...gatewayCoverage(site.streams.get(gatewayId), from, until, now)
    })),
    groups: [...groups.values()].map(group => ({
      ...group, configured: gateways.includes(group.gatewayId),
      assessment: group.observed === 0 ? 'unobserved'
        : group.pending || group.indeterminate ? 'incomplete' : 'observed'
    }))
  };
}

export function listCases(site, query) {
  const status = query.status === undefined ? null : choice(query.status, CASE_STATES, '案件状态');
  const severity = query.severity === undefined ? null : choice(query.severity, ['high', 'standard'], '严重程度');
  return byOrdinal(site.cases.values(), value =>
    (!status || value.status === status) && (!severity || value.severity === severity), query);
}

export function caseDetails(site, caseId, query) {
  return { current: getCase(site, caseId),
    history: byOrdinal(caseHistory(site, caseId), () => true, query) };
}

export function auditLog(site, query) {
  const { after, limit } = readPage(query);
  let start = 0;
  let end = site.audit.length;
  while (start < end) {
    const middle = Math.floor((start + end) / 2);
    if (site.audit[middle].revision <= after) start = middle + 1;
    else end = middle;
  }
  const items = site.audit.slice(start, start + limit);
  return { items, next: start + limit < site.audit.length ? items.at(-1).revision : null };
}
