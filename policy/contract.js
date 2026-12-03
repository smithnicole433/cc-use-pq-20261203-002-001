import { boundedInteger, choice, distinct, identifier, invalid, labelText, list,
  requireShape, scopeKey } from '../service/values.js';
import { addressRange, digestName, dnsName } from '../evidence/network.js';

export const COHORTS = Object.freeze(['primary', 'middle', 'secondary']);
export const PROTOCOLS = Object.freeze(['TLSv1.2', 'TLSv1.3']);
export const REVIEW_ROLES = Object.freeze(['network-review', 'privacy-review']);

function routeFrom(raw) {
  requireShape(raw, ['id', 'host', 'cohorts', 'aliasSuffixes', 'ranges', 'maxAgeSeconds',
    'minProtocol', 'pins'], '出站规则');
  const cohorts = distinct(list(raw.cohorts, 1, COHORTS.length, '学段',
    value => choice(value, COHORTS, '学段')), '规则学段').sort();
  const aliasSuffixes = distinct(list(raw.aliasSuffixes, 0, 16, '别名范围',
    value => dnsName(value, '别名范围')), '别名范围').sort();
  const ranges = distinct(list(raw.ranges, 1, 24, '地址范围', addressRange), '地址范围').sort();
  const pins = distinct(list(raw.pins, 0, 12, '证书指纹', digestName), '证书指纹').sort();
  return {
    id: identifier(raw.id, '规则标识'),
    host: dnsName(raw.host, '服务域名'),
    cohorts,
    aliasSuffixes,
    ranges,
    maxAgeSeconds: boundedInteger(raw.maxAgeSeconds, 1, 3600, 'DNS 最长证据年龄'),
    minProtocol: choice(raw.minProtocol, PROTOCOLS, '最低 TLS 版本'),
    pins
  };
}

export function normalizeDraft(input) {
  requireShape(input, ['id', 'base', 'description', 'routes'], '策略草稿');
  const routes = distinct(list(input.routes, 0, 100, '策略规则', routeFrom), '规则标识',
    route => route.id);
  const selected = new Set();
  for (const route of routes) {
    for (const cohort of route.cohorts) {
      const key = scopeKey(cohort, route.host);
      if (selected.has(key)) invalid('同一域名和学段存在多条规则');
      selected.add(key);
    }
  }
  return {
    id: identifier(input.id, '策略版本标识'),
    base: input.base === null ? null : identifier(input.base, '基线版本标识'),
    description: labelText(input.description, '版本说明'),
    routes: routes.sort((a, b) => a.id.localeCompare(b.id))
  };
}

export function diffRoutes(base, next) {
  const prior = new Map((base?.routes ?? []).map(route => [route.id, route]));
  const added = [];
  const changed = [];
  const removed = [];
  for (const route of next.routes) {
    const existing = prior.get(route.id);
    if (!existing) added.push(route.id);
    else if (JSON.stringify(existing) !== JSON.stringify(route)) changed.push(route.id);
    prior.delete(route.id);
  }
  for (const id of prior.keys()) removed.push(id);
  return { added, changed, removed };
}

export function selectRoute(policy, cohort, host) {
  return policy?.routes.find(route => route.host === host && route.cohorts.includes(cohort));
}
