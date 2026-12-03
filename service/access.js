import { createHash, timingSafeEqual } from 'node:crypto';
import { BusinessError, choice, distinct, forbidden, identifier, invalid, labelText,
  list, missing, requireShape, scopeKey } from './values.js';

const ALL_ROLES = ['operator', 'network-review', 'privacy-review', 'responder', 'observer', 'gateway'];
const TOKEN = /^[a-zA-Z0-9._~-]{24,160}$/;

function tokenHash(value) {
  return createHash('sha256').update(value).digest();
}

function normalizeSites(input) {
  const sites = distinct(list(input, 1, 80, '校区', raw => {
    requireShape(raw, ['id', 'name'], '校区');
    return { id: identifier(raw.id, '校区标识'), name: labelText(raw.name, '校区名称') };
  }), '校区', site => site.id);
  return new Map(sites.map(site => [site.id, { ...site, gateways: [] }]));
}

function normalizePrincipal(raw, sites, environment) {
  requireShape(raw, ['id', 'role', 'sites', 'tokenEnv'], '访问主体', ['gatewayId']);
  const id = identifier(raw.id, '主体标识');
  const role = choice(raw.role, ALL_ROLES, '主体职责');
  const allowedSites = distinct(list(raw.sites, 1, sites.size, '主体校区范围', value => {
    const siteId = identifier(value, '校区标识');
    if (!sites.has(siteId)) invalid('主体引用未知校区');
    return siteId;
  }), '主体校区范围');
  let gatewayId = null;
  if (role === 'gateway') {
    if (allowedSites.length !== 1) invalid('网关主体只可访问一个校区');
    gatewayId = identifier(raw.gatewayId, '网关标识');
  } else if (Object.hasOwn(raw, 'gatewayId')) {
    invalid('只有网关主体可以绑定网关');
  }
  if (typeof raw.tokenEnv !== 'string' || !/^CAMPUS_TOKEN_[A-Z][A-Z0-9_]{0,58}$/.test(raw.tokenEnv)) {
    invalid('主体令牌环境变量名无效');
  }
  const token = environment[raw.tokenEnv];
  if (typeof token !== 'string' || !TOKEN.test(token)) {
    invalid('缺少有效令牌环境变量 ' + raw.tokenEnv);
  }
  return { id, role, sites: allowedSites, gatewayId, digest: tokenHash(token) };
}

export function configureAccess(input, environment) {
  requireShape(input, ['sites', 'principals'], '服务配置');
  const sites = normalizeSites(input.sites);
  const principals = distinct(list(input.principals, 1, 300, '主体',
    raw => normalizePrincipal(raw, sites, environment)), '主体', actor => actor.id);
  distinct(principals, '主体令牌', actor => actor.digest.toString('hex'));
  const bindings = new Set();
  for (const principal of principals) {
    if (principal.role !== 'gateway') continue;
    const key = scopeKey(principal.sites[0], principal.gatewayId);
    if (bindings.has(key)) invalid('同一校区网关存在多个接入主体');
    bindings.add(key);
    sites.get(principal.sites[0]).gateways.push(principal.gatewayId);
  }
  for (const site of sites.values()) site.gateways.sort();
  return { sites, principals };
}

export function authenticate(header, access) {
  const match = typeof header === 'string' && /^Bearer (\S+)$/.exec(header);
  if (!match || !TOKEN.test(match[1])) {
    throw new BusinessError(401, 'UNAUTHENTICATED', '需要有效访问令牌');
  }
  const digest = tokenHash(match[1]);
  let principal;
  for (const candidate of access.principals) {
    if (timingSafeEqual(candidate.digest, digest)) principal = candidate;
  }
  if (!principal) throw new BusinessError(401, 'UNAUTHENTICATED', '需要有效访问令牌');
  return principal;
}

export function authorize(access, actor, siteId, roles) {
  const site = access.sites.get(siteId);
  if (!site || !actor.sites.includes(siteId)) missing('校区不存在或不在访问范围内');
  if (!roles.includes(actor.role)) forbidden('当前职责无权限进行此操作');
  return site;
}
