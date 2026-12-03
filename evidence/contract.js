import { boundedInteger, choice, distinct, epoch, identifier, invalid, list,
  requireShape } from '../service/values.js';
import { COHORTS } from '../policy/contract.js';
import { address, digestName, dnsName, sanName } from './network.js';

export const MAX_RECORD_AGE = 24 * 60 * 60 * 1000;
export const SETTLEMENT_WINDOW = 30 * 1000;
export const REORDER_WINDOW = 1024;
export const MAX_PENDING_PER_GATEWAY = 512;
export const MAX_PENDING_PER_DNS = 64;

const COMMON = ['id', 'kind', 'sequence', 'observedAt', 'cohort'];
const DNS_FIELDS = ['name', 'aliases', 'addresses', 'ttl'];
const TLS_FIELDS = ['dnsId', 'requestedHost', 'peerAddress', 'sni', 'san', 'fingerprint',
  'notBefore', 'notAfter', 'peerVerified', 'protocol'];
const OBSERVED_PROTOCOLS = ['SSLv3', 'TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3', 'unknown'];

function ttl(value) {
  return boundedInteger(value, 0, 86400, 'DNS TTL');
}

function dnsRecord(raw) {
  const name = dnsName(raw.name);
  const aliases = distinct(list(raw.aliases, 0, 12, 'DNS 别名链', hop => {
    requireShape(hop, ['name', 'ttl'], 'DNS 跳转');
    return { name: dnsName(hop.name), ttl: ttl(hop.ttl) };
  }), 'DNS 别名链', hop => hop.name);
  if (aliases.some(hop => hop.name === name)) invalid('DNS 别名链形成循环');
  const addresses = distinct(list(raw.addresses, 1, 32, 'DNS 应答地址', address),
    'DNS 应答地址').sort();
  return { name, aliases, addresses, ttl: ttl(raw.ttl) };
}

function tlsRecord(raw, id) {
  const dnsId = identifier(raw.dnsId, 'DNS 证据标识');
  if (dnsId === id) invalid('TLS 不能引用自身');
  const requestedHost = dnsName(raw.requestedHost, '请求域名');
  const sni = raw.sni === null ? null : dnsName(raw.sni, '服务名称标识');
  const san = distinct(list(raw.san, 0, 32, '证书名称', sanName), '证书名称').sort();
  const notBefore = epoch(raw.notBefore, '证书起点');
  const notAfter = epoch(raw.notAfter, '证书终点');
  if (notBefore >= notAfter) invalid('证书有效区间无效');
  if (typeof raw.peerVerified !== 'boolean') invalid('证书链验证结果格式无效');
  return {
    dnsId,
    requestedHost,
    peerAddress: address(raw.peerAddress),
    sni,
    san,
    fingerprint: digestName(raw.fingerprint),
    notBefore,
    notAfter,
    peerVerified: raw.peerVerified,
    protocol: choice(raw.protocol, OBSERVED_PROTOCOLS, '观测 TLS 版本')
  };
}

export function normalizeEvidence(raw) {
  const kind = choice(raw?.kind, ['dns', 'tls'], '证据类型');
  requireShape(raw, [...COMMON, ...(kind === 'dns' ? DNS_FIELDS : TLS_FIELDS)], '网关证据');
  const id = identifier(raw.id, '证据标识');
  const common = {
    kind,
    id,
    sequence: boundedInteger(raw.sequence, 1, Number.MAX_SAFE_INTEGER, '网关序号'),
    observedAt: epoch(raw.observedAt, '观测时间'),
    cohort: choice(raw.cohort, COHORTS, '学段')
  };
  return { ...common, ...(kind === 'dns' ? dnsRecord(raw) : tlsRecord(raw, id)) };
}

export function validateFreshness(record, now) {
  if (record.observedAt > now || now - record.observedAt > MAX_RECORD_AGE) {
    invalid('观测时间必须在收件时间之前的 24 小时内');
  }
}
