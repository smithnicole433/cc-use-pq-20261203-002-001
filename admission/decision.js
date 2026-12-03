import { PROTOCOLS, selectRoute } from '../policy/contract.js';
import { suspensionAt } from '../policy/releases.js';
import { resolveRuleAssignment } from '../policy/trial.js';
import { inAddressRange, matchesSan, withinDns } from '../evidence/network.js';
import { SETTLEMENT_WINDOW } from '../evidence/contract.js';

export const DECISION_REASONS = Object.freeze({
  allowed: '符合事件时点策略',
  no_policy: '事件时点没有已发布策略',
  unlisted_host: '当前学段未获准访问该域名',
  suspended: '服务处于紧急暂停区间',
  awaiting_dns: '等待网关补齐 DNS 证据',
  dns_missing: '等候期结束时仍未收到 DNS 证据',
  dns_context: 'DNS 证据与学段、域名或记录类型不一致',
  dns_from_future: 'DNS 观测时间晚于连接',
  dns_expired: '连接发生时 DNS 证据已过期',
  alias_outside_scope: 'DNS 别名超出审批范围',
  dns_address_mismatch: '连接对端地址未出现在 DNS 应答中',
  address_outside_scope: '连接对端地址超出审批网段',
  sni_mismatch: 'TLS SNI 与请求域名不一致',
  tls_too_old: 'TLS 版本低于策略要求或无可靠版本',
  peer_unverified: '网关未确认对端信任链',
  certificate_expired: '连接不在证书有效区间内',
  certificate_name_mismatch: '证书未覆盖请求域名',
  pin_mismatch: '证书指纹与当前策略不符'
});

function checkDns(dns, tls, route) {
  if (dns.kind !== 'dns' || dns.name !== tls.requestedHost || dns.cohort !== tls.cohort) {
    return 'dns_context';
  }
  if (dns.observedAt > tls.observedAt) return 'dns_from_future';
  const seconds = Math.min(dns.ttl, route.maxAgeSeconds, ...dns.aliases.map(hop => hop.ttl));
  if (tls.observedAt - dns.observedAt >= seconds * 1000) return 'dns_expired';
  if (dns.aliases.some(hop => !route.aliasSuffixes.some(suffix => withinDns(hop.name, suffix)))) {
    return 'alias_outside_scope';
  }
  if (!dns.addresses.includes(tls.peerAddress)) return 'dns_address_mismatch';
  return null;
}

function checkPeer(tls, route) {
  if (!route.ranges.some(range => inAddressRange(tls.peerAddress, range))) {
    return 'address_outside_scope';
  }
  if (tls.sni !== tls.requestedHost) return 'sni_mismatch';
  if (PROTOCOLS.indexOf(tls.protocol) < PROTOCOLS.indexOf(route.minProtocol)) {
    return 'tls_too_old';
  }
  if (!tls.peerVerified) return 'peer_unverified';
  if (!(tls.notBefore <= tls.observedAt && tls.observedAt < tls.notAfter)) {
    return 'certificate_expired';
  }
  if (!tls.san.some(san => matchesSan(tls.requestedHost, san))) return 'certificate_name_mismatch';
  if (route.pins.length > 0 && !route.pins.includes(tls.fingerprint)) return 'pin_mismatch';
  return null;
}

export function evaluateConnection(policy, hold, gatewayId, tlsEntry, linkedDns, now, assignment) {
  const tls = tlsEntry.record;
  const route = selectRoute(policy, tls.cohort, tls.requestedHost);
  const deadline = tlsEntry.receivedAt + SETTLEMENT_WINDOW;
  const summary = {
    gatewayId, evidenceId: tls.id, dnsId: tls.dnsId, cohort: tls.cohort,
    observedAt: tls.observedAt, host: tls.requestedHost,
    policyId: policy?.id ?? null, routeId: route?.id ?? null,
    suspensionId: route ? hold?.id ?? null : null, deadline,
    ruleRegime: assignment?.regime ?? 'regular',
    trialId: assignment?.trialId ?? null,
    grantId: assignment?.grantId ?? null,
    arm: assignment?.arm ?? 'unspecified'
  };
  const result = (status, reason) => ({
    ...summary,
    status,
    reason,
    explanation: DECISION_REASONS[reason],
    decidedAt: status === 'pending' ? null : now
  });
  if (!policy) return result('denied', 'no_policy');
  if (!route) return result('denied', 'unlisted_host');
  if (hold) return result('denied', 'suspended');
  const peerReason = checkPeer(tls, route);
  if (peerReason) return result('denied', peerReason);
  if (!linkedDns || linkedDns.receivedAt >= deadline) {
    return now >= deadline ? result('indeterminate', 'dns_missing') : result('pending', 'awaiting_dns');
  }
  const dnsReason = checkDns(linkedDns.record, tls, route);
  return dnsReason ? result('denied', dnsReason) : result('allowed', 'allowed');
}

export function resolveConnection(site, gatewayId, tlsEntry, linkedDns, now) {
  const tls = tlsEntry.record;
  // 规则组按连接发生时点解析：试行/扩大授予只对其时点之后的连接生效，
  // 晚到的 DNS/TLS 补证仍按发生时所在组的规则完成判定。
  const assignment = resolveRuleAssignment(site, gatewayId, tls.cohort,
    tls.requestedHost, tls.observedAt);
  const hold = suspensionAt(site, tls.requestedHost, tls.observedAt);
  return evaluateConnection(assignment.policy, hold, gatewayId, tlsEntry, linkedDns, now, assignment);
}
