import assert from 'node:assert/strict';
import test from 'node:test';
import { evaluateConnection } from '../admission/decision.js';
import { normalizeEvidence } from '../evidence/contract.js';
import { address, addressRange, dnsName, inAddressRange, matchesSan, withinDns } from '../evidence/network.js';
import { normalizeDraft } from '../policy/contract.js';
import { dns, HOST, route, tls } from './support.js';

const TIME = 1700000000000;
const GATEWAY = 'class-gateway';

function entry(input, receivedAt = TIME + 500) {
  return { gatewayId: GATEWAY, receivedAt, record: normalizeEvidence(input) };
}

function resolved(tlsChanges = {}, dnsChanges = {}, routeChanges = {}) {
  const policy = normalizeDraft({
    id: 'spring', base: null, description: '课堂协议范围', routes: [route(routeChanges)]
  });
  const connection = entry(tls('conn', 2, TIME, 'lookup', tlsChanges));
  const lookup = entry(dns('lookup', 1, TIME - 20, dnsChanges));
  return evaluateConnection(policy, undefined, GATEWAY, connection, lookup, TIME + 600);
}

test('域名和证书仅在标签边界上匹配', () => {
  assert.equal(dnsName('LESSON.AI.EXAMPLE.'), HOST);
  assert.equal(withinDns('edge.cdn.example', 'cdn.example'), true);
  assert.equal(withinDns('lookalikecdn.example', 'cdn.example'), false);
  assert.equal(matchesSan(HOST, '*.ai.example'), true);
  assert.equal(matchesSan('one.lesson.ai.example', '*.ai.example'), false);
  assert.equal(matchesSan('ai.example', '*.ai.example'), false);
  for (const name of ['example', 'a..example', '-a.example', 'a.example..', '中文.example', '192.0.2.1']) {
    assert.throws(() => dnsName(name), { code: 'INVALID_INPUT' }, name);
  }
});

test('地址支持压缩 IPv6 和完整前缀边界，区分不同协议族', () => {
  assert.equal(address('2001:0DB8:0000:0000:0000:0000:0000:0011'), '2001:db8::11');
  assert.equal(address('::ffff:192.0.2.9'), '::ffff:c000:209');
  assert.equal(addressRange('2001:DB8::/32'), '2001:db8::/32');
  assert.equal(inAddressRange('192.0.2.255', '192.0.2.0/24'), true);
  assert.equal(inAddressRange('192.0.3.0', '192.0.2.0/24'), false);
  assert.equal(inAddressRange('2001:db8:8000::', '2001:db8::/33'), false);
  assert.equal(inAddressRange('2001:db8:7fff::1', '2001:db8::/33'), true);
  assert.equal(inAddressRange('::ffff:c000:209', '192.0.2.0/24'), false);
  for (const cidr of ['192.0.2.1/24', '192.0.2.0/33', '2001:db8::1/64',
    'fe80::%en0/64', '0.0.0.0/0', '192.0.2.0/024']) {
    assert.throws(() => addressRange(cidr), { code: 'INVALID_INPUT' }, cidr);
  }
});

test('同一 DNS 链以最短 TTL 与策略年龄交集为限', () => {
  const cases = [
    [{}, { observedAt: TIME + 1 }, {}, 'dns_from_future'],
    [{}, { observedAt: TIME - 1000, aliases: [{ name: 'cdn.example', ttl: 1 }] }, {}, 'dns_expired'],
    [{}, { observedAt: TIME - 999, aliases: [{ name: 'cdn.example', ttl: 1 }] }, {}, 'allowed'],
    [{}, { observedAt: TIME - 1000 }, { maxAgeSeconds: 1 }, 'dns_expired'],
    [{}, { ttl: 0 }, {}, 'dns_expired'],
    [{}, { aliases: [{ name: 'one.cdn.example', ttl: 5 }, { name: 'bad.example', ttl: 8 }] },
      {}, 'alias_outside_scope'],
    [{}, { addresses: ['192.0.2.10'] }, {}, 'dns_address_mismatch'],
    [{}, { cohort: 'secondary' }, {}, 'dns_context'],
    [{ peerAddress: '2001:0db8::9' }, { addresses: ['2001:db8::9'] }, {}, 'allowed']
  ];
  for (const [connection, lookup, policy, reason] of cases) {
    assert.equal(resolved(connection, lookup, policy).reason, reason);
  }
});

test('先核对 TLS 安全事实，等待期间也能锁定明确拒绝的判定', () => {
  const cases = [
    [{ peerAddress: '192.0.3.9' }, 'address_outside_scope'],
    [{ sni: null }, 'sni_mismatch'],
    [{ sni: 'other.ai.example' }, 'sni_mismatch'],
    [{ protocol: 'TLSv1.1' }, 'tls_too_old'],
    [{ peerVerified: false }, 'peer_unverified'],
    [{ notAfter: TIME }, 'certificate_expired'],
    [{ notBefore: TIME + 1 }, 'certificate_expired'],
    [{ san: ['*.lesson.ai.example'] }, 'certificate_name_mismatch'],
    [{ fingerprint: 'b'.repeat(64) }, 'pin_mismatch']
  ];
  const policy = normalizeDraft({ id: 'spring', base: null, description: '课堂协议范围', routes: [route()] });
  for (const [overrides, reason] of cases) {
    const connection = entry(tls('conn', 2, TIME, 'unknown', overrides));
    const actual = evaluateConnection(policy, undefined, GATEWAY, connection, undefined, TIME + 501);
    assert.equal(actual.status, 'denied');
    assert.equal(actual.reason, reason);
    assert.equal(actual.decidedAt, TIME + 501);
  }
  const exactStart = resolved({ notBefore: TIME });
  assert.equal(exactStart.reason, 'allowed');
  assert.equal(exactStart.status, 'allowed');
});

test('拒绝含重复别名、循环及重复规则的声明，允许学段各自核对', () => {
  assert.throws(() => normalizeEvidence(dns('dup', 1, TIME, {
    aliases: [{ name: 'CDN.example.', ttl: 50 }, { name: 'cdn.example', ttl: 60 }]
  })), { code: 'INVALID_INPUT' });
  assert.throws(() => normalizeEvidence(dns('cycle', 1, TIME, {
    aliases: [{ name: HOST, ttl: 50 }]
  })), { code: 'INVALID_INPUT' });
  assert.throws(() => normalizeEvidence(tls('self', 1, TIME, 'self')), { code: 'INVALID_INPUT' });
  assert.throws(() => normalizeEvidence(tls('out-of-order', 1, TIME, 'lookup', {
    notBefore: TIME, notAfter: TIME - 1
  })), { code: 'INVALID_INPUT' });
  const draft = { id: 'draft', base: null, description: '课内访问范围' };
  assert.throws(() => normalizeDraft({ ...draft, routes: [route(), route({ id: 'same-host' })] }),
    { code: 'INVALID_INPUT' });
  const alternate = route({ id: 'primary-rule', cohorts: ['primary'] });
  const normalized = normalizeDraft({ ...draft, routes: [route(), alternate] });
  assert.deepEqual(normalized.routes.map(rule => rule.id), ['classroom', 'primary-rule']);
});
