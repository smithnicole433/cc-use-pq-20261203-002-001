import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { configureAccess } from '../service/access.js';
import { createHttpServer } from '../service/http.js';
import { Journal } from '../ledger/journal.js';

export const fixture = new URL('../fixtures/campus.json', import.meta.url);
export const HOST = 'lesson.ai.example';
export const FP = 'a'.repeat(64);
export const KEY_NAMES = {
  op: 'CAMPUS_TOKEN_OPERATOR',
  net: 'CAMPUS_TOKEN_NET',
  privacy: 'CAMPUS_TOKEN_PRIVACY',
  responder: 'CAMPUS_TOKEN_RESPONDER',
  observer: 'CAMPUS_TOKEN_OBSERVER',
  gateway: 'CAMPUS_TOKEN_NORTH',
  backup: 'CAMPUS_TOKEN_BACKUP',
  south: 'CAMPUS_TOKEN_SOUTH'
};

export function credentials() {
  return Object.fromEntries(Object.values(KEY_NAMES).map(name => [name, randomBytes(32).toString('base64url')]));
}

export function route(overrides = {}) {
  return {
    id: 'classroom', host: HOST, cohorts: ['middle', 'secondary'],
    aliasSuffixes: ['cdn.example'], ranges: ['192.0.2.0/24', '2001:db8::/32'],
    maxAgeSeconds: 60, minProtocol: 'TLSv1.2', pins: [FP], ...overrides
  };
}

export function dns(id, sequence, observedAt, overrides = {}) {
  return {
    kind: 'dns', id, sequence, observedAt, cohort: 'middle', name: HOST,
    aliases: [{ name: 'edge.cdn.example', ttl: 60 }], addresses: ['192.0.2.9'], ttl: 120,
    ...overrides
  };
}

export function tls(id, sequence, observedAt, dnsId, overrides = {}) {
  return {
    kind: 'tls', id, sequence, observedAt, cohort: 'middle', dnsId, requestedHost: HOST,
    peerAddress: '192.0.2.9', sni: HOST, san: ['*.ai.example'], fingerprint: FP,
    notBefore: observedAt - 60000, notAfter: observedAt + 60000,
    peerVerified: true, protocol: 'TLSv1.3', ...overrides
  };
}

export function requester(base, env, onRequest = () => {}) {
  return async (role, path, body, status = 200, method = body === undefined ? 'GET' : 'POST') => {
    onRequest();
    const headers = role ? { Authorization: 'Bearer ' + env[KEY_NAMES[role]] } : {};
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const response = await fetch(base() + path, {
      method, headers, body: body === undefined ? undefined : JSON.stringify(body)
    });
    const payload = await response.json();
    assert.equal(response.status, status, method + ' ' + path + ' ' + JSON.stringify(payload));
    return payload;
  };
}

export const north = '/sites/north';
export const routeDecision = (id, gateway = 'north-edge') => north + '/gateways/' + gateway + '/decisions/' + id;

export async function applyPolicy(call, { id = 'spring', base = null, routes = [route()], site = north,
  from = 0, until = 1 } = {}) {
  await call('op', site + '/policies', { id, base, description: '课堂出站控制', routes }, 201);
  const assessmentId = id + '-check';
  await call('op', site + '/policies/' + id + '/assessments', { id: assessmentId, from, until }, 201);
  for (const actor of ['net', 'privacy']) {
    await call(actor, site + '/policies/' + id + '/approvals', { assessmentId, comment: '范围已核对' });
  }
  return call('op', site + '/policies/' + id + '/activate', { expectedBase: base });
}

export async function harness(t) {
  const dir = await mkdtemp(join(tmpdir(), 'campus-observations-'));
  const path = join(dir, 'journal.sqlite');
  const env = credentials();
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const access = configureAccess(JSON.parse(await readFile(fixture, 'utf8')), env);
  const errors = [];
  let time = 1700000000000;
  let instance;
  let port;
  const clock = () => time;
  async function open() {
    const journal = new Journal(path);
    const server = createHttpServer({ journal, access, clock, signingKey: privateKey,
      logger: error => errors.push(error) });
    instance = { server, journal };
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    port = server.address().port;
  }
  async function close() {
    if (!instance) return;
    const { server, journal } = instance;
    instance = undefined;
    const done = once(server, 'close');
    server.close();
    await done;
    journal.close();
  }
  await open();
  t.after(async () => {
    await close();
    await rm(dir, { recursive: true, force: true });
    assert.deepEqual(errors, []);
  });
  return {
    path, privateKey, publicKey, access, clock, base: () => 'http://127.0.0.1:' + port,
    call: requester(() => 'http://127.0.0.1:' + port, env, () => { time += 10; }),
    advance: delta => { time += delta; return time; },
    journal: () => instance.journal,
    restart: async () => { await close(); await open(); }
  };
}
