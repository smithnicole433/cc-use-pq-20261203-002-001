import { createServer } from 'node:http';
import { authenticate, authorize } from './access.js';
import { execute } from './operations.js';
import { parseQuery } from '../admission/reports.js';
import { BusinessError, invalid, missing } from './values.js';

const MAX_BODY = 64 * 1024;
const ALL_HUMAN = ['operator', 'network-review', 'privacy-review', 'responder', 'observer'];
const REVIEW = ['network-review', 'privacy-review'];
const RESPOND = ['operator', 'responder'];

function get(path, operation, roles = ALL_HUMAN, keys = []) {
  return { path: path.split('/'), method: 'GET', operation, roles, keys, write: false };
}

function post(path, operation, roles) {
  return { path: path.split('/'), method: 'POST', operation, roles, keys: [], write: true };
}

function trialRoutes(base) {
  const reviewWords = ['reviews', 'comparisons', 'checks', 'evaluations', 'assessments'];
  const routes = [
    get(base, 'trials'),
    post(base, 'createTrial', ['operator']),
    get(base + '/:id', 'trial'),
    post(base + '/:id/requirements', 'setTrialRequirements', REVIEW),
    post(base + '/:id/approvals', 'approveTrial', REVIEW),
    post(base + '/:id/approve', 'approveTrial', REVIEW),
    post(base + '/:id/start', 'startTrial', ['operator']),
    post(base + '/:id/abort', 'abortTrial', ['operator']),
    post(base + '/:id/stop', 'abortTrial', ['operator']),
    get(base + '/:id/basis', 'trialBasis', ALL_HUMAN, ['from', 'until']),
    post(base + '/:id/expansions', 'requestExpansion', ['operator']),
    get(base + '/:id/expansions', 'trialExpansions'),
    get(base + '/:id/expansions/:expansion', 'trialExpansion'),
    post(base + '/:id/expansions/:expansion/approvals', 'approveTrialExpansion', REVIEW),
    post(base + '/:id/expansions/:expansion/apply', 'applyTrialExpansion', ['operator']),
    post(base + '/:id/expansions/:expansion/activate', 'applyTrialExpansion', ['operator'])
  ];
  for (const word of reviewWords) {
    routes.push(
      post(base + '/:id/' + word, 'createReview', ['operator']),
      get(base + '/:id/' + word, 'reviews'),
      get(base + '/:id/' + word + '/:review', 'review')
    );
  }
  return routes;
}

const ROUTES = [
  get('policies', 'policies'),
  get('effective-policy', 'effective'),
  get('policies/:id', 'policy'),
  post('policies', 'drafts', ['operator']),
  get('policies/:id/assessments', 'assessments'),
  get('policies/:id/assessments/:assessment', 'assessment'),
  post('policies/:id/assessments', 'assess', ['operator']),
  post('policies/:id/approvals', 'approve', REVIEW),
  post('policies/:id/activate', 'activate', ['operator']),
  post('suspensions', 'suspend', RESPOND),
  get('suspensions', 'suspensions'),
  post('suspensions/:id/cancel', 'resume', RESPOND),
  ...trialRoutes('trials'),
  ...trialRoutes('pilots'),
  ...trialRoutes('rollouts'),
  get('expansions', 'expansions'),
  get('expansions/:id', 'expansion'),
  post('expansions/:id/approvals', 'approveExpansion', REVIEW),
  post('expansions/:id/apply', 'applyExpansion', ['operator']),
  post('expansions/:id/activate', 'applyExpansion', ['operator']),
  post('observation-batches', 'receiveBatch', ['gateway']),
  get('observation-batches/:id', 'batch', ['gateway']),
  get('observation-stream', 'stream', ['gateway']),
  post('observation-checkpoints', 'declareCheckpoint', ['gateway']),
  get('observation-checkpoints', 'checkpoints', ['gateway'], ['after', 'limit']),
  get('observation-checkpoints/:id', 'checkpoint', ['gateway']),
  get('gateways/:gateway/checkpoints/:id', 'gatewayCheckpoint'),
  post('observations', 'receive', ['gateway']),
  get('observations/:id', 'ownEvidence', ['gateway']),
  get('gateways/:gateway/observations/:id', 'evidence'),
  get('gateways/:gateway/decisions/:id', 'decision'),
  post('gateways/:gateway/decisions/:id/exports', 'issueExport', RESPOND),
  get('exports/:id', 'fetchExport', RESPOND),
  get('decisions', 'decisions', ALL_HUMAN,
    ['after', 'limit', 'cohort', 'status', 'gateway', 'trial', 'regime']),
  get('coverage', 'coverage', ALL_HUMAN, ['from', 'until']),
  get('cases', 'cases', ALL_HUMAN, ['after', 'limit', 'status', 'severity']),
  get('cases/:id', 'case', ALL_HUMAN, ['after', 'limit']),
  get('cases/:id/remediation', 'remediation'),
  post('cases/:id/dispositions', 'disposition', RESPOND),
  post('settlements', 'settle', RESPOND),
  get('audit', 'audit', ALL_HUMAN, ['after', 'limit'])
];

const SEGMENT = /^[a-z][a-z0-9-]{0,47}$/;

function match(url, method) {
  const [empty, scope, siteId, ...parts] = url.pathname.split('/');
  if (empty !== '' || scope !== 'sites' || !SEGMENT.test(siteId)) missing('请求路径不存在');
  const matches = ROUTES.filter(route => route.path.length === parts.length &&
    parts.every((part, index) => route.path[index].startsWith(':') ? SEGMENT.test(part) : part === route.path[index]));
  if (matches.length === 0) missing('请求路径不存在');
  const route = matches.find(candidate => candidate.method === method);
  if (!route) {
    throw new BusinessError(405, 'METHOD_NOT_ALLOWED', '该路径不支持此请求方法',
      { methods: matches.map(candidate => candidate.method) });
  }
  const args = parts.filter((part, index) => route.path[index].startsWith(':'));
  return { siteId, route, args };
}

function requestUrl(raw) {
  if (typeof raw !== 'string' || raw.length > 2500 ||
      !raw.startsWith('/') || raw.startsWith('//') || /[\\#]/.test(raw)) {
    invalid('请求目标无效');
  }
  const queryStart = raw.indexOf('?');
  const path = queryStart === -1 ? raw : raw.slice(0, queryStart);
  if (path.split('/').some(part => part === '.' || part === '..' || part.includes('%'))) {
    invalid('请求路径不允许编码或相对路径');
  }
  return new URL(raw, 'http://localhost');
}

function readJson(req) {
  if (!/^application\/json(?:;\s*charset=utf-8)?$/i.test(req.headers['content-type'] ?? '')) {
    throw new BusinessError(415, 'CONTENT_TYPE', '请求体须为 UTF-8 JSON');
  }
  if (Number(req.headers['content-length']) > MAX_BODY) {
    throw new BusinessError(413, 'BODY_TOO_LARGE', '请求体超过大小限制');
  }
  return new Promise((resolve, reject) => {
    let size = 0;
    let exceeded = false;
    const chunks = [];
    req.on('data', chunk => {
      if (exceeded) return;
      size += chunk.length;
      if (size > MAX_BODY) {
        exceeded = true;
        reject(new BusinessError(413, 'BODY_TOO_LARGE', '请求体超过大小限制'));
      } else {
        chunks.push(chunk);
      }
    });
    req.on('error', reject);
    req.on('end', () => {
      if (exceeded) return;
      try {
        const raw = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
        resolve(JSON.parse(raw));
      } catch {
        reject(new BusinessError(400, 'INVALID_JSON', '请求体无法解析为 UTF-8 JSON'));
      }
    });
  });
}

function send(res, status, value, headers = {}) {
  const body = JSON.stringify(value);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...headers
  });
  res.end(body);
}

function reportFailure(req, res, error, logger) {
  if (res.destroyed) return;
  if (error instanceof BusinessError) {
    const headers = {};
    if (!req.complete) headers.Connection = 'close';
    if (error.status === 401) headers['WWW-Authenticate'] = 'Bearer';
    if (error.status === 405) headers.Allow = error.details.methods.join(', ');
    send(res, error.status, { error: error.code, message: error.message, details: error.details }, headers);
  } else {
    logger(error);
    send(res, 500, { error: 'INTERNAL_ERROR', message: '服务无法完成请求' }, { Connection: 'close' });
  }
}

export function createHttpServer({ journal, access, clock = Date.now, signingKey, logger = console.error }) {
  const server = createServer({ requestTimeout: 10000, headersTimeout: 8000,
    keepAliveTimeout: 2000, maxHeaderSize: 8192 }, async (req, res) => {
    try {
      const url = requestUrl(req.url);
      if (req.method === 'GET' && url.pathname === '/health') {
        parseQuery(url, []);
        journal.view();
        send(res, 200, { status: 'ready' });
        return;
      }
      const actor = authenticate(req.headers.authorization, access);
      const { siteId, route, args } = match(url, req.method);
      const catalog = authorize(access, actor, siteId, route.roles);
      const query = parseQuery(url, route.keys);
      const body = route.write ? await readJson(req) : undefined;
      const { status, value } = execute(journal, clock, actor, catalog, route, { args, query, body }, signingKey);
      send(res, status, value);
    } catch (error) {
      reportFailure(req, res, error, logger);
    }
  });
  server.setTimeout(12000, socket => socket.destroy());
  server.maxRequestsPerSocket = 100;
  return server;
}
