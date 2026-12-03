import { mkdir, readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { once } from 'node:events';
import { configureAccess } from './access.js';
import { createHttpServer } from './http.js';
import { readSigningKey } from '../custody/format.js';
import { startSettlementClock } from './settlement-clock.js';
import { Journal } from '../ledger/journal.js';

async function start() {
  const { values } = parseArgs({
    options: {
      config: { type: 'string' },
      'signing-key': { type: 'string' },
      db: { type: 'string', default: 'var/campus.sqlite' },
      port: { type: 'string', default: '8080' }
    }
  });
  if (!values.config) throw new Error('请使用 --config 指定站点和访问主体配置');
  if (!/^(0|[1-9][0-9]{0,4})$/.test(values.port) || Number(values.port) > 65535) {
    throw new Error('监听端口超出范围');
  }
  const config = JSON.parse(await readFile(values.config, 'utf8'));
  const access = configureAccess(config, process.env);
  const signingKey = values['signing-key'] ? readSigningKey(await readFile(values['signing-key'])) : undefined;
  const path = resolve(values.db);
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const journal = new Journal(path);
  const server = createHttpServer({ journal, access, signingKey });
  try {
    server.listen(Number(values.port), '127.0.0.1');
    await once(server, 'listening');
  } catch (error) {
    journal.close();
    throw error;
  }
  const stopClock = startSettlementClock(journal, access.sites);
  const stop = () => {
    stopClock();
    server.close(() => journal.close());
  };
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  console.log(JSON.stringify({ status: 'ready', address: server.address() }));
}

start().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
