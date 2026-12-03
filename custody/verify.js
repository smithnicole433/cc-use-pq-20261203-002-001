import { open, readFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { authenticatePackage, MAX_PACKAGE_BYTES, readVerificationKey } from './format.js';
import { verifyWitness } from './witness.js';

async function boundedFile(path) {
  const file = await open(path);
  try {
    const status = await file.stat();
    if (!status.isFile() || status.size > MAX_PACKAGE_BYTES + 8192) {
      throw new Error('只支持大小受限的证据包文件');
    }
    const bytes = Buffer.alloc(MAX_PACKAGE_BYTES + 8193);
    let offset = 0;
    while (offset < bytes.length) {
      const { bytesRead } = await file.read(bytes, offset, bytes.length - offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    if (offset === bytes.length) throw new Error('证据包超出大小限制');
    const raw = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, offset));
    return JSON.parse(raw);
  } finally {
    await file.close();
  }
}

async function run() {
  const { values } = parseArgs({
    options: { package: { type: 'string' }, 'public-key': { type: 'string' } }
  });
  if (!values.package || !values['public-key']) {
    throw new Error('需要 --package 和 --public-key');
  }
  const bundle = await boundedFile(values.package);
  const publicKey = readVerificationKey(await readFile(values['public-key']));
  const result = verifyWitness(authenticatePackage(bundle, publicKey));
  console.log(JSON.stringify(result));
}

run().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
