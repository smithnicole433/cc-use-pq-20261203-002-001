import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { invalid, requireShape } from '../service/values.js';

const PURPOSE = 'campus-egress-decision-v1';
export const MAX_PACKAGE_BYTES = 192 * 1024;

function ordered(value) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value;
  if (typeof value === 'number' && Number.isSafeInteger(value)) return value;
  if (Array.isArray(value)) return value.map(ordered);
  if (value && typeof value === 'object') {
    const result = Object.create(null);
    for (const key of Object.keys(value).sort()) result[key] = ordered(value[key]);
    return result;
  }
  invalid('证据包包含非 JSON 值或不支持的数值');
}

function canonical(value) {
  return JSON.stringify(ordered(value));
}

function manifestFor(document, keyId) {
  const encoded = canonical(document);
  const bytes = Buffer.byteLength(encoded);
  if (bytes > MAX_PACKAGE_BYTES) invalid('证据文档超过完整导出大小限制');
  return {
    schemaVersion: 1,
    purpose: PURPOSE,
    keyId,
    bytes,
    digest: createHash('sha256').update(encoded).digest('hex')
  };
}

function spki(publicKey) {
  return publicKey.export({ type: 'spki', format: 'der' });
}

export function keyIdentifier(publicKey) {
  return createHash('sha256').update(spki(publicKey)).digest('hex');
}

function ensureEd25519(key) {
  if (key.asymmetricKeyType !== 'ed25519') invalid('证据包签名使用 Ed25519 专用密钥');
  return key;
}

export function readSigningKey(pem) {
  return ensureEd25519(createPrivateKey(pem));
}

export function readVerificationKey(pem) {
  return ensureEd25519(createPublicKey(pem));
}

export function seal(document, key) {
  ensureEd25519(key);
  if (key.type !== 'private') invalid('签发证据包需要私钥');
  const manifest = manifestFor(document, keyIdentifier(createPublicKey(key)));
  return {
    manifest,
    document,
    signature: sign(null, Buffer.from(canonical(manifest)), key).toString('base64url')
  };
}

export function authenticatePackage(input, key) {
  requireShape(input, ['manifest', 'document', 'signature'], '证据包');
  requireShape(input.manifest, ['schemaVersion', 'purpose', 'bytes', 'digest', 'keyId'], '证据包清单');
  ensureEd25519(key);
  if (key.type !== 'public') invalid('核验证据包需要已独立取得的公钥');
  const expected = manifestFor(input.document, keyIdentifier(key));
  if (input.manifest.keyId !== expected.keyId) invalid('证据包不是由指定公钥签发');
  if (canonical(input.manifest) !== canonical(expected)) invalid('证据包清单与正文不符');
  if (typeof input.signature !== 'string' || !/^[a-zA-Z0-9_-]{86}$/.test(input.signature)) {
    invalid('证据包签名格式无效');
  }
  const signature = Buffer.from(input.signature, 'base64url');
  if (signature.toString('base64url') !== input.signature ||
      !verify(null, Buffer.from(canonical(expected)), key, signature)) {
    invalid('证据包签名无法核验');
  }
  return input.document;
}
