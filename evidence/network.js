import { isIP } from 'node:net';
import { invalid } from '../service/values.js';

export function dnsName(value, label = 'DNS 名称') {
  if (typeof value !== 'string' || value.length > 254 || !/^[a-z0-9.-]+$/i.test(value)) {
    invalid(label + '格式无效，国际域名须使用 ASCII 编码');
  }
  const name = value.toLowerCase().replace(/\.$/, '');
  const labels = name.split('.');
  if (isIP(name) || labels.length < 2 || name.length > 253 ||
      /^\d+$/.test(labels.at(-1)) ||
      labels.some(part => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part))) {
    invalid(label + '格式无效');
  }
  return name;
}

export function withinDns(name, suffix) {
  return name === suffix || name.endsWith('.' + suffix);
}

export function sanName(value) {
  if (typeof value === 'string' && value.startsWith('*.')) {
    const suffix = dnsName(value.slice(2), '证书通配名称');
    return '*.' + suffix;
  }
  return dnsName(value, '证书名称');
}

export function matchesSan(name, san) {
  if (!san.startsWith('*.')) return san === name;
  const dot = name.indexOf('.');
  return dot !== -1 && name.slice(dot + 1) === san.slice(2);
}

export function address(value) {
  if (typeof value !== 'string' || value.includes('%') || !isIP(value)) {
    invalid('IP 地址格式无效');
  }
  if (isIP(value) === 4) return value;
  return new URL('http://[' + value + ']/').hostname.slice(1, -1);
}

function v4Number(value) {
  return value.split('.').reduce((number, octet) => (number << 8n) + BigInt(octet), 0n);
}

function v6Number(value) {
  const [left, right] = value.split('::');
  const before = left ? left.split(':') : [];
  const after = right ? right.split(':') : [];
  const zeroCount = value.includes('::') ? 8 - before.length - after.length : 0;
  const words = [...before, ...Array(zeroCount).fill('0'), ...after];
  return words.reduce((number, word) => (number << 16n) + BigInt('0x' + word), 0n);
}

function numericAddress(ip) {
  return isIP(ip) === 4 ? v4Number(ip) : v6Number(ip);
}

export function addressRange(value) {
  if (typeof value !== 'string') invalid('CIDR 格式无效');
  const clauses = value.split('/');
  if (clauses.length !== 2 || !/^(0|[1-9][0-9]{0,2})$/.test(clauses[1])) {
    invalid('CIDR 格式无效');
  }
  const ip = address(clauses[0]);
  const bits = isIP(ip) === 4 ? 32 : 128;
  const prefix = Number(clauses[1]);
  if (prefix < 1 || prefix > bits) invalid('CIDR 前缀超出范围');
  const shift = BigInt(bits - prefix);
  if (((numericAddress(ip) >> shift) << shift) !== numericAddress(ip)) {
    invalid('CIDR 网络地址含有主机位');
  }
  return ip + '/' + prefix;
}

export function inAddressRange(ip, range) {
  const [network, prefix] = range.split('/');
  const family = isIP(ip);
  if (family !== isIP(network)) return false;
  const bits = family === 4 ? 32 : 128;
  const shift = BigInt(bits - Number(prefix));
  return numericAddress(ip) >> shift === numericAddress(network) >> shift;
}

export function digestName(value) {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/i.test(value)) {
    invalid('证书指纹须为 SHA-256 十六进制');
  }
  return value.toLowerCase();
}
