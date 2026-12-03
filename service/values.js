export class BusinessError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function invalid(message) {
  throw new BusinessError(400, 'INVALID_INPUT', message);
}

export function missing(message) {
  throw new BusinessError(404, 'NOT_FOUND', message);
}

export function conflict(code, message, details) {
  throw new BusinessError(409, code, message, details);
}

export function forbidden(message) {
  throw new BusinessError(403, 'FORBIDDEN', message);
}

export function requireShape(value, fields, label, optional = []) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    invalid(label + '必须是对象');
  }
  const keys = new Set([...fields, ...optional]);
  for (const key of Object.keys(value)) {
    if (!keys.has(key)) invalid(label + '含有未定义字段 ' + key);
  }
  for (const key of fields) {
    if (!Object.hasOwn(value, key)) invalid(label + '缺少字段 ' + key);
  }
  return value;
}

export function identifier(value, label) {
  if (typeof value !== 'string' || !/^[a-z][a-z0-9-]{0,47}$/.test(value)) {
    invalid(label + '必须是以小写字母开头的标识符');
  }
  return value;
}

export function boundedInteger(value, min, max, label) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    invalid(label + '超出整数范围');
  }
  return value;
}

export function epoch(value, label) {
  return boundedInteger(value, 0, 253402300799999, label);
}

export function labelText(value, label, max = 240) {
  if (typeof value !== 'string' || value.length > max ||
      /[\u0000-\u001f\u007f]/.test(value) || value.trim() === '') {
    invalid(label + '必须为有效文本');
  }
  return value.trim();
}

export function list(value, min, max, label, transform) {
  if (!Array.isArray(value) || value.length < min || value.length > max) {
    invalid(label + '数量超出范围');
  }
  return value.map(transform);
}

export function distinct(items, label, key = item => item) {
  const seen = new Set();
  for (const item of items) {
    const id = key(item);
    if (seen.has(id)) invalid(label + '包含重复项');
    seen.add(id);
  }
  return items;
}

export function choice(value, options, label) {
  if (!options.includes(value)) invalid(label + '取值无效');
  return value;
}

export function scopeKey(...parts) {
  return JSON.stringify(parts);
}

export function appendTo(map, key, value) {
  const values = map.get(key);
  if (values) values.push(value);
  else map.set(key, [value]);
}

export function pageSize(raw) {
  if (raw === undefined) return 50;
  if (!/^[1-9][0-9]{0,2}$/.test(raw)) invalid('limit 格式无效');
  return boundedInteger(Number(raw), 1, 200, 'limit');
}

export function queryNumber(raw, label, maximum = 253402300799999) {
  if (typeof raw !== 'string' || !/^(0|[1-9][0-9]{0,15})$/.test(raw)) {
    invalid(label + '格式无效');
  }
  return boundedInteger(Number(raw), 0, maximum, label);
}
