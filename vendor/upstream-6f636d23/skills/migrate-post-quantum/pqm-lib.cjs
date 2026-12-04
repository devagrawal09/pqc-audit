'use strict';

// Shared helpers for the migrate-post-quantum scripts. No dependencies.

const fs = require('fs');

const MAX_INPUT_BYTES = 20 * 1024 * 1024;
const FINGERPRINT = /^[A-Za-z0-9][A-Za-z0-9._:/@+-]*$/;
const AGENT_ID = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const PRIVATE_KEY = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;

function readJson(file) {
  const stat = fs.statSync(file);
  if (!stat.isFile()) throw new Error(`${file}: not a regular file`);
  if (stat.size > MAX_INPUT_BYTES) throw new Error(`${file}: larger than ${MAX_INPUT_BYTES} bytes`);
  let text = fs.readFileSync(file, 'utf8');
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new Error(`${file}: invalid JSON: ${error.message}`, { cause: error });
  }
}

function typeOf(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  if (typeof value === 'number') return Number.isInteger(value) ? 'integer' : 'number';
  return typeof value;
}

// Interprets the JSON Schema keywords used by findings-schema.json:
// type, enum, const, pattern, minLength, minimum, minItems, items,
// properties, required, additionalProperties.
function checkSchema(schema, value, where, errors) {
  const actual = typeOf(value);
  if (schema.type) {
    const allowed = [].concat(schema.type);
    const ok = allowed.includes(actual) || (actual === 'integer' && allowed.includes('number'));
    if (!ok) {
      errors.push(`${where}: expected ${allowed.join(' or ')}, got ${actual}`);
      return;
    }
  }
  if (schema.enum && !schema.enum.includes(value)) {
    errors.push(`${where}: ${JSON.stringify(value)} is not one of ${schema.enum.join(', ')}`);
  }
  if ('const' in schema && value !== schema.const) {
    errors.push(`${where}: must be ${JSON.stringify(schema.const)}`);
  }
  if (actual === 'string') {
    if (schema.minLength !== undefined && value.trim().length < schema.minLength) {
      errors.push(`${where}: must not be empty`);
    }
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) {
      errors.push(`${where}: ${JSON.stringify(value)} does not match ${schema.pattern}`);
    }
  }
  if ((actual === 'integer' || actual === 'number') && schema.minimum !== undefined && value < schema.minimum) {
    errors.push(`${where}: must be at least ${schema.minimum}`);
  }
  if (actual === 'array') {
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      errors.push(`${where}: needs at least ${schema.minItems} item(s)`);
    }
    if (schema.items) value.forEach((item, i) => checkSchema(schema.items, item, `${where}[${i}]`, errors));
  }
  if (actual === 'object') {
    const props = schema.properties || {};
    for (const key of schema.required || []) {
      if (!(key in value)) errors.push(`${where}: missing "${key}"`);
    }
    for (const [key, child] of Object.entries(value)) {
      if (props[key]) checkSchema(props[key], child, `${where}.${key}`, errors);
      else if (schema.additionalProperties === false) errors.push(`${where}: unknown field "${key}"`);
    }
  }
}

function findPrivateKeys(value, where, errors) {
  if (typeof value === 'string') {
    if (PRIVATE_KEY.test(value)) errors.push(`${where}: contains private key material; remove it and rotate the key`);
  } else if (Array.isArray(value)) {
    value.forEach((item, i) => findPrivateKeys(item, `${where}[${i}]`, errors));
  } else if (value && typeof value === 'object') {
    for (const [key, child] of Object.entries(value)) findPrivateKeys(child, `${where}.${key}`, errors);
  }
}

function isRelativePath(ref) {
  if (typeof ref !== 'string' || ref.length === 0) return false;
  if (ref.startsWith('/') || ref.startsWith('~') || /^[A-Za-z]:[\\/]/.test(ref)) return false;
  return !ref.split(/[\\/]/).includes('..');
}

function parseArgs(argv, valueFlags = []) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) {
      positional.push(arg);
      continue;
    }
    const name = arg.slice(2);
    if (valueFlags.includes(name)) {
      if (i + 1 >= argv.length) throw new Error(`--${name} needs a value`);
      flags[name] = argv[++i];
    } else {
      flags[name] = true;
    }
  }
  return { positional, flags };
}

module.exports = {
  AGENT_ID,
  FINGERPRINT,
  PRIVATE_KEY,
  checkSchema,
  findPrivateKeys,
  isRelativePath,
  parseArgs,
  readJson,
  typeOf,
};
