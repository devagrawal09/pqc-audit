#!/usr/bin/env node
'use strict';

/**
 * Validates findings.json, or one agent's unit-result.json with --unit.
 *
 *   node validate-findings.cjs <findings.json>
 *   node validate-findings.cjs --unit <unit-result.json>
 *
 * Exit 0 when valid, 1 when not, 2 on a usage or read error.
 * Success proves format and internal consistency only, not that the
 * classification is right.
 */

const path = require('path');
const { AGENT_ID, checkSchema, findPrivateKeys, isRelativePath, parseArgs, readJson } = require('./pqm-lib.cjs');

const schema = require('./findings-schema.json');

const VERDICT_RULES = {
  confirmed: {
    required: ['asset', 'evidence', 'evidence_level', 'exposure', 'control', 'severity', 'remediation_status', 'confidence', 'found_by'],
    forbidden: ['blockers', 'validation_plan', 'reason'],
  },
  needs_validation: {
    required: ['asset', 'evidence', 'blockers', 'validation_plan', 'found_by'],
    forbidden: ['severity', 'reason', 'remediation_evidence'],
  },
  rejected: {
    required: ['evidence', 'reason', 'found_by'],
    forbidden: ['severity', 'migration', 'blockers', 'validation_plan', 'exposure', 'blast_radius', 'evidence_level', 'remediation_evidence'],
  },
};

const CLASSICAL_PUBLIC_KEY = new Set(['RSA', 'ECDSA', 'ECDH', 'EdDSA', 'X25519', 'X448', 'DH', 'DSA', 'ElGamal']);
const POST_QUANTUM = new Set(['ML-KEM', 'ML-DSA', 'SLH-DSA', 'LMS-XMSS']);
const CONFIDENTIALITY_FUNCTIONS = new Set(['key_exchange', 'public_key_encryption', 'encryption_at_rest']);
const NEEDS_MIGRATION = new Set(['vulnerable', 'symmetric_review']);
const NO_ACTION = new Set(['hybrid', 'post_quantum', 'not_affected']);
const CHECK_METHODS = new Set(['scanner', 'source', 'config', 'observation', 'document']);

const WIDE_REACH = new Set(['multiple_systems', 'organization_wide']);

// A migration target that names only classical public-key algorithms.
const CLASSICAL_TARGET = /^(RSA|ECDSA|ECDH|EdDSA|Ed25519|Ed448|X25519|X448|DSA|DH|ffdhe|P-\d|secp)[A-Za-z0-9 ._-]*$/i;
const POST_QUANTUM_NAME = /ml-?kem|ml-?dsa|slh-?dsa|sntrup|hybrid|lms|xmss|hqc/i;

// live: observed on the running system. code: read in source, configuration or
// local metadata. stated: a document, an internal document or an answer.
function evidenceLevel(evidence) {
  const items = Array.isArray(evidence) ? evidence.filter((item) => item && typeof item === 'object') : [];
  if (items.some((item) => item.kind === 'observation' && item.live === true)) return 'live';
  if (items.some((item) => ['source', 'config', 'observation'].includes(item.kind))) return 'code';
  return 'stated';
}

function checkEvidence(item, where, errors) {
  if (!item || typeof item !== 'object') return;
  if (item.kind === 'source' || item.kind === 'config') {
    if (!isRelativePath(item.ref) && item.kind === 'source') {
      errors.push(`${where}.ref: source evidence needs a repository-relative path, not ${JSON.stringify(item.ref)}`);
    }
    if (item.kind === 'config' && typeof item.ref === 'string' && (item.ref.startsWith('/home/') || item.ref.startsWith('/Users/') || item.ref.startsWith('~'))) {
      errors.push(`${where}.ref: do not record paths under a home directory`);
    }
    if (item.kind === 'source' && item.line === undefined) errors.push(`${where}: source evidence needs "line"`);
  }
  if (item.kind === 'observation') {
    if (!item.method) errors.push(`${where}: observation evidence needs "method" (the exact read-only command or query)`);
    if (!item.observed_at) errors.push(`${where}: observation evidence needs "observed_at"`);
    if (typeof item.live !== 'boolean') errors.push(`${where}: observation evidence needs "live": true when the command touched a running system, false when it read local material`);
  }
  if (item.kind === 'document') {
    if (!/^https?:\/\//.test(item.ref || '')) errors.push(`${where}.ref: document evidence needs an http(s) URL`);
    if (!item.observed_at) errors.push(`${where}: document evidence needs "observed_at" (retrieval date)`);
  }
  if (item.kind === 'internal_document' && !item.observed_at) {
    errors.push(`${where}: internal_document evidence needs "observed_at" (the date you read it)`);
  }
  if (item.kind !== 'observation' && 'live' in item) errors.push(`${where}: "live" belongs only on observation evidence`);
  if (item.kind === 'attestation' && !item.observed_at) {
    errors.push(`${where}: attestation evidence needs "observed_at" (date of the answer)`);
  }
}

function checkAssetConsistency(asset, where, errors) {
  if (!asset || typeof asset !== 'object') return;
  const { family, quantum_status: status } = asset;
  if (CLASSICAL_PUBLIC_KEY.has(family) && status !== 'vulnerable') {
    errors.push(`${where}: family ${family} is classical public-key cryptography, so quantum_status must be "vulnerable" (use family "hybrid" for a hybrid scheme)`);
  }
  if (POST_QUANTUM.has(family) && status !== 'post_quantum') {
    errors.push(`${where}: family ${family} must have quantum_status "post_quantum"`);
  }
  if (family === 'hybrid' && status !== 'hybrid') errors.push(`${where}: family hybrid must have quantum_status "hybrid"`);
  if ((family === 'symmetric' || family === 'hash') && !['symmetric_review', 'not_affected'].includes(status)) {
    errors.push(`${where}: family ${family} must have quantum_status "symmetric_review" or "not_affected"`);
  }
}

function checkRecord(record, where, errors) {
  if (!record || typeof record !== 'object' || Array.isArray(record)) return;
  const rules = VERDICT_RULES[record.verdict];
  if (!rules) return;
  for (const key of rules.required) {
    if (!(key in record)) errors.push(`${where}: a ${record.verdict} record needs "${key}"`);
  }
  for (const key of rules.forbidden) {
    if (key in record) errors.push(`${where}: a ${record.verdict} record must not have "${key}"`);
  }
  (Array.isArray(record.evidence) ? record.evidence : []).forEach((item, i) => checkEvidence(item, `${where}.evidence[${i}]`, errors));
  if (record.verified_by && record.verified_by === record.found_by) {
    errors.push(`${where}: verified_by must be a different agent from found_by`);
  }
  if ('provisional_band' in record && record.verdict !== 'needs_validation') {
    errors.push(`${where}: "provisional_band" belongs only on needs_validation records; a confirmed record has a severity`);
  }
  if (record.verdict === 'rejected') return;
  if (record.evidence_level !== undefined && Array.isArray(record.evidence)) {
    const expected = evidenceLevel(record.evidence);
    if (record.evidence_level !== expected) {
      errors.push(`${where}: evidence_level is "${record.evidence_level}" but the evidence supports "${expected}" (live needs an observation with "live": true; code needs source, config or a local observation; anything else is stated)`);
    }
  }

  const asset = record.asset || {};
  if (record.verdict === 'confirmed') {
    checkAssetConsistency(asset, `${where}.asset`, errors);
    const level = record.severity && record.severity.level;
    if (asset.quantum_status === 'unknown') {
      errors.push(`${where}: a confirmed record cannot have quantum_status "unknown"; use needs_validation with the missing fact`);
    }
    if (NEEDS_MIGRATION.has(asset.quantum_status) && !record.migration) {
      errors.push(`${where}: a confirmed ${asset.quantum_status} record needs "migration"`);
    }
    if (asset.quantum_status === 'vulnerable' && !('key_bits' in asset)) {
      errors.push(`${where}: a confirmed vulnerable record needs "key_bits" in asset: the key size in bits, or null when the evidence does not show it`);
    }
    const targets = record.migration && Array.isArray(record.migration.target) ? record.migration.target : [];
    if (asset.quantum_status === 'vulnerable' && targets.length > 0 && targets.every((target) => typeof target === 'string' && CLASSICAL_TARGET.test(target.trim()) && !POST_QUANTUM_NAME.test(target))) {
      errors.push(`${where}: a larger classical key is a stopgap, not a target: put it in migration.stopgap and name the post-quantum or hybrid target`);
    }
    if (NO_ACTION.has(asset.quantum_status) && level && level !== 'informational') {
      errors.push(`${where}: quantum_status ${asset.quantum_status} takes severity "informational", not "${level}"`);
    }
    if (asset.quantum_status === 'vulnerable' && level === 'informational') {
      errors.push(`${where}: a vulnerable use cannot be "informational"; the lowest level is "low"`);
    }
    const exposure = record.exposure || {};
    if (asset.quantum_status === 'vulnerable' && CONFIDENTIALITY_FUNCTIONS.has(asset.function) && exposure.harvest_now_decrypt_later === 'not_applicable') {
      errors.push(`${where}: ${asset.function} protects confidentiality, so harvest_now_decrypt_later must be yes, no or unknown`);
    }
    const blast = record.blast_radius;
    const raised = record.severity && record.severity.raised_by_blast_radius === true;
    if (asset.quantum_status === 'vulnerable' && !blast) {
      errors.push(`${where}: a confirmed vulnerable record needs "blast_radius" (what else trusts this key or root; reach "unknown" is allowed)`);
    }
    if (blast && WIDE_REACH.has(blast.reach) && !(Array.isArray(blast.what_falls_next) && blast.what_falls_next.length > 0)) {
      errors.push(`${where}: blast_radius.reach ${blast.reach} needs "what_falls_next": name the systems that depend on it`);
    }
    if (blast && WIDE_REACH.has(blast.reach) && asset.quantum_status === 'vulnerable' && level === 'low') {
      errors.push(`${where}: a key or root that several systems trust cannot be "low"; the blast radius step raises it one level`);
    }
    if (raised && !(blast && WIDE_REACH.has(blast.reach))) {
      errors.push(`${where}: severity.raised_by_blast_radius needs blast_radius.reach multiple_systems or organization_wide`);
    }
    if (record.remediation_status === 'remediated' && !record.remediation_evidence) {
      errors.push(`${where}: remediation_status "remediated" needs "remediation_evidence"`);
    }
  }
}

// checkRelated is for a complete findings.json: a unit result may link to another unit's record.
function validateFindings(findings, where = 'findings', { checkRelated = false } = {}) {
  const errors = [];
  checkSchema(schema, findings, where, errors);
  if (!Array.isArray(findings)) return errors;
  findPrivateKeys(findings, where, errors);
  const seen = new Map();
  findings.forEach((record, i) => {
    const at = `${where}[${i}]`;
    checkRecord(record, at, errors);
    const fp = record && record.fingerprint;
    if (typeof fp === 'string') {
      if (seen.has(fp)) errors.push(`${at}: duplicate fingerprint ${fp} (also at index ${seen.get(fp)})`);
      else seen.set(fp, i);
    }
  });
  if (checkRelated) {
    findings.forEach((record, i) => {
      for (const fp of (record && Array.isArray(record.related) ? record.related : [])) {
        if (!seen.has(fp)) errors.push(`${where}[${i}]: related fingerprint ${fp} is not in this file`);
      }
    });
  }
  return errors;
}

function validateUnitResult(result) {
  const errors = [];
  if (!result || typeof result !== 'object' || Array.isArray(result)) return ['unit result: expected an object'];
  if (result.unit_result_version !== 1) errors.push('unit result: "unit_result_version" must be 1');
  if (typeof result.agent_id !== 'string' || !AGENT_ID.test(result.agent_id)) {
    errors.push('unit result: "agent_id" must match ^[a-z0-9][a-z0-9_-]{0,63}$');
  }
  const units = Array.isArray(result.units) ? result.units : null;
  if (!units || units.length === 0) errors.push('unit result: "units" must be a non-empty array');
  const ids = new Set();
  (units || []).forEach((unit, i) => {
    const at = `units[${i}]`;
    if (!unit || typeof unit.coverage_id !== 'string' || !unit.coverage_id) {
      errors.push(`${at}: needs "coverage_id"`);
      return;
    }
    if (ids.has(unit.coverage_id)) errors.push(`${at}: duplicate coverage_id ${unit.coverage_id}`);
    ids.add(unit.coverage_id);
    if (!['covered', 'partial', 'blocked'].includes(unit.disposition)) {
      errors.push(`${at}: "disposition" must be covered, partial or blocked`);
    }
    const reviewed = Array.isArray(unit.reviewed) ? unit.reviewed : [];
    const checks = Array.isArray(unit.checks) ? unit.checks : [];
    const unresolved = Array.isArray(unit.unresolved) ? unit.unresolved : [];
    if (unit.disposition === 'covered') {
      if (reviewed.length === 0 || checks.length === 0) errors.push(`${at}: a covered unit needs non-empty "reviewed" and "checks"`);
      if (unresolved.length > 0) errors.push(`${at}: a covered unit cannot have "unresolved" items; use partial`);
    } else {
      if (unresolved.length === 0) errors.push(`${at}: a ${unit.disposition} unit needs "unresolved" reasons`);
      if (unit.disposition === 'partial' && (reviewed.length === 0 || checks.length === 0)) {
        errors.push(`${at}: a partial unit needs the evidence it did gather in "reviewed" and "checks"; use blocked if there is none`);
      }
    }
    checks.forEach((check, j) => {
      if (!check || !check.method || !check.description || !check.result) {
        errors.push(`${at}.checks[${j}]: needs "method", "description" and "result"`);
      } else if (!CHECK_METHODS.has(check.method)) {
        errors.push(`${at}.checks[${j}]: "method" must be one of ${[...CHECK_METHODS].join(', ')}`);
      }
    });
  });
  const findings = Array.isArray(result.findings) ? result.findings : null;
  if (!findings) errors.push('unit result: "findings" must be an array (empty when nothing was found)');
  else {
    errors.push(...validateFindings(findings));
    findings.forEach((record, i) => {
      if (record && record.scope && !ids.has(record.scope.unit)) {
        errors.push(`findings[${i}]: scope.unit ${JSON.stringify(record.scope.unit)} is not one of this result's units`);
      }
      if (record && record.found_by && record.found_by !== result.agent_id) {
        errors.push(`findings[${i}]: found_by must be this result's agent_id (${result.agent_id})`);
      }
    });
  }
  (Array.isArray(result.uncovered) ? result.uncovered : []).forEach((item, i) => {
    if (!item || !item.kind || !item.name || !item.reason) errors.push(`uncovered[${i}]: needs "kind", "name" and "reason"`);
  });
  findPrivateKeys(result.notes || [], 'notes', errors);
  return errors;
}

function summarize(findings) {
  const counts = {};
  for (const record of findings) {
    const key = record.verdict === 'confirmed' ? `confirmed/${record.severity.level}` : record.verdict;
    counts[key] = (counts[key] || 0) + 1;
  }
  return Object.entries(counts).sort().map(([key, n]) => `${key}: ${n}`).join(', ') || 'no records';
}

function main(argv) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (error) {
    console.error(error.message);
    return 2;
  }
  if (args.positional.length !== 1) {
    console.error('Usage: node validate-findings.cjs [--unit] <file.json>');
    return 2;
  }
  const file = path.resolve(args.positional[0]);
  let data;
  try {
    data = readJson(file);
  } catch (error) {
    console.error(error.message);
    return 2;
  }
  const errors = args.flags.unit ? validateUnitResult(data) : validateFindings(data, 'findings', { checkRelated: true });
  if (errors.length > 0) {
    const shown = errors.slice(0, 100);
    console.error(`${file}: ${errors.length} error(s)`);
    for (const message of shown) console.error(`  - ${message}`);
    if (errors.length > shown.length) console.error(`  ... ${errors.length - shown.length} more`);
    return 1;
  }
  const findings = args.flags.unit ? data.findings : data;
  console.log(`${file}: valid (${findings.length} record(s); ${summarize(findings)})`);
  return 0;
}

if (require.main === module) process.exitCode = main(process.argv.slice(2));

module.exports = { evidenceLevel, validateFindings, validateUnitResult };
