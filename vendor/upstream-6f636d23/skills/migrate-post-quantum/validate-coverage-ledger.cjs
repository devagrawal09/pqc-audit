#!/usr/bin/env node
'use strict';

/**
 * Validates coverage-ledger.json: the audit's coverage claim.
 *
 *   node validate-coverage-ledger.cjs <coverage-ledger.json> [--findings <findings.json>]
 *
 * With --findings it also checks that every fingerprint a unit lists exists
 * in findings.json and that every record belongs to a ledger unit.
 * Exit 0 when valid, 1 when not, 2 on a usage or read error.
 */

const path = require('path');
const { AGENT_ID, FINGERPRINT, parseArgs, readJson } = require('./pqm-lib.cjs');

const COVERAGE_ID = /^(repo|system|vendor|deps)\/[a-z0-9][a-z0-9._-]*(\/[a-z0-9][a-z0-9._-]*)*$/;
const KIND_PREFIX = { repository: 'repo', system: 'system', vendor: 'vendor', dependency: 'deps' };
const AREAS = ['product', 'build_and_release', 'cloud_infrastructure', 'corporate_systems', 'vendors'];
const UNASSIGNED_WITH_REASON = new Set(['deferred', 'out_of_scope', 'not_applicable']);
const STATUSES = new Set(['planned', 'in_progress', 'covered', 'partial', 'blocked', ...UNASSIGNED_WITH_REASON]);

const isList = (value) => Array.isArray(value);
const nonEmpty = (value) => isList(value) && value.length > 0;

function validateUnit(unit, where, errors) {
  if (!unit || typeof unit !== 'object' || isList(unit)) {
    errors.push(`${where}: expected an object`);
    return;
  }
  const id = unit.coverage_id;
  if (typeof id !== 'string' || !COVERAGE_ID.test(id)) {
    errors.push(`${where}: "coverage_id" must look like repo/<name>, system/<area>, vendor/<group> or deps/<ecosystem> in lowercase`);
  }
  if (!(unit.kind in KIND_PREFIX)) errors.push(`${where}: "kind" must be repository, system, vendor or dependency`);
  else if (typeof id === 'string' && !id.startsWith(`${KIND_PREFIX[unit.kind]}/`)) {
    errors.push(`${where}: kind ${unit.kind} needs a coverage_id starting with ${KIND_PREFIX[unit.kind]}/`);
  }
  if (!AREAS.includes(unit.area)) errors.push(`${where}: "area" must be one of ${AREAS.join(', ')}`);
  else if (unit.area === 'vendors' && unit.kind !== 'vendor') errors.push(`${where}: only vendor units have area "vendors"`);
  else if (unit.kind === 'vendor' && !['vendors', 'corporate_systems'].includes(unit.area)) errors.push(`${where}: a vendor unit has area "vendors", or "corporate_systems" for the tools employees work in`);
  if (typeof unit.name !== 'string' || !unit.name.trim()) errors.push(`${where}: needs "name"`);
  for (const key of ['starting_points', 'companions', 'reviewed', 'checks', 'result_fingerprints', 'unresolved']) {
    if (!isList(unit[key])) errors.push(`${where}: "${key}" must be an array`);
  }
  if (!STATUSES.has(unit.status)) {
    errors.push(`${where}: "status" must be one of ${[...STATUSES].join(', ')}`);
    return;
  }
  const hasAgent = typeof unit.agent_id === 'string';
  if (hasAgent && !AGENT_ID.test(unit.agent_id)) errors.push(`${where}: "agent_id" must match ^[a-z0-9][a-z0-9_-]{0,63}$`);
  if (!hasAgent && unit.agent_id !== null) errors.push(`${where}: "agent_id" must be a string or null`);

  const evidence = nonEmpty(unit.reviewed) || nonEmpty(unit.checks) || nonEmpty(unit.result_fingerprints);
  switch (unit.status) {
    case 'planned':
      if (hasAgent || evidence || nonEmpty(unit.unresolved)) errors.push(`${where}: a planned unit has no agent, evidence or unresolved items`);
      break;
    case 'in_progress':
      if (!hasAgent) errors.push(`${where}: an in_progress unit needs "agent_id"`);
      if (evidence || nonEmpty(unit.unresolved)) errors.push(`${where}: an in_progress unit has no evidence yet`);
      break;
    case 'covered':
      if (!hasAgent) errors.push(`${where}: a covered unit needs "agent_id"`);
      if (!nonEmpty(unit.reviewed) || !nonEmpty(unit.checks)) errors.push(`${where}: a covered unit needs non-empty "reviewed" and "checks"`);
      if (nonEmpty(unit.unresolved)) errors.push(`${where}: a covered unit cannot have unresolved items; use partial`);
      break;
    case 'partial':
    case 'blocked':
      if (!hasAgent) errors.push(`${where}: a ${unit.status} unit needs "agent_id"`);
      if (!nonEmpty(unit.unresolved)) errors.push(`${where}: a ${unit.status} unit needs "unresolved" reasons`);
      if (unit.status === 'partial' && (!nonEmpty(unit.reviewed) || !nonEmpty(unit.checks))) {
        errors.push(`${where}: a partial unit needs the evidence it did gather in "reviewed" and "checks"`);
      }
      break;
    default:
      if (hasAgent || evidence) errors.push(`${where}: a ${unit.status} unit has no agent or evidence`);
      if (!nonEmpty(unit.unresolved)) errors.push(`${where}: a ${unit.status} unit needs the reason in "unresolved"`);
  }
  (isList(unit.checks) ? unit.checks : []).forEach((check, i) => {
    if (!check || !check.method || !check.description || !check.result) {
      errors.push(`${where}.checks[${i}]: needs "method", "description" and "result"`);
    }
  });
  (isList(unit.result_fingerprints) ? unit.result_fingerprints : []).forEach((fp, i) => {
    if (typeof fp !== 'string' || !FINGERPRINT.test(fp)) errors.push(`${where}.result_fingerprints[${i}]: not a valid fingerprint`);
  });
}

// requireAllAreas is for a complete ledger: the five areas must each have a unit,
// even if that unit is out_of_scope or not_applicable with the reason.
function validateLedger(ledger, findings, { requireAllAreas = false } = {}) {
  const errors = [];
  if (!isList(ledger)) return ['ledger: expected a JSON array of units'];
  if (ledger.length === 0) errors.push('ledger: no units; an audit with nothing in scope is not an audit');
  const ids = new Map();
  ledger.forEach((unit, i) => {
    const where = `ledger[${i}]`;
    validateUnit(unit, where, errors);
    const id = unit && unit.coverage_id;
    if (typeof id === 'string') {
      if (ids.has(id)) errors.push(`${where}: duplicate coverage_id ${id}`);
      ids.set(id, unit);
    }
  });
  if (requireAllAreas) {
    const present = new Set(ledger.map((unit) => unit && unit.area));
    for (const area of AREAS) {
      if (!present.has(area)) errors.push(`ledger: no unit for area ${area}; add one, or an out_of_scope or not_applicable unit that says why`);
    }
  }
  const sorted = [...ids.keys()].sort();
  if (sorted.join('\n') !== [...ids.keys()].join('\n')) errors.push('ledger: units must be sorted by coverage_id');

  if (findings !== undefined) {
    if (!isList(findings)) {
      errors.push('findings: expected a JSON array');
      return errors;
    }
    const owner = new Map(findings.map((record) => [record && record.fingerprint, record && record.scope && record.scope.unit]));
    for (const [id, unit] of ids) {
      const listed = isList(unit.result_fingerprints) ? unit.result_fingerprints : [];
      if (new Set(listed).size !== listed.length) errors.push(`ledger unit ${id}: "result_fingerprints" lists a fingerprint twice`);
      for (const fp of listed) {
        if (!owner.has(fp)) errors.push(`ledger unit ${id}: fingerprint ${fp} is not in findings`);
        else if (owner.get(fp) !== id) errors.push(`ledger unit ${id}: fingerprint ${fp} belongs to unit ${owner.get(fp)}`);
      }
    }
    findings.forEach((record, i) => {
      const unitId = record && record.scope && record.scope.unit;
      const unit = ids.get(unitId);
      if (!unit) errors.push(`findings[${i}]: scope.unit ${JSON.stringify(unitId)} is not a ledger unit`);
      else {
        if (!(unit.result_fingerprints || []).includes(record.fingerprint)) {
          errors.push(`findings[${i}]: ledger unit ${unitId} does not list fingerprint ${record.fingerprint}`);
        }
        if (unit.kind !== record.scope.kind) errors.push(`findings[${i}]: scope.kind ${record.scope.kind} does not match unit ${unitId} of kind ${unit.kind}`);
      }
    });
  }
  return errors;
}

function summarize(ledger) {
  const counts = {};
  for (const unit of ledger) counts[unit.status] = (counts[unit.status] || 0) + 1;
  return Object.entries(counts).sort().map(([key, n]) => `${key}: ${n}`).join(', ');
}

function main(argv) {
  let args;
  try {
    args = parseArgs(argv, ['findings']);
  } catch (error) {
    console.error(error.message);
    return 2;
  }
  if (args.positional.length !== 1) {
    console.error('Usage: node validate-coverage-ledger.cjs <coverage-ledger.json> [--findings <findings.json>]');
    return 2;
  }
  const file = path.resolve(args.positional[0]);
  let ledger;
  let findings;
  try {
    ledger = readJson(file);
    if (args.flags.findings) findings = readJson(path.resolve(args.flags.findings));
  } catch (error) {
    console.error(error.message);
    return 2;
  }
  const errors = validateLedger(ledger, findings, { requireAllAreas: true });
  if (errors.length > 0) {
    console.error(`${file}: ${errors.length} error(s)`);
    for (const message of errors.slice(0, 100)) console.error(`  - ${message}`);
    return 1;
  }
  console.log(`${file}: valid (${ledger.length} unit(s); ${summarize(ledger)})`);
  return 0;
}

if (require.main === module) process.exitCode = main(process.argv.slice(2));

module.exports = { AREAS, COVERAGE_ID, validateLedger };
