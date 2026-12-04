'use strict';

const jwt = require('jsonwebtoken');
const { tokenAlgorithm } = require('./settings');

function issueFromSettings(claims, key) {
  return jwt.sign(claims, key, { algorithm: tokenAlgorithm });
}

function issueFromEnv(claims, key) {
  return jwt.sign(claims, key, { algorithm: process.env.TOKEN_ALG });
}

module.exports = { issueFromSettings, issueFromEnv };
