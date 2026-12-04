'use strict';

const { sign: mint } = require('jsonwebtoken');

const TOKEN_ALG = 'ES256';

function issueShortLived(claims, key) {
  return mint(claims, key, { algorithm: TOKEN_ALG, expiresIn: '10m' });
}

module.exports = { issueShortLived };
