'use strict';

const fs = require('fs');
const jwt = require('jsonwebtoken');

// The key pair is created once at provisioning and mounted from the secret store.
const privateKey = fs.readFileSync(process.env.TOKEN_SIGNING_KEY_PATH);
const publicKey = fs.readFileSync(process.env.TOKEN_VERIFY_KEY_PATH);

function issueSessionToken(user) {
  return jwt.sign({ sub: user.id, role: user.role }, privateKey, { algorithm: 'RS256', expiresIn: '1h' });
}

function verifySessionToken(token) {
  return jwt.verify(token, publicKey, { algorithms: ['RS256'] });
}

module.exports = { issueSessionToken, verifySessionToken };
