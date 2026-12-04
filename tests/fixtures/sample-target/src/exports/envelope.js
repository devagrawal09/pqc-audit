'use strict';

const crypto = require('crypto');

// Encrypts the nightly shipment export for a carrier partner. The partner publishes
// a static P-256 public key; each export uses a fresh sender key.
function sealExport(plaintext, partnerPublicKey) {
  const sender = crypto.createECDH('prime256v1');
  sender.generateKeys();
  const shared = sender.computeSecret(partnerPublicKey);
  const key = crypto.hkdfSync('sha256', shared, Buffer.alloc(0), 'parcel-export-v1', 32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(key), iv);
  const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { senderPublicKey: sender.getPublicKey(), iv, tag: cipher.getAuthTag(), body };
}

module.exports = { sealExport };
