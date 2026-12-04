'use strict';

const crypto = require('crypto');

// Names a cache entry. Not a security use.
const cacheKey = (url) => crypto.createHash('sha1').update(url).digest('hex');

module.exports = { cacheKey };
