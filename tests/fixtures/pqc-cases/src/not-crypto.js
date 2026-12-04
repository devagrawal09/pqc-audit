'use strict';

// The sign of a number. Not a signature.
function sign(n) {
  return n < 0 ? -1 : n > 0 ? 1 : 0;
}

function direction(delta) {
  return sign(delta) > 0 ? 'up' : 'down';
}

module.exports = { direction };
