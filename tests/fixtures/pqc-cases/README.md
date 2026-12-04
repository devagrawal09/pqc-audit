# pqc-cases fixture

Written for this prototype (not from upstream). Each file is one case the audit
must get right. Nothing here runs and there are no keys.

| File | Case | Expected |
|---|---|---|
| src/aliased-signer.js | `const { sign: mint } = require("jsonwebtoken")`, algorithm in a const | jsonwebtoken sign, ES256 via dataflow (ECDSA P-256) |
| src/config-alg.js | algorithm from settings / process.env | algorithm unresolved: needs validation |
| src/settings.js | env value with a literal fallback | ambiguous (literal + env) |
| src/not-crypto.js | local `sign(n)` (number sign) | rejected: resolves to a local function |
| src/release-signer.ts | `sign as signBytes` from node:crypto, null alg, Ed25519 key guard | Ed25519 signature, header constant |
| src/release-route.ts | sets the signature header from signRelease() | header emit linked to the signer |
| src/unguarded.ts | `sign(null, …)` with no key-type guard | algorithm from key type: needs validation |
| rust/verify.rs | ed25519_dalek VerifyingKey verify + same header name | Rust side of the header join |
