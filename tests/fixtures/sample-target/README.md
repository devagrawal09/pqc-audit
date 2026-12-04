# Sample target: `parcel-api`

A small made-up service. It exists so the example output in [`../sample-output`](../sample-output) has something real to point at, and so you can try the skill without touching your own code. Nothing here is meant to run, and every name, host and vendor is invented.

What it contains, on purpose:

| File | Cryptographic use |
|---|---|
| `src/auth/tokens.js` | Session tokens signed with RSA (`RS256`) |
| `src/exports/envelope.js` | A partner export encrypted with ECDH on P-256, then AES-256-GCM |
| `src/cache/key.js` | SHA-1 used to name cache entries, which is not a security use |
| `src/mail/client.js` | Personal data sent to a vendor over TLS that the repository cannot describe |
| `deploy/nginx.conf` | A public TLS endpoint with classical key exchange groups |
| `deploy/sshd_config` | SSH with a classical key exchange and an Ed25519 host key |
| `package.json` | A dependency that performs the token signing |
| `docs/data-handling.md` | How long the data is kept, which the audit uses for data lifetimes |

It contains no keys or certificates.

Try it:

```sh
node ../../skills/migrate-post-quantum/scan-crypto.cjs . --out /tmp/parcel-api-candidates.json
```

Then ask your agent: "Use the migrate-post-quantum skill to audit `examples/sample-target`. Write the output to `/tmp/pqc-sample/run-1`."
