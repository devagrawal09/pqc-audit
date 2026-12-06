# pqc-audit on Codemod 2.0: evaluation report

As of 2026-12-04. Engine: the published **`codemod@2.0.0`** from npm, installed into `.work/engine` with an
isolated HOME and npm cache and analytics off. npm tarball shasum `538c1837110c05659989ccd255c94330edbacd5c`;
native binary `@codemod.com/cli-darwin-arm64/codemod` sha256
`c5ad46a0e5c7e732b497bc28be21cee724b22186ade6eaa8150b4237310bc7f1`.

Everything here is about code read in a repository. Nothing was observed on a running system, and none of it is
a certification.

## Stages, and which numbers are blind

The workflow was built in three stages. Their development history is not published; this repository holds the
release stage.

| Stage | What it was built from | Blind for |
|---|---|---|
| **baseline** | upstream patterns and library lists, each library's documented API, the mutation suite's descriptions only | **everything**: mutation suite, dev keys, held-out keys, negatives |
| **frozen** | + two tuning rounds from the mutation-suite results and the dev-key disagreements | **held-out keys** (scored once) and negatives |
| **release** | + two generic fixes made **after** seeing the held-out result, + redaction of quoted source | nothing (held-out numbers here are **not blind**) |

The held-out keys (fastapi-template, hackathon-starter, gws-cli) were never read while building; their rows were
opened only after the frozen run was scored. The dev keys were read during tuning, so their frozen and release
numbers are fitted.

The answer keys are hand-made lists of public-key uses, written by labelers who did not see the workflow. They are
not published. One dev target is a private application repository (5,053 files, labeled independently by two
people, keys A and B); it appears below only as aggregate numbers.

## Headline

Raw recall and precision (`eval/score.mjs`: a key entry and a detection match in the same file within 3 lines,
one to one).

| Key | Positives | **baseline (blind)** | **frozen** | release |
|---|---|---|---|---|
| private app, key A | 47 | 21.3% · P 100% | 29.8% · P 93.3% | 29.8% · P 93.3% |
| private app, key B | 36 | 27.8% · P 100% | 38.9% · P 93.3% | 38.9% · P 93.3% |
| codemod/codemod (Rust) | 33 | 0% | 0% | 0% |
| sigstore-js | 151 | 44.4% · P 98.5% | 51.7% · P 98.7% | 51.7% · P 98.7% |
| python-tuf | 55 | 1.8% · P 100% | 1.8% · P 100% | 1.8% · P 100% |
| cargo-binstall (Rust) | 15 | 0% | 0% | 0% |
| **held-out** fastapi-template | 0 | 0 found, **3 false findings** | 0 found, **3 false findings** (blind) | 0 found, 0 false (not blind) |
| **held-out** hackathon-starter | 14 | 7.1% · P 100% | **7.1% · P 100%** (blind) | 7.1% · P 100% |
| **held-out** gws-cli (Rust) | 7 | 0% | **0%** (blind) | 0% |

`P` counts every unexplained detection against the workflow. Per-stage tables: `results/<stage>/scores.md`.

Read this table with four facts in mind:

1. **Rust is 0% by design.** Rust, Go and Java get "text match, not verified" candidates and never a finding. The
   Rust positives are pointed at, not found: codemod/codemod 69.7% and cargo-binstall 46.7% of positives have a
   candidate or text match at the line.
2. **Library coverage comes from ecosystem lists, not from the targets.** Not modeled: octokit, better-auth,
   pkijs, @peculiar/*, openid-client, tuf-js, securesystemslib, @simplewebauthn, yup-oauth2. That explains all
   of python-tuf (securesystemslib) and 13 of hackathon-starter's 14 positives (@simplewebauthn, a Pug template,
   nodemailer TLS).
3. **No false findings on any negative repository or any dev key, and no over-claims** (the workflow never called
   code-determined what a key says is not) at any stage. The only false findings were the blind held-out ones on
   fastapi-template (below).
4. **The keys are small and mostly single-labeler**; ±15% on recall is a fair reading.

## Held-out, in detail (read after scoring)

- **fastapi-template, 3 false findings at the frozen stage (blind).** `pyjwt.decode(..., algorithms=[security.ALGORITHM])`
  and two `encode` calls: `ALGORITHM = "HS256"` lives in another module and is read as a module attribute
  (`from app.core import security`). The frozen workflow did not follow `module.CONSTANT`, so it reported three
  JWT uses with an unknown algorithm; they are HMAC. A generic defect, fixed after the held-out score (Python
  module-attribute constants). The release run has 0 false findings there. **Not blind.**
- **hackathon-starter, 1 of 14.** Found: `generateKeyPairSync` in `controllers/webauthn.js`. Missed: 10
  @simplewebauthn calls (not in the library table), 2 in Pug templates (not covered; the frozen stage did not
  list Pug as a language, fixed in release: HTML and template languages now show as "not covered"), 1 mongoose
  schema field, 1 nodemailer TLS option.
- **gws-cli, 0 of 7.** Rust (yup-oauth2, reqwest/rustls): 3 are text matches or candidates at the line, 4 are
  missed.

## Mutation suite (121 cases)

A suite of 121 tiny repositories, each a base case and a mutation of it (aliases, constants in another file,
helpers, environment values, barrels, lookalikes, async forms, CommonJS): 99 TypeScript/JavaScript cases and
22 Rust. **The suite is not published:** several of its base cases are reduced from private application code.

| Run | Pass | Dropped | Listed | Not determined | False finding | Not listed |
|---|---|---|---|---|---|---|
| **baseline (blind)** | **86** | 19 | 12 | 1 | 1 | 2 |
| frozen = release | 89 | 3 | 27 | 0 | 0 | 2 |

At release, every TypeScript/JavaScript case passes except the 10 built on octokit, which is not in the library
table (9 listed as "handed key material", 1 dropped). The 22 Rust cases are text matches only (18 listed,
2 dropped, 2 not listed). The three baseline TS/JS failures and their generic fixes: a key-type guard in an
outer function of a callback, `this.signer.sign()` with the field assigned in the constructor, and a KMS
algorithm from the environment that must stay a marker. Rust drops went from 17 to 2 by marking sign/verify
calls in files that use a crypto crate (still text matches).

## Negative repositories

| Repository | Findings, every stage | Listed |
|---|---|---|
| brix/crypto-js @ `ac34a5a5` | **0** | 128 lookalikes |
| RustCrypto/MACs @ `753c4b6c` | **0** | 0 text matches (MAC crates are not in the crate list) |
| expressjs/cookie-parser @ `1f2a3a20` | **0** | 2 lookalikes |

## Determinism, targets untouched, safety

- **Targets untouched:** on every run, on every target, at every stage, HEAD, the index and
  `git status --porcelain --ignored` were identical before and after (`results/*/runs.tsv`, column `untouched`).
  Dry runs only. The workflow has no write, shell, http or AI step.
- **Two runs, identical output:** at the frozen stage, 11 of 11 targets were byte-identical. At release, 10 of 11.
  On the private app the **findings and every listing are identical**, but one counter differs
  (`definition (into repository module): followed` 10782 vs 10781). That is codemod 2.0, not the workflow: about
  one `definition()` of an imported name in 30,000 stops at the import on one run and follows it on another.
  Asking again in the same run gives the same answer; a retry was tried and removed because it doubled the time
  and fixed nothing. In six release runs on the private app, findings and listings were identical in 6 of 6 and
  the whole output in 4 of 6 (the counter read 10782 four times, 10781 and 10780 once each):
  `results/release/determinism-private-app.txt`. The baseline stage, which had separate TypeScript, TSX and
  JavaScript steps, was worse (2 of 11 differed), because imports that point at files outside a step's selection
  resolve differently from run to run. One combined JS/TS step fixed that.
- **No network, no secrets:** no `http`, `shell` or AI steps. Key and secret files are excluded from every
  `forEachFile` by glob, so they are never read (fixture test `coverage-cases` checks this). Quoted source text in
  evidence is redacted (long strings, key-like runs, PEM blocks). A leak scan (`eval/leak-scan.mjs`) of all 22
  release outputs against 4,145 key-like literals taken from the targets' own files, plus PEM and JWT shapes,
  found **0 hits**.
- **Factory format:** the findings and coverage ledger (`pqc-report/factory/`, written on every run) pass the pinned upstream
  validators on all 11 targets and all 4 fixtures.

## Runtime

Wall time of one run, and peak RSS. The frozen stage ran on a quiet machine. The release stage ran while other
jobs held the load average near 32, so its times are inflated (the private app took 68 s, and one run 1,117 s).

| Target | Files | frozen | Peak RSS |
|---|---|---|---|
| private app | 5,053 | 36.6 s | 349 MiB |
| codemod/codemod | 1,571 | 5.1 s | 175 MiB |
| python-tuf | 171 | 2.3 s | 419 MiB |
| sigstore-js | 412 | 1.7 s | 105 MiB |
| cargo-binstall | 282 | 0.9 s | 82 MiB |
| held-out, negatives | ≤253 | 0.3–2.0 s | ≤278 MiB |

## What Codemod 2.0 could not do, concretely

1. **No dataflow, types or call graph.** Only `definition()` and `references()`. A key that arrives as a
   parameter (`key.export()`, `key.sign()` on a `KeyObject` argument) cannot be classified, so it is a
   lookalike. Values built at run time stop the trace. Reach is one level: `references()` on the enclosing
   function's name.
2. **Python `definition()` stays inside one file** (probe: `from .consts import ALG`, then `definition()` of `ALG`
   lands on the import). Cross-module names and constants are followed by reading the other module with
   `codemod/files` and parsing it. Python `references()` is file-scope too.
3. **Imports of packages stop at the import specifier, reported as `kind: "local"`** (the types say `"import"`).
   A barrel is followed only by calling `definition()` a second time, on the name inside the import specifier.
   The workflow reads the import statement itself to get the module.
4. **Workspace analysis is per `forEachFile` selection and not fully deterministic** (see Determinism).
5. **`codemod/files` cannot be used from module-level helpers.** The 2.0 bundler rejects `files` outside a
   step's lexical scope, so the reader is passed in from the callback.
6. **Grammar-specific rule kinds throw** (`interpolation` in a TS rule: "`rule` is not configured correctly"), and
   a duplicate `const` was reported as "invalid redefinition of lexical identifier at workflow.js:3512" with no
   source position while `workflow validate` said the workflow builds. Found by bisecting.
7. **Rust, Go and Java got no semantic pass** by scope decision. Whether 2.0's Rust `definition()` would carry
   one was not tested.

## Remaining gaps

- Libraries outside the tables (above) are listed, not found. The lookalike and unmodeled-import lists are the
  to-do list.
- A key-object method on a reviewed key is its own finding and needs its own review entry (the Factory output
  folds it into the maker's record).
- `confirmed` needs a review file. The only one here is upstream's sample judgment for its sample target.
- Held-out keys are tiny (0, 14 and 7 positives). fastapi-template's key has no positives at all.

## Files

`results/<stage>/scores.md` (aggregate scores per key, negatives, validator results), `results/<stage>/runs.tsv`
(times, identical, untouched) and `results/release/determinism-private-app.txt`. Public targets are cloned by
`eval/clone-targets.sh` at the commits in `eval/targets.tsv`.
