/**
 * # pqc-audit: where does this repository use public-key cryptography?
 *
 * A read-only audit, written against the published `codemod@2.0.0` APIs only. It lists every place a
 * repository uses (or configures) RSA, ECDSA, EdDSA, ECDH, finite-field DH or DSA, the public-key
 * algorithms a large quantum computer breaks, and says how much of each the code itself decides.
 *
 * - **JavaScript, TypeScript and Python** get semantic checks: every call is followed with
 *   `node.definition()` (and the import or `require` it lands on) to the library it really reaches,
 *   through aliases, re-exports, destructuring and constants defined in other files. A local function
 *   that is merely called `sign()` is `rejected`, not reported.
 * - **Rust, Go, Java and config files** (nginx, sshd, TLS, KMS settings, CI and shell command lines)
 *   get pattern-level candidates. Every one is labeled "text match, not verified" and is never
 *   upgraded to a finding.
 * - **Every other language** shows up in the coverage section as "not covered", with its file and
 *   candidate counts. Nothing vanishes.
 *
 * Verdicts: `confirmed` only when the code fixes both the algorithm and the key size **and** an
 * optional review file supplies the severity; otherwise `needs_validation`. A call that only looks
 * like crypto and resolves to the repository's own code is `rejected`. Evidence level is always `code`.
 *
 * It never changes a file that is already in the target: it only adds its report under `pqc-report/`
 * (`report.html`, `REPORT.md`, `findings.json`, a CycloneDX `cbom.json`, and in `factory/` findings
 * and a coverage ledger in the schema of Factory-AI/migrate-post-quantum), and on a later run rewrites
 * those files. Nothing is fetched, no AI is asked, no environment is read, key or
 * secret files are listed by name and never opened, and `pqc-report/` itself is never scanned. The
 * run's output is a short summary (`--param output=full` returns the whole result instead).
 *
 * The first-pass line patterns, the library lists and the findings and ledger schema come from
 * [Factory-AI/migrate-post-quantum](https://github.com/Factory-AI/migrate-post-quantum) at
 * `6f636d23bbcb2585ba2bcef72fcd117725a4a403` (MIT License, Copyright (c) Factory AI). The library API
 * tables are written from each library's documented API.
 *
 * ```
 * cd <repo> && npx codemod@next @codemod/pqc-audit \
 *   [--param name=<repo name>] [--param review=<path in repo>]
 * ```
 */
import { parse } from "codemod/ast-grep";
import { files } from "codemod/files";
import { fail, forEachFile, step, type WorkflowContext } from "codemod/workflow";

/** Parameters, all optional. */
interface Params {
  /** Repository name used in the report and the findings' scope. Default: the target's directory name. */
  name?: string;
  /** Coverage unit id in the Factory format. Default: `repo/<name>`. */
  unit?: string;
  /** `summary` (default): the run's output is a short summary. `full`: the whole result, for scripts and tests. */
  output?: string;
  /** Path, inside the target, of a review file that rates code-determined findings. Default: `.pqc-review.json` when present. */
  review?: string;
  /** Review entries given inline, as JSON, instead of a file. */
  reviewJson?: unknown;
  /** Extra globs to leave out of every step. */
  exclude?: string | string[];
  /** Date (YYYY-MM-DD) recorded in the CBOM and report. Omitted by default so two runs are identical. */
  asOf?: string;
}

/**
 * The audit, step by step. Each step either lists something or checks something; the body at the
 * end only sorts and formats what the steps found.
 */
export default async function pqcAudit(ctx: WorkflowContext<Params>) {
  const params = ctx.params ?? {};
  const name = String(params.name ?? ctx.target.split(/[\\/]/).filter(Boolean).pop() ?? "target");
  const unit = String(params.unit ?? `repo/${name.toLowerCase().replace(/[^a-z0-9._-]+/g, "-")}`);
  const userExclude = params.exclude === undefined ? [] : Array.isArray(params.exclude) ? params.exclude.map(String) : [String(params.exclude)];
  const neverOpen = [...SECRET_AND_KEY_GLOBS, ...IGNORED_DIRECTORY_GLOBS, `${REPORT_DIR}/**`, ...userExclude];

  const listing = await step("List every file, and name the key and secret files without opening them", () => {
    const all = files.list("**/*").filter((path) => !isIgnoredDirectory(path) && !path.startsWith(`${REPORT_DIR}/`)).sort();
    const keyAndSecretFiles = all
      .filter((path) => isSecretFile(path) || isKeyFile(path))
      .map((path) => ({ file: path, kind: isSecretFile(path) ? "secret file (by name)" : "key, certificate or keystore file (by name)" }));
    return { all, keyAndSecretFiles };
  });

  const lines = await step(
    "Find every line that might use public-key crypto",
    forEachFile({ include: TEXT_FILE_GLOBS, exclude: neverOpen }, (file) => {
      if (file.text.length > MAX_FILE_BYTES) return { file: file.path, skipped: "larger than 2 MB", candidates: [], suppressed: 0, privateKeyBlocks: [] };
      return { file: file.path, skipped: null, ...upstreamCandidates(file.path, file.text) };
    }),
  );

  const dependencies = await step(
    "Find crypto libraries declared in dependency manifests",
    forEachFile({ include: MANIFEST_GLOBS, exclude: neverOpen }, (file) => {
      const found = manifestLibraries(file.path, file.text);
      return found.length ? found : undefined;
    }),
  );

  const javascriptAndTypescript = await step(
    "Check which JavaScript and TypeScript calls really reach a crypto library",
    forEachFile({ include: ["**/*.ts", "**/*.mts", "**/*.cts", "**/*.tsx", "**/*.js", "**/*.cjs", "**/*.mjs", "**/*.jsx"], exclude: neverOpen, semanticAnalysis: "workspace" }, (file) => analyzeJsFile(file.path, file.text, jsLanguageOf(file.path), files)),
  );
  const python = await step(
    "Check which Python calls really reach a crypto library",
    forEachFile({ include: ["**/*.py", "**/*.pyi"], exclude: neverOpen, language: "python", semanticAnalysis: "workspace" }, (file) => analyzePythonFile(file.path, file.text, files)),
  );

  const textMatches = await step(
    "Mark Rust, Go, Java and config lines that look like crypto (text match, not verified)",
    forEachFile({ include: TEXT_MATCH_GLOBS, exclude: neverOpen }, (file) => {
      const found = textMatchCandidates(file.path, file.text);
      return found.length ? { file: file.path, found } : undefined;
    }),
  );

  const review = await step("Read the optional review file that rates confirmed findings", () => {
    if (params.reviewJson !== undefined) return { source: "--param reviewJson", data: params.reviewJson as any, error: null };
    const path = String(params.review ?? ".pqc-review.json");
    if (isSecretFile(path) || isKeyFile(path)) return { source: path, data: null, error: "refused: looks like a key or secret file" };
    if (!files.exists(path)) return { source: path, data: null, error: params.review ? "not found" : null };
    try {
      return { source: path, data: JSON.parse(files.read(path)), error: null };
    } catch (error) {
      return { source: path, data: null, error: `not JSON: ${String(error).slice(0, 120)}` };
    }
  });

  const semanticRuns = { javascriptAndTypescript, python };
  const audit = assembleAudit({ name, unit, listing, lines, dependencies: dependencies.outputs.flat(), semanticRuns, textMatches: textMatches.outputs, review });
  const report = renderReport(audit, params.asOf ?? null);
  const cbom = renderCbom(audit, params.asOf ?? null);
  const result: Record<string, unknown> = { ...audit, report, cbom };
  result.factory = renderFactory(audit);
  const full = JSON.parse(JSON.stringify(result));

  // The report files. Only paths under pqc-report/ are ever written: existing ones are rewritten
  // (forEachFile + file.write), missing ones created (files.create). Nothing else in the target changes.
  const { report: _report, cbom: _cbom, factory, ...findings } = full;
  const json = (v: unknown) => `${JSON.stringify(v, null, 2)}\n`;
  const outputs: Record<string, string> = {
    [`${REPORT_DIR}/report.html`]: renderHtml(full),
    [`${REPORT_DIR}/REPORT.md`]: report,
    [`${REPORT_DIR}/findings.json`]: json(findings),
    [`${REPORT_DIR}/cbom.json`]: json(full.cbom),
  };
  outputs[`${REPORT_DIR}/factory/findings.json`] = json(factory.findings);
  outputs[`${REPORT_DIR}/factory/coverage-ledger.json`] = json(factory.ledger);
  await step(
    `Update the report files already in ${REPORT_DIR}/`,
    forEachFile({ include: [`${REPORT_DIR}/**`] }, (file) => {
      const want = outputs[file.path];
      if (want === undefined || file.text === want) return undefined;
      file.write(want);
      return file.path;
    }),
  );
  const written = await step(`Write the report files that are not in ${REPORT_DIR}/ yet`, () => {
    const stale: string[] = [];
    for (const [path, text] of Object.entries(outputs)) {
      if (!files.exists(path)) files.create(path, text);
      else if (files.read(path) !== text) stale.push(path);
    }
    return { stale };
  });

  const s = full.summary;
  const summary = {
    confirmed: s.findings.confirmed,
    needsValidation: s.findings.needs_validation,
    rejected: s.findings.rejected,
    byFamily: s.byFamily,
    textMatches: s.textMatches,
    report: `${REPORT_DIR}/report.html`,
  };
  if (written.stale.length) {
    fail(`could not update ${written.stale.join(", ")}: is ${REPORT_DIR}/ in your .gitignore? In codemod 2.0 a workflow cannot rewrite files .gitignore hides: take it out of .gitignore, or delete ${REPORT_DIR}/, and run again`, { output: summary });
  }
  const families = Object.entries(s.byFamily).map(([k, n]) => `${k} ${n}`).join(", ") || "no public-key use found";
  console.log(`${s.findings.needs_validation} need validation, ${s.findings.confirmed} confirmed, ${s.findings.rejected} rejected · ${families} · ${s.textMatches} text matches · open ${REPORT_DIR}/report.html`);
  return params.output === "full" ? full : summary;
}

/** Where the report goes, in the target. Never scanned. */
const REPORT_DIR = "pqc-report";

/* ================================================================================================ */
/* Files: what is read, what is never opened, what is ignored                                       */
/* ================================================================================================ */

/** Upstream's limit: files larger than this are counted, not read. */
const MAX_FILE_BYTES = 2 * 1024 * 1024;

/** Directories upstream ignores (dependencies, build output, VCS). */
const IGNORED_DIRECTORIES = [".git", "node_modules", "vendor", "dist", "build", "out", "target", ".venv", "venv", "__pycache__", ".next", ".turbo", "coverage", ".terraform", ".tox", ".mypy_cache", ".pytest_cache"];
/** Globs for {@link IGNORED_DIRECTORIES}, for `forEachFile`'s `exclude`. */
const IGNORED_DIRECTORY_GLOBS = IGNORED_DIRECTORIES.map((dir) => `**/${dir}/**`);

/** Secret files (upstream's list): listed by name, never opened. */
const SECRET_FILE = "(^|/)(\\.env(\\.[^/]*)?|\\.npmrc|\\.netrc|\\.pypirc|\\.htpasswd|[^/]*\\.tfvars(\\.json)?|[^/]*\\.tfstate(\\.backup)?|credentials(\\.json)?|secrets?\\.(ya?ml|json|env|toml))$";
/** Key, certificate and keystore files (upstream's list, plus `.pub` and SSH key names): listed by name, never opened. */
const KEY_FILE = "(\\.(pem|key|crt|cer|der|p12|pfx|jks|keystore|pub|asc|gpg|p8)|(^|/)id_(rsa|dsa|ecdsa|ed25519)(\\.pub)?)$";
/** Globs that keep {@link SECRET_FILE} and {@link KEY_FILE} files out of every step. */
const SECRET_AND_KEY_GLOBS = [
  "**/.env", "**/.env.*", "**/.npmrc", "**/.netrc", "**/.pypirc", "**/.htpasswd", "**/*.tfvars", "**/*.tfvars.json", "**/*.tfstate", "**/*.tfstate.backup",
  "**/credentials", "**/credentials.json", "**/secret.*", "**/secrets.*",
  "**/*.pem", "**/*.key", "**/*.crt", "**/*.cer", "**/*.der", "**/*.p12", "**/*.pfx", "**/*.jks", "**/*.keystore", "**/*.pub", "**/*.asc", "**/*.gpg", "**/*.p8",
  "**/id_rsa", "**/id_dsa", "**/id_ecdsa", "**/id_ed25519",
];

/** Text files the line scan reads: source code, configuration, scripts and docs. */
const TEXT_FILE_GLOBS = [
  "**/*.{js,cjs,mjs,jsx,ts,tsx,mts,cts,py,pyi,go,rs,java,kt,kts,scala,groovy,rb,php,cs,swift,c,h,cc,cpp,hpp,m,mm,ex,exs,erl,dart,lua,pl,sol,vue,svelte,astro}",
  "**/*.{html,htm,pug,ejs,hbs,handlebars,njk,jinja,j2,erb}",
  "**/*.{json,yaml,yml,toml,ini,cfg,conf,cnf,properties,xml,tf,hcl,sh,bash,zsh,ps1,md,mdx,rst,txt,gradle,env.example,service,nix}",
  "**/{Dockerfile,Containerfile,Makefile,makefile,GNUmakefile,Justfile,justfile,Procfile,Gemfile,Pipfile,sshd_config,ssh_config,nginx.conf,httpd.conf,haproxy.cfg,go.mod,go.sum,Cargo.lock,yarn.lock,poetry.lock,uv.lock,pnpm-lock.yaml,package-lock.json}",
  "**/Dockerfile.*",
  "**/*.{mk,dockerfile}",
];

/** Dependency manifests (upstream's list). Lock files only contribute library names. */
const MANIFEST_GLOBS = [
  "**/package.json", "**/package-lock.json", "**/npm-shrinkwrap.json", "**/yarn.lock", "**/pnpm-lock.yaml", "**/bun.lock",
  "**/requirements*.txt", "**/pyproject.toml", "**/poetry.lock", "**/uv.lock", "**/Pipfile", "**/Pipfile.lock", "**/setup.py", "**/setup.cfg",
  "**/go.mod", "**/go.sum", "**/Cargo.toml", "**/Cargo.lock", "**/pom.xml", "**/build.gradle", "**/build.gradle.kts", "**/Gemfile", "**/Gemfile.lock",
];

/** Files the pattern-level pass reads: Rust, Go and Java sources, config files, scripts and CI. */
const TEXT_MATCH_GLOBS = [
  "**/*.{rs,go,java,kt,kts}",
  "**/*.{conf,cnf,cfg,ini,yaml,yml,toml,tf,hcl,properties,xml,service}",
  "**/*.{sh,bash,zsh,ps1,mk}",
  "**/{Dockerfile,Containerfile,Makefile,makefile,GNUmakefile,Justfile,justfile,sshd_config,ssh_config,nginx.conf,httpd.conf,haproxy.cfg}",
  "**/Dockerfile.*",
];

/** Languages by file extension, and how far the audit goes for each. */
const LANGUAGES: Record<string, { language: string; coverage: "semantic" | "text match" | "config" | "not covered" }> = {
  ts: { language: "TypeScript", coverage: "semantic" }, mts: { language: "TypeScript", coverage: "semantic" }, cts: { language: "TypeScript", coverage: "semantic" },
  tsx: { language: "TSX", coverage: "semantic" },
  js: { language: "JavaScript", coverage: "semantic" }, cjs: { language: "JavaScript", coverage: "semantic" }, mjs: { language: "JavaScript", coverage: "semantic" }, jsx: { language: "JavaScript", coverage: "semantic" },
  py: { language: "Python", coverage: "semantic" }, pyi: { language: "Python", coverage: "semantic" },
  rs: { language: "Rust", coverage: "text match" }, go: { language: "Go", coverage: "text match" }, java: { language: "Java", coverage: "text match" },
  kt: { language: "Kotlin", coverage: "not covered" }, kts: { language: "Kotlin", coverage: "not covered" }, scala: { language: "Scala", coverage: "not covered" }, groovy: { language: "Groovy", coverage: "not covered" },
  rb: { language: "Ruby", coverage: "not covered" }, php: { language: "PHP", coverage: "not covered" }, cs: { language: "C#", coverage: "not covered" }, swift: { language: "Swift", coverage: "not covered" },
  c: { language: "C", coverage: "not covered" }, h: { language: "C/C++ header", coverage: "not covered" }, cc: { language: "C++", coverage: "not covered" }, cpp: { language: "C++", coverage: "not covered" }, hpp: { language: "C++", coverage: "not covered" },
  m: { language: "Objective-C", coverage: "not covered" }, mm: { language: "Objective-C++", coverage: "not covered" }, ex: { language: "Elixir", coverage: "not covered" }, exs: { language: "Elixir", coverage: "not covered" },
  erl: { language: "Erlang", coverage: "not covered" }, dart: { language: "Dart", coverage: "not covered" }, lua: { language: "Lua", coverage: "not covered" }, pl: { language: "Perl", coverage: "not covered" },
  sol: { language: "Solidity", coverage: "not covered" }, vue: { language: "Vue", coverage: "not covered" }, svelte: { language: "Svelte", coverage: "not covered" },
  html: { language: "HTML (inline scripts)", coverage: "not covered" }, htm: { language: "HTML (inline scripts)", coverage: "not covered" }, pug: { language: "Pug template", coverage: "not covered" }, ejs: { language: "EJS template", coverage: "not covered" },
  hbs: { language: "Handlebars template", coverage: "not covered" }, handlebars: { language: "Handlebars template", coverage: "not covered" }, njk: { language: "Nunjucks template", coverage: "not covered" },
  jinja: { language: "Jinja template", coverage: "not covered" }, j2: { language: "Jinja template", coverage: "not covered" }, erb: { language: "ERB template", coverage: "not covered" }, astro: { language: "Astro", coverage: "not covered" },
  conf: { language: "config", coverage: "config" }, cnf: { language: "config", coverage: "config" }, cfg: { language: "config", coverage: "config" }, ini: { language: "config", coverage: "config" },
  yaml: { language: "YAML", coverage: "config" }, yml: { language: "YAML", coverage: "config" }, toml: { language: "TOML", coverage: "config" }, tf: { language: "Terraform", coverage: "config" }, hcl: { language: "HCL", coverage: "config" },
  xml: { language: "XML", coverage: "config" }, properties: { language: "config", coverage: "config" }, sh: { language: "shell", coverage: "config" }, bash: { language: "shell", coverage: "config" }, zsh: { language: "shell", coverage: "config" },
  ps1: { language: "PowerShell", coverage: "config" }, mk: { language: "Makefile", coverage: "config" }, service: { language: "config", coverage: "config" },
};

/** The parser language of a JavaScript-family file, by extension. */
function jsLanguageOf(path: string): string {
  const ext = extensionOf(path);
  return ext === "tsx" ? "tsx" : ["ts", "mts", "cts"].includes(ext) ? "typescript" : "javascript";
}

/** Whether a path is inside an ignored directory. */
function isIgnoredDirectory(path: string): boolean {
  return path.split("/").slice(0, -1).some((part) => IGNORED_DIRECTORIES.includes(part));
}
/** Whether a path names a secret file (never opened). */
function isSecretFile(path: string): boolean {
  return new RegExp(SECRET_FILE).test(path);
}
/** Whether a path names a key, certificate or keystore file (never opened). */
function isKeyFile(path: string): boolean {
  return new RegExp(KEY_FILE).test(path);
}
/** The lower-case extension of a path, or the file name for extension-less files. */
function extensionOf(path: string): string {
  const base = path.split("/").pop() ?? path;
  const dot = base.lastIndexOf(".");
  return dot > 0 ? base.slice(dot + 1).toLowerCase() : base;
}

/* ================================================================================================ */
/* Step 2: upstream's first-pass line patterns (Factory-AI/migrate-post-quantum @ 6f636d23, MIT)    */
/* ================================================================================================ */

/**
 * Upstream's `crypto-patterns.json` patterns, unchanged. A match is a place to read, never a finding.
 * Candidates carry file, line, pattern and family only: no text from the file.
 */
const UPSTREAM_PATTERNS: { id: string; family: string; regex: string }[] = [
  { id: "rsa", family: "RSA", regex: "(?<![A-Za-z0-9])(RSA|Rsa|rsa)(?![a-z])|(?<![A-Za-z0-9])[RP]S(256|384|512)(?![A-Za-z0-9])|PKCS1|OAEP|RSASSA|rsa-sha2-(256|512)|modulusLength" },
  { id: "ecdsa", family: "ECDSA", regex: "ECDSA|Ecdsa|ecdsa|(?<![A-Za-z0-9])ES(256K?|384|512)(?![A-Za-z0-9])|secp(256|384|521)[rk]1|prime256v1|(?<![A-Za-z0-9])P-(256|384|521)(?![0-9])|nistp(256|384|521)|elliptic\\.P(224|256|384|521)|NIST_P(256|384|521)" },
  { id: "ecdh", family: "ECDH", regex: "ECDHE?(?![A-Za-z])|ecdh|createECDH|[Xx]25519|[Cc]urve25519|(?<![A-Za-z0-9])[Xx]448(?![0-9])" },
  { id: "eddsa", family: "EdDSA", regex: "[Ee][Dd]25519|EdDSA|eddsa|(?<![A-Za-z0-9])[Ee]d448" },
  { id: "dh", family: "DH", regex: "[Dd]iffie-?[Hh]ellman|(?<![A-Za-z0-9])DHE(?![A-Za-z])|ffdhe(2048|3072|4096|6144|8192)|dhparam|DH_generate|(?<![A-Za-z0-9])modp\\d+" },
  { id: "dsa", family: "DSA", regex: "(?<![A-Za-z0-9-])DSA(?![A-Za-z])|ssh-dss|(?<![A-Za-z0-9])DSS(?![A-Za-z])" },
  { id: "tls-config", family: "unknown", regex: "ssl_protocols|ssl_ciphers|ssl_ecdh_curve|ssl_conf_command|SSLCipherSuite|SSLProtocol|SSLOpenSSLConfCmd|CipherSuites|CurvePreferences|MinVersion|tls\\.Config|minVersion|ecdhCurve|secureProtocol|SSLContext|ssl_context|set_ciphers|set_ecdh_curve|TLSv1(\\.[0-3])?|TLS_(ECDHE|RSA|DHE|ECDH)_[A-Z0-9_]+|ssl_policy|ssl-policy|ELBSecurityPolicy|minimum_tls_version|min_tls_version|tls_min_version" },
  { id: "ssh-config", family: "unknown", regex: "KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|(?<![A-Za-z])HostKey\\s|authorized_keys|known_hosts|ssh-keygen|ssh-(rsa|ed25519)|ecdsa-sha2-nistp" },
  { id: "token-signing", family: "unknown", regex: "(?<![A-Za-z])(JWT|jwt|JWS|JWE)(?![A-Za-z])|jsonwebtoken|(?<![A-Za-z0-9])jose(?![A-Za-z])|[Jj][Ww][Tt]\\.(sign|verify|encode|decode)|PyJWT|(?<![A-Za-z])JWKS?(?![A-Za-z])|jwks_uri|[\"']alg[\"']\\s*:|id_token_signing_alg|signing_alg|(?<![A-Za-z0-9])HS(256|384|512)(?![A-Za-z0-9])" },
  { id: "saml-xmlsig", family: "unknown", regex: "[Ss][Aa][Mm][Ll]|xmldsig|SignatureMethod|(rsa|ecdsa)-sha(1|256|384|512)|xmlsec" },
  { id: "certificates", family: "unknown", regex: "[Xx]509|BEGIN CERTIFICATE|certbot|cert-manager|(?<![A-Za-z])acme(?![A-Za-z])|keyAlgorithm|key_algorithm|tls_private_key|tls_self_signed_cert|aws_acm_certificate|CertificateRequest|\\.(pem|crt|cer|p12|pfx|jks)(?![A-Za-z0-9])" },
  { id: "kms-hsm", family: "unknown", regex: "aws_kms_key|customer_master_key_spec|key_spec|KeySpec|RSA_(2048|3072|4096)|ECC_NIST_P(256|384|521)|ECC_SECG_P256K1|google_kms_crypto_key|EC_SIGN_|RSA_SIGN_|RSA_DECRYPT_|azurerm_key_vault_key|CloudHSM|(?<![A-Za-z])HSM(?![A-Za-z])|PKCS#?11|pkcs11" },
  { id: "code-signing", family: "unknown", regex: "cosign|sigstore|(?<![A-Za-z])(gpg|GPG)(?![a-z])|codesign|signtool|notarytool|minisign|jarsigner|apksigner|SIGNING_KEY|sign-blob|attest-build-provenance" },
  { id: "vpn", family: "unknown", regex: "[Ww]ire[Gg]uard|[Ii][Pp][Ss]ec|IKEv[12]|strongswan|[Oo]pen[Vv][Pp][Nn]|tailscale|(?<![A-Za-z])ike\\s*=|(?<![A-Za-z])esp\\s*=" },
  { id: "release-and-identity", family: "unknown", regex: "id-token:\\s*write|attestations:\\s*write|[Tt]rusted [Pp]ublish|gh-action-pypi-publish|twine upload|npm publish|--provenance|cargo publish|docker/login-action|gh release (create|upload)|softprops/action-gh-release|commit\\.gpgsign|gpgsign|signingkey" },
  { id: "network-client", family: "unknown", regex: "^\\s*(import|from) (requests|httpx|aiohttp|urllib3|websockets|grpc|boto3)(\\s|\\.|$)|require\\(['\"](node:)?(axios|node-fetch|undici|ws|got|https|http2|tls|@grpc/grpc-js)['\"]\\)|from ['\"](node:)?(axios|node-fetch|undici|ws|got|https|http2|tls|@grpc/grpc-js)['\"]|\"net/http\"|reqwest::|(?<![A-Za-z0-9_.])fetch\\(" },
  { id: "corporate-systems", family: "unknown", regex: "(?<![A-Za-z])(DKIM|dkim)(?![A-Za-z])|_domainkey|S/MIME|(?<![A-Za-z])smime|FileVault|BitLocker|(?<![A-Za-z])LUKS(?![A-Za-z])|(?<![A-Za-z])jamf|[Ii]ntune|(?<![A-Za-z])kandji" },
  { id: "post-quantum", family: "post-quantum", regex: "ML-?KEM|[Mm]lkem|MLKEM|[Kk]yber|ML-?DSA|[Mm]ldsa|MLDSA|[Dd]ilithium|SLH-?DSA|[Ss]lhdsa|SPHINCS|[Ss]phincs|sntrup761|X25519Kyber768|liboqs|(?<![A-Za-z])oqs(?![A-Za-z])|(?<![A-Za-z])LMS(?![A-Za-z])|XMSS|FN-DSA|(?<![A-Za-z])HQC(?![A-Za-z])" },
  { id: "symmetric-hash-review", family: "symmetric", regex: "(?<![A-Za-z0-9])(MD5|md5)(?![A-Za-z0-9])|SHA-?1(?![0-9])|(?<![A-Za-z0-9])sha1(?![0-9])|3DES|(?<![A-Za-z0-9])DES(?![A-Za-z])|des-ede3?|(?<![A-Za-z0-9])RC4(?![A-Za-z0-9])|(AES|aes)[-_]?128" },
  { id: "crypto-api", family: "unknown", regex: "require\\(['\"](node:)?crypto['\"]\\)|from ['\"](node:)?crypto['\"]|node-forge|crypto-js|tweetnacl|libsodium|@noble/|from cryptography|import cryptography|from Crypto|import nacl|paramiko|[\"']crypto/(rsa|ecdsa|ecdh|ed25519|elliptic|tls|x509|dsa)[\"']|golang\\.org/x/crypto|(?<![A-Za-z])openssl(?![A-Za-z])|OpenSSL|ring::|rustls|[Bb]ouncy[Cc]astle|java\\.security|javax\\.crypto|System\\.Security\\.Cryptography|crypto\\.subtle|subtle\\.(generateKey|sign|verify|encrypt|decrypt|deriveKey|deriveBits|importKey)|import ssl|import hashlib|import hmac|generateKeyPair|createSign|createVerify|publicEncrypt|privateDecrypt|createHash|createHmac|createCipheriv" },
];

/** Upstream's limit: at most this many candidates per pattern per file; the rest are counted as suppressed. */
const MAX_PER_PATTERN_PER_FILE = 8;

/** One candidate location from the line patterns: never a finding. */
interface Candidate {
  file: string;
  line: number;
  pattern: string;
  family: string;
}

/** Upstream's line scan for one file: candidate locations, no excerpts; private-key blocks by location only. */
function upstreamCandidates(path: string, text: string) {
  const compiled = UPSTREAM_PATTERNS.map((p) => ({ ...p, re: new RegExp(p.regex) }));
  const lockFile = /(^|\/)[^/]*(lock|\.sum$|shrinkwrap)[^/]*$/.test(path);
  const candidates: Candidate[] = [];
  const privateKeyBlocks: number[] = [];
  const perPattern: Record<string, number> = {};
  let suppressed = 0;
  let inPrivateKey = false;
  const all = text.split(/\r?\n/);
  for (let i = 0; i < all.length; i++) {
    const line = all[i];
    if (inPrivateKey) {
      if (/-----END ([A-Z0-9 ]+ )?PRIVATE KEY-----/.test(line)) inPrivateKey = false;
      continue;
    }
    if (/-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----/.test(line)) {
      inPrivateKey = !/-----END ([A-Z0-9 ]+ )?PRIVATE KEY-----/.test(line);
      privateKeyBlocks.push(i + 1);
      continue;
    }
    if (lockFile || line.length > 4000) continue;
    for (const p of compiled) {
      if (!p.re.test(line)) continue;
      perPattern[p.id] = (perPattern[p.id] ?? 0) + 1;
      if (perPattern[p.id] <= MAX_PER_PATTERN_PER_FILE) candidates.push({ file: path, line: i + 1, pattern: p.id, family: p.family });
      else suppressed += 1;
    }
  }
  return { candidates, suppressed, privateKeyBlocks };
}

/* ================================================================================================ */
/* Step 3: crypto libraries in dependency manifests                                                 */
/* ================================================================================================ */

/**
 * Libraries whose main job is cryptography, by ecosystem: upstream's `crypto-patterns.json` list, plus
 * the cloud KMS SDKs (AWS, Google Cloud, Azure Key Vault) and the Python packages of the libraries the
 * Python table models.
 */
const MANIFEST_LIBRARIES: Record<string, string[]> = {
  npm: [
    "jsonwebtoken", "jose", "jws", "jwks-rsa", "node-forge", "crypto-js", "tweetnacl", "libsodium-wrappers", "@noble/curves", "@noble/ed25519", "@noble/secp256k1", "@noble/post-quantum",
    "elliptic", "node-rsa", "jsrsasign", "ssh2", "sshpk", "openpgp", "passport-saml", "@node-saml/node-saml", "xml-crypto", "secp256k1", "mlkem",
    "@aws-sdk/client-kms", "aws-sdk", "@google-cloud/kms", "@azure/keyvault-keys",
  ],
  pypi: [
    "cryptography", "pyjwt", "python-jose", "authlib", "pycryptodome", "pycryptodomex", "pynacl", "paramiko", "pyopenssl", "ecdsa", "rsa", "josepy", "python3-saml", "pysaml2", "liboqs-python", "pqcrypto",
    "boto3", "google-cloud-kms", "azure-keyvault-keys",
  ],
  go: ["golang.org/x/crypto", "github.com/golang-jwt/jwt", "github.com/go-jose/go-jose", "github.com/lestrrat-go/jwx", "github.com/cloudflare/circl", "filippo.io/age", "filippo.io/mlkem768", "github.com/ProtonMail/go-crypto", "github.com/open-quantum-safe/liboqs-go", "cloud.google.com/go/kms", "github.com/aws/aws-sdk-go-v2/service/kms", "github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"],
  cargo: ["ring", "rustls", "openssl", "aws-lc-rs", "rsa", "p256", "p384", "k256", "ed25519-dalek", "x25519-dalek", "jsonwebtoken", "ml-kem", "ml-dsa", "pqcrypto", "oqs", "aws-sdk-kms", "google-cloud-kms", "azure_security_keyvault_keys"],
  maven: ["org.bouncycastle", "bcprov", "com.nimbusds", "io.jsonwebtoken", "java-jwt", "org.conscrypt", "software.amazon.awssdk:kms", "com.google.cloud:google-cloud-kms", "com.azure:azure-security-keyvault-keys"],
  gem: ["jwt", "openssl", "rbnacl", "ed25519", "ruby-saml", "net-ssh", "aws-sdk-kms", "google-cloud-kms"],
};

/** Which ecosystem a manifest file belongs to. */
function manifestEcosystem(path: string): string | null {
  const base = path.split("/").pop() ?? "";
  if (/^(package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock)$/.test(base)) return "npm";
  if (/^(requirements.*\.txt|pyproject\.toml|poetry\.lock|uv\.lock|Pipfile|Pipfile\.lock|setup\.py|setup\.cfg)$/.test(base)) return "pypi";
  if (/^go\.(mod|sum)$/.test(base)) return "go";
  if (/^Cargo\.(toml|lock)$/.test(base)) return "cargo";
  if (/^(pom\.xml|build\.gradle(\.kts)?)$/.test(base)) return "maven";
  if (/^Gemfile(\.lock)?$/.test(base)) return "gem";
  return null;
}

/** A crypto library named in a manifest: file, line, ecosystem and library name. */
interface Dependency {
  file: string;
  line: number;
  ecosystem: string;
  library: string;
  lockFile: boolean;
}

/** Upstream's manifest match: the first line that names each library, in each manifest. */
function manifestLibraries(path: string, text: string): Dependency[] {
  const ecosystem = manifestEcosystem(path);
  if (!ecosystem) return [];
  const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const matchers = MANIFEST_LIBRARIES[ecosystem].map((library) => ({ library, re: new RegExp(`(^|[^A-Za-z0-9_.@-])${escape(library)}($|[^A-Za-z0-9_.-])`, ecosystem === "pypi" ? "i" : "") }));
  const seen = new Set<string>();
  const out: Dependency[] = [];
  const lockFile = /lock|\.sum$|shrinkwrap/.test(path.split("/").pop() ?? "");
  text.split(/\r?\n/).forEach((line, i) => {
    for (const m of matchers) {
      if (seen.has(m.library) || !m.re.test(line)) continue;
      seen.add(m.library);
      out.push({ file: path, line: i + 1, ecosystem, library: m.library, lockFile });
    }
  });
  return out;
}

/* ================================================================================================ */
/* Algorithm vocabulary: what an identifier in code says about the algorithm                        */
/* ================================================================================================ */

/** Public-key families, as the findings schema names them. */
type Family = "RSA" | "ECDSA" | "ECDH" | "EdDSA" | "DH" | "DSA" | "unknown";
/** What a public-key asset is used for, as the findings schema names it. */
type AssetFunction = "signature" | "key_exchange" | "public_key_encryption" | "other";

/** What an algorithm identifier says, as far as the identifier alone fixes it. */
interface IdAsset {
  family: Family;
  algorithm: string;
  bits: number | null;
  curve?: string;
  fn?: AssetFunction;
  symmetric?: boolean;
  postQuantum?: boolean;
}

/** Named curves: name in any common spelling → canonical name and size. */
const CURVES: Record<string, { curve: string; bits: number }> = {
  "p-256": { curve: "P-256", bits: 256 }, p256: { curve: "P-256", bits: 256 }, prime256v1: { curve: "P-256", bits: 256 }, secp256r1: { curve: "P-256", bits: 256 }, nistp256: { curve: "P-256", bits: 256 }, "nist p-256": { curve: "P-256", bits: 256 }, nist256p: { curve: "P-256", bits: 256 }, ecc_nist_p256: { curve: "P-256", bits: 256 },
  "p-384": { curve: "P-384", bits: 384 }, p384: { curve: "P-384", bits: 384 }, secp384r1: { curve: "P-384", bits: 384 }, nistp384: { curve: "P-384", bits: 384 }, "nist p-384": { curve: "P-384", bits: 384 }, nist384p: { curve: "P-384", bits: 384 }, ecc_nist_p384: { curve: "P-384", bits: 384 },
  "p-521": { curve: "P-521", bits: 521 }, p521: { curve: "P-521", bits: 521 }, secp521r1: { curve: "P-521", bits: 521 }, nistp521: { curve: "P-521", bits: 521 }, "nist p-521": { curve: "P-521", bits: 521 }, nist521p: { curve: "P-521", bits: 521 }, ecc_nist_p521: { curve: "P-521", bits: 521 },
  "p-224": { curve: "P-224", bits: 224 }, secp224r1: { curve: "P-224", bits: 224 }, nist224p: { curve: "P-224", bits: 224 }, "p-192": { curve: "P-192", bits: 192 }, secp192r1: { curve: "P-192", bits: 192 }, prime192v1: { curve: "P-192", bits: 192 }, nist192p: { curve: "P-192", bits: 192 },
  secp256k1: { curve: "secp256k1", bits: 256 }, "p-256k": { curve: "secp256k1", bits: 256 }, ecc_secg_p256k1: { curve: "secp256k1", bits: 256 },
  brainpoolp256r1: { curve: "brainpoolP256r1", bits: 256 }, brainpoolp384r1: { curve: "brainpoolP384r1", bits: 384 }, brainpoolp512r1: { curve: "brainpoolP512r1", bits: 512 },
};

/** JOSE algorithm names (RFC 7518, RFC 8037). */
const JWA: Record<string, IdAsset> = {
  RS256: { family: "RSA", algorithm: "RS256", bits: null, fn: "signature" }, RS384: { family: "RSA", algorithm: "RS384", bits: null, fn: "signature" }, RS512: { family: "RSA", algorithm: "RS512", bits: null, fn: "signature" },
  PS256: { family: "RSA", algorithm: "PS256", bits: null, fn: "signature" }, PS384: { family: "RSA", algorithm: "PS384", bits: null, fn: "signature" }, PS512: { family: "RSA", algorithm: "PS512", bits: null, fn: "signature" },
  ES256: { family: "ECDSA", algorithm: "ES256", bits: 256, curve: "P-256", fn: "signature" }, ES384: { family: "ECDSA", algorithm: "ES384", bits: 384, curve: "P-384", fn: "signature" },
  ES512: { family: "ECDSA", algorithm: "ES512", bits: 521, curve: "P-521", fn: "signature" }, ES256K: { family: "ECDSA", algorithm: "ES256K", bits: 256, curve: "secp256k1", fn: "signature" },
  EDDSA: { family: "EdDSA", algorithm: "EdDSA", bits: null, fn: "signature" },
  "RSA-OAEP": { family: "RSA", algorithm: "RSA-OAEP", bits: null, fn: "public_key_encryption" }, "RSA-OAEP-256": { family: "RSA", algorithm: "RSA-OAEP-256", bits: null, fn: "public_key_encryption" },
  "RSA-OAEP-384": { family: "RSA", algorithm: "RSA-OAEP-384", bits: null, fn: "public_key_encryption" }, "RSA-OAEP-512": { family: "RSA", algorithm: "RSA-OAEP-512", bits: null, fn: "public_key_encryption" },
  RSA1_5: { family: "RSA", algorithm: "RSA1_5", bits: null, fn: "public_key_encryption" },
  "ECDH-ES": { family: "ECDH", algorithm: "ECDH-ES", bits: null, fn: "key_exchange" }, "ECDH-ES+A128KW": { family: "ECDH", algorithm: "ECDH-ES+A128KW", bits: null, fn: "key_exchange" },
  "ECDH-ES+A192KW": { family: "ECDH", algorithm: "ECDH-ES+A192KW", bits: null, fn: "key_exchange" }, "ECDH-ES+A256KW": { family: "ECDH", algorithm: "ECDH-ES+A256KW", bits: null, fn: "key_exchange" },
};

/** Cloud KMS key and algorithm specifications (AWS KMS, Google Cloud KMS). */
function kmsSpec(id: string): IdAsset | null {
  const u = id.toUpperCase();
  let m: RegExpExecArray | null;
  if ((m = /^RSA_(2048|3072|4096)$/.exec(u))) return { family: "RSA", algorithm: `RSA ${m[1]}`, bits: Number(m[1]) };
  if ((m = /^ECC_NIST_P(256|384|521)$/.exec(u))) return { family: "ECDSA", algorithm: `ECC P-${m[1]}`, bits: Number(m[1]), curve: `P-${m[1]}` };
  if (u === "ECC_SECG_P256K1") return { family: "ECDSA", algorithm: "ECC secp256k1", bits: 256, curve: "secp256k1" };
  if (u === "ECC_NIST_EDWARDS25519") return { family: "EdDSA", algorithm: "Ed25519", bits: 256, curve: "Ed25519", fn: "signature" };
  if ((m = /^RSASSA_(PSS|PKCS1_V1_5)_SHA_(256|384|512)$/.exec(u))) return { family: "RSA", algorithm: `RSASSA-${m[1] === "PSS" ? "PSS" : "PKCS1-v1_5"} SHA-${m[2]}`, bits: null, fn: "signature" };
  if ((m = /^ECDSA_SHA_(256|384|512)$/.exec(u))) return { family: "ECDSA", algorithm: `ECDSA SHA-${m[1]}`, bits: null, fn: "signature" };
  if (/^ED25519_(PH_)?SHA_512$/.test(u)) return { family: "EdDSA", algorithm: "Ed25519", bits: 256, curve: "Ed25519", fn: "signature" };
  if ((m = /^RSAES_OAEP_SHA_(1|256)$/.exec(u))) return { family: "RSA", algorithm: `RSAES-OAEP SHA-${m[1]}`, bits: null, fn: "public_key_encryption" };
  if ((m = /^RSA_SIGN_(PSS|PKCS1|RAW_PKCS1)_(2048|3072|4096)(_SHA(256|512))?$/.exec(u))) return { family: "RSA", algorithm: `RSA ${m[1].replace("_", " ")} ${m[2]}${m[4] ? ` SHA-${m[4]}` : ""}`, bits: Number(m[2]), fn: "signature" };
  if ((m = /^RSA_DECRYPT_OAEP_(2048|3072|4096)_SHA(1|256|512)$/.exec(u))) return { family: "RSA", algorithm: `RSA-OAEP ${m[1]} SHA-${m[2]}`, bits: Number(m[1]), fn: "public_key_encryption" };
  if ((m = /^EC_SIGN_P(256|384)_SHA(256|384)$/.exec(u))) return { family: "ECDSA", algorithm: `ECDSA P-${m[1]} SHA-${m[2]}`, bits: Number(m[1]), curve: `P-${m[1]}`, fn: "signature" };
  if (u === "EC_SIGN_SECP256K1_SHA256") return { family: "ECDSA", algorithm: "ECDSA secp256k1 SHA-256", bits: 256, curve: "secp256k1", fn: "signature" };
  if (u === "EC_SIGN_ED25519") return { family: "EdDSA", algorithm: "Ed25519", bits: 256, curve: "Ed25519", fn: "signature" };
  if (/^(SYMMETRIC_DEFAULT|HMAC_\d+|GOOGLE_SYMMETRIC_ENCRYPTION|AES_\d+_(GCM|CBC|CTR)|EXTERNAL_SYMMETRIC_ENCRYPTION)$/.test(u)) return { family: "unknown", algorithm: u, bits: null, symmetric: true };
  if (/^(ML_DSA|SLH_DSA|ML_KEM|PQ_SIGN|KEM_XWING)/.test(u)) return { family: "unknown", algorithm: u, bits: null, postQuantum: true };
  return null;
}

/**
 * What an algorithm, curve or key-type identifier written in code says. Covers JOSE names, named
 * curves, Node and Web Crypto key types, cloud KMS specs, XML-DSig URIs, Java-style signature names
 * and the Python enum spellings of the same. `null` when it is not an identifier we know.
 */
function idAsset(raw: string | number | null | undefined): IdAsset | null {
  if (typeof raw !== "string") return null;
  const s = raw.trim();
  if (!s || s.length > 120) return null;
  const upper = s.toUpperCase().replace(/_/g, (_, i: number) => (/^(RSA_OAEP|RSA_OAEP_\d+|ECDH_ES)/i.test(s) && i < 12 ? "-" : "_"));
  if (JWA[upper]) return { ...JWA[upper] };
  if (/^(HS|A)(128|192|256|384|512)(KW|GCM|GCMKW|CBC-HS\d+)?$/i.test(s) || /^(dir|HMAC|AES-(GCM|CBC|CTR|KW)|PBKDF2|HKDF|oct)$/i.test(s)) return { family: "unknown", algorithm: s, bits: null, symmetric: true };
  const kms = kmsSpec(s);
  if (kms) return kms;
  const lower = s.toLowerCase();
  const curve = CURVES[lower] ?? CURVES[lower.replace(/_/g, "-")] ?? CURVES[lower.replace(/[-_ ]/g, "")];
  if (curve) return { family: "ECDSA", algorithm: curve.curve, bits: curve.bits, curve: curve.curve };
  if (lower === "ed25519" || lower === "eddsa25519") return { family: "EdDSA", algorithm: "Ed25519", bits: 256, curve: "Ed25519", fn: "signature" };
  if (lower === "ed448") return { family: "EdDSA", algorithm: "Ed448", bits: 448, curve: "Ed448", fn: "signature" };
  if (lower === "x25519" || lower === "curve25519") return { family: "ECDH", algorithm: "X25519", bits: 256, curve: "X25519", fn: "key_exchange" };
  if (lower === "x448") return { family: "ECDH", algorithm: "X448", bits: 448, curve: "X448", fn: "key_exchange" };
  if (lower === "rsassa-pkcs1-v1_5") return { family: "RSA", algorithm: "RSASSA-PKCS1-v1_5", bits: null, fn: "signature" };
  if (lower === "rsa-pss" || lower === "rsassa-pss") return { family: "RSA", algorithm: "RSA-PSS", bits: null, fn: "signature" };
  if (lower === "rsa" || lower === "rsa-hsm") return { family: "RSA", algorithm: "RSA", bits: null };
  if (lower === "ecdsa") return { family: "ECDSA", algorithm: "ECDSA", bits: null, fn: "signature" };
  if (lower === "ecdh") return { family: "ECDH", algorithm: "ECDH", bits: null, fn: "key_exchange" };
  if (lower === "ec" || lower === "ec-hsm" || lower === "ecc") return { family: "ECDSA", algorithm: "EC", bits: null };
  if (lower === "dsa") return { family: "DSA", algorithm: "DSA", bits: null, fn: "signature" };
  if (lower === "dh") return { family: "DH", algorithm: "DH", bits: null, fn: "key_exchange" };
  if (/^sha(1|224|256|384|512)with(rsa|rsaandmgf1|ecdsa|dsa)$/i.test(s)) {
    const fam = /ecdsa/i.test(s) ? "ECDSA" : /dsa$/i.test(s) && !/rsa/i.test(s) ? "DSA" : "RSA";
    return { family: fam, algorithm: s, bits: null, fn: "signature" };
  }
  if (/^https?:\/\/www\.w3\.org\/.*#(rsa|ecdsa|dsa|hmac)-sha\d+$/i.test(s)) {
    const m = /#(rsa|ecdsa|dsa|hmac)-sha(\d+)$/i.exec(s)!;
    if (m[1].toLowerCase() === "hmac") return { family: "unknown", algorithm: `HMAC-SHA${m[2]}`, bits: null, symmetric: true };
    return { family: m[1].toUpperCase() === "RSA" ? "RSA" : m[1].toUpperCase() === "DSA" ? "DSA" : "ECDSA", algorithm: `${m[1].toUpperCase()}-SHA${m[2]}`, bits: null, fn: "signature" };
  }
  if (/^(ml-?kem|ml-?dsa|slh-?dsa|kyber|dilithium|sphincs|falcon|fn-dsa|x25519mlkem768|x25519kyber768)/i.test(s)) return { family: "unknown", algorithm: s, bits: null, postQuantum: true };
  if (/^modp(1|2|5|14|15|16|17|18)$/i.test(s)) return { family: "DH", algorithm: s.toLowerCase(), bits: MODP_BITS[s.toLowerCase()], fn: "key_exchange" };
  if (/^ffdhe(2048|3072|4096|6144|8192)$/i.test(s)) return { family: "DH", algorithm: s.toLowerCase(), bits: Number(s.slice(5)), fn: "key_exchange" };
  return null;
}

/** Sizes of the RFC 2409 / 3526 MODP groups Node's `getDiffieHellman` knows. */
const MODP_BITS: Record<string, number> = { modp1: 768, modp2: 1024, modp5: 1536, modp14: 2048, modp15: 3072, modp16: 4096, modp17: 6144, modp18: 8192 };

/**
 * Identifiers worth a marker when they appear as a string in code outside a classified call: exact
 * public-key algorithm names only (short key-type words such as "rsa" or "ec" are too common).
 */
function isMarkerIdentifier(value: string): boolean {
  if (value.length < 5) return false;
  const a = idAsset(value);
  return !!a && !a.symmetric && !a.postQuantum && a.family !== "unknown";
}

/* ================================================================================================ */
/* JavaScript and TypeScript: which library each call really reaches                                */
/* ================================================================================================ */

/**
 * What each modeled npm module (and the Node and Web Crypto built-ins) exports that does public-key
 * work, written from each library's documented API. Keys are export paths (`pki.rsa.generateKeyPair`);
 * values say how to read the call (see {@link classifyJs}). `instances` lists methods of objects the
 * module's constructors or factories make. `symmetricOnly` modules have no public-key API: a call into
 * them is neither a finding nor a lookalike.
 */
const JS_LIBRARIES: Record<string, { library: string; apis?: Record<string, string>; instances?: Record<string, Record<string, string>>; symmetricOnly?: boolean; postQuantum?: boolean }> = {
  crypto: {
    library: "node:crypto",
    apis: {
      sign: "node.oneShot:sign", verify: "node.oneShot:verify", createSign: "node.stream:sign", createVerify: "node.stream:verify",
      generateKeyPair: "node.keygen", generateKeyPairSync: "node.keygen", createECDH: "node.ecdh", createDiffieHellman: "node.dh", getDiffieHellman: "node.dhGroup", createDiffieHellmanGroup: "node.dhGroup",
      diffieHellman: "node.diffieHellman", publicEncrypt: "node.rsa:encrypt", privateDecrypt: "node.rsa:decrypt", privateEncrypt: "node.rsa:sign", publicDecrypt: "node.rsa:verify",
      createPrivateKey: "node.keyImport", createPublicKey: "node.keyImport", X509Certificate: "node.x509",
      ...webCryptoApis("webcrypto.subtle."), ...webCryptoApis("subtle."),
    },
    instances: { createSign: { sign: "node.signObject:sign" }, createVerify: { verify: "node.signObject:verify" } },
  },
  "<global>": { library: "Web Crypto", apis: { ...webCryptoApis("crypto.subtle.") } },
  jsonwebtoken: { library: "jsonwebtoken", apis: { sign: "jwt.sign", verify: "jwt.verify" } },
  jose: {
    library: "jose",
    apis: {
      SignJWT: "jose.signer", CompactSign: "jose.signer", FlattenedSign: "jose.signer", GeneralSign: "jose.signer",
      EncryptJWT: "jose.encrypter", CompactEncrypt: "jose.encrypter", FlattenedEncrypt: "jose.encrypter", GeneralEncrypt: "jose.encrypter",
      jwtVerify: "jose.verify", compactVerify: "jose.verify", flattenedVerify: "jose.verify", generalVerify: "jose.verify",
      jwtDecrypt: "jose.decrypt", compactDecrypt: "jose.decrypt", flattenedDecrypt: "jose.decrypt", generalDecrypt: "jose.decrypt",
      generateKeyPair: "jose.keygen", importSPKI: "jose.import", importPKCS8: "jose.import", importX509: "jose.import", importJWK: "jose.importJwk",
      exportJWK: "jose.export", exportSPKI: "jose.export", exportPKCS8: "jose.export", createRemoteJWKSet: "jose.jwks", createLocalJWKSet: "jose.jwks",
    },
  },
  jws: { library: "jws", apis: { sign: "jws.sign", verify: "jws.verify", createSign: "jws.stream:sign", createVerify: "jws.stream:verify" } },
  "jwks-rsa": { library: "jwks-rsa", apis: { default: "jwks.client", JwksClient: "jwks.client", expressJwtSecret: "jwks.client", passportJwtSecret: "jwks.client", koaJwtSecret: "jwks.client", hapiJwt2Key: "jwks.client" } },
  "node-forge": {
    library: "node-forge",
    apis: {
      "pki.rsa.generateKeyPair": "forge.rsaKeygen", "rsa.generateKeyPair": "forge.rsaKeygen", "pki.ed25519.generateKeyPair": "fixed:Ed25519:keygen", "ed25519.generateKeyPair": "fixed:Ed25519:keygen",
      "pki.ed25519.sign": "fixed:Ed25519:sign", "pki.ed25519.verify": "fixed:Ed25519:verify", "ed25519.sign": "fixed:Ed25519:sign", "ed25519.verify": "fixed:Ed25519:verify",
      "pki.privateKeyFromPem": "fixed:RSA?:key-import", "pki.publicKeyFromPem": "fixed:RSA?:key-import", "pki.privateKeyToPem": "fixed:RSA?:key-export", "pki.publicKeyToPem": "fixed:RSA?:key-export",
      "pki.certificateFromPem": "cert:cert-parse", "pki.createCertificate": "cert:cert-create", "pki.certificateToPem": "cert:cert-export", "pki.createCertificationRequest": "cert:cert-create",
      "pki.verifyCertificateChain": "cert:cert-verify", "pkcs12.pkcs12FromAsn1": "cert:key-import", "pki.rsa.setPublicKey": "fixed:RSA?:key-import", "pki.rsa.setPrivateKey": "fixed:RSA?:key-import",
    },
  },
  "crypto-js": { library: "crypto-js", symmetricOnly: true },
  tweetnacl: {
    library: "tweetnacl",
    apis: {
      sign: "fixed:Ed25519:sign", "sign.detached": "fixed:Ed25519:sign", "sign.detached.verify": "fixed:Ed25519:verify", "sign.open": "fixed:Ed25519:verify", "sign.keyPair": "fixed:Ed25519:keygen",
      "sign.keyPair.fromSeed": "fixed:Ed25519:key-import", "sign.keyPair.fromSecretKey": "fixed:Ed25519:key-import",
      box: "fixed:X25519:encrypt", "box.open": "fixed:X25519:decrypt", "box.before": "fixed:X25519:key-agreement", "box.keyPair": "fixed:X25519:keygen", "box.keyPair.fromSecretKey": "fixed:X25519:key-import", scalarMult: "fixed:X25519:key-agreement", "scalarMult.base": "fixed:X25519:key-agreement",
    },
  },
  "libsodium-wrappers": { library: "libsodium-wrappers", apis: sodiumApis() },
  "libsodium-wrappers-sumo": { library: "libsodium-wrappers-sumo", apis: sodiumApis() },
  "@noble/curves/ed25519": { library: "@noble/curves", apis: nobleCurve(["ed25519", "ed25519ctx", "ed25519ph"], "Ed25519", ["x25519"], "X25519") },
  "@noble/curves/ed448": { library: "@noble/curves", apis: nobleCurve(["ed448", "ed448ph"], "Ed448", ["x448"], "X448") },
  "@noble/curves/p256": { library: "@noble/curves", apis: nobleCurve(["p256", "secp256r1"], "P-256") },
  "@noble/curves/p384": { library: "@noble/curves", apis: nobleCurve(["p384", "secp384r1"], "P-384") },
  "@noble/curves/p521": { library: "@noble/curves", apis: nobleCurve(["p521", "secp521r1"], "P-521") },
  "@noble/curves/nist": { library: "@noble/curves", apis: { ...nobleCurve(["p256", "secp256r1"], "P-256"), ...nobleCurve(["p384", "secp384r1"], "P-384"), ...nobleCurve(["p521", "secp521r1"], "P-521") } },
  "@noble/curves/secp256k1": { library: "@noble/curves", apis: { ...nobleCurve(["secp256k1"], "secp256k1"), "schnorr.sign": "fixed:secp256k1-schnorr:sign", "schnorr.verify": "fixed:secp256k1-schnorr:verify" } },
  "@noble/ed25519": { library: "@noble/ed25519", apis: { sign: "fixed:Ed25519:sign", signAsync: "fixed:Ed25519:sign", verify: "fixed:Ed25519:verify", verifyAsync: "fixed:Ed25519:verify", getPublicKey: "fixed:Ed25519:keygen", getPublicKeyAsync: "fixed:Ed25519:keygen", keygen: "fixed:Ed25519:keygen", keygenAsync: "fixed:Ed25519:keygen" } },
  "@noble/secp256k1": { library: "@noble/secp256k1", apis: { sign: "fixed:secp256k1:sign", signAsync: "fixed:secp256k1:sign", verify: "fixed:secp256k1:verify", getPublicKey: "fixed:secp256k1:keygen", getSharedSecret: "fixed:secp256k1-ecdh:key-agreement", keygen: "fixed:secp256k1:keygen" } },
  "@noble/post-quantum": { library: "@noble/post-quantum", postQuantum: true },
  mlkem: { library: "mlkem", postQuantum: true },
  elliptic: { library: "elliptic", apis: { ec: "elliptic.ec", eddsa: "elliptic.eddsa", EC: "elliptic.ec", EdDSA: "elliptic.eddsa" } },
  "node-rsa": { library: "node-rsa", apis: { default: "nodeRsa" } },
  jsrsasign: {
    library: "jsrsasign",
    apis: {
      "KEYUTIL.generateKeypair": "jsrsasign.keygen", "KEYUTIL.getKey": "fixed:?:key-import", "KJUR.crypto.Signature": "jsrsasign.signature",
      "KJUR.jws.JWS.sign": "jsrsasign.jwsSign", "KJUR.jws.JWS.verify": "jsrsasign.jwsVerify", "KJUR.jws.JWS.verifyJWT": "jsrsasign.jwsVerify", X509: "cert:cert-parse",
    },
  },
  ssh2: { library: "ssh2", apis: { "utils.generateKeyPair": "ssh2.keygen", "utils.generateKeyPairSync": "ssh2.keygen", "utils.parseKey": "fixed:?:key-import", Server: "ssh2.server" }, instances: { Client: { connect: "ssh2.connect" } } },
  sshpk: { library: "sshpk", apis: { parseKey: "fixed:?:key-import", parsePrivateKey: "fixed:?:key-import", parseCertificate: "cert:cert-parse", generatePrivateKey: "sshpk.keygen", createCertificate: "cert:cert-create", createSelfSignedCertificate: "cert:cert-create", parseSignature: "fixed:?:verify" } },
  openpgp: { library: "openpgp", apis: { generateKey: "openpgp.keygen", sign: "fixed:?:sign", verify: "fixed:?:verify", encrypt: "fixed:?:encrypt", decrypt: "fixed:?:decrypt", readKey: "fixed:?:key-import", readPrivateKey: "fixed:?:key-import", readKeys: "fixed:?:key-import", decryptKey: "fixed:?:key-import" } },
  "passport-saml": { library: "passport-saml", apis: { Strategy: "saml", SAML: "saml", MultiSamlStrategy: "saml" } },
  "@node-saml/node-saml": { library: "@node-saml/node-saml", apis: { SAML: "saml" } },
  "@node-saml/passport-saml": { library: "@node-saml/passport-saml", apis: { Strategy: "saml", MultiSamlStrategy: "saml" } },
  "xml-crypto": { library: "xml-crypto", apis: { SignedXml: "xmlcrypto" } },
  secp256k1: { library: "secp256k1", apis: { ecdsaSign: "fixed:secp256k1:sign", ecdsaVerify: "fixed:secp256k1:verify", publicKeyCreate: "fixed:secp256k1:keygen", ecdh: "fixed:secp256k1-ecdh:key-agreement" } },
  "@aws-sdk/client-kms": {
    library: "@aws-sdk/client-kms",
    apis: Object.fromEntries(Object.keys(AWS_KMS_OPERATIONS()).map((op) => [`${op}Command`, `kms.aws:${op}`])),
    instances: { KMS: Object.fromEntries(Object.keys(AWS_KMS_OPERATIONS()).map((op) => [op[0].toLowerCase() + op.slice(1), `kms.aws:${op}`])) },
  },
  "aws-sdk": { library: "aws-sdk (v2)", instances: { KMS: Object.fromEntries(Object.keys(AWS_KMS_OPERATIONS()).map((op) => [op[0].toLowerCase() + op.slice(1), `kms.aws:${op}`])) } },
  "aws-sdk/clients/kms": { library: "aws-sdk (v2)", instances: { default: Object.fromEntries(Object.keys(AWS_KMS_OPERATIONS()).map((op) => [op[0].toLowerCase() + op.slice(1), `kms.aws:${op}`])) } },
  "@azure/keyvault-keys": {
    library: "@azure/keyvault-keys",
    instances: {
      CryptographyClient: { sign: "kms.azure.alg:sign", verify: "kms.azure.alg:verify", signData: "kms.azure.alg:sign", verifyData: "kms.azure.alg:verify", encrypt: "kms.azure.alg:encrypt", decrypt: "kms.azure.alg:decrypt", wrapKey: "kms.azure.alg:encrypt", unwrapKey: "kms.azure.alg:decrypt" },
      KeyClient: { createKey: "kms.azure.createKey", createRsaKey: "kms.azure.createRsaKey", createEcKey: "kms.azure.createEcKey", importKey: "fixed:?:key-import", getKey: "kms.azure.getKey" },
    },
  },
  "@google-cloud/kms": {
    library: "@google-cloud/kms",
    instances: {
      KeyManagementServiceClient: { createCryptoKey: "kms.gcp.create", asymmetricSign: "kms.gcp:sign", asymmetricDecrypt: "kms.gcp:decrypt", getPublicKey: "kms.gcp:key-export", createCryptoKeyVersion: "kms.gcp:keygen" },
      "v1.KeyManagementServiceClient": { createCryptoKey: "kms.gcp.create", asymmetricSign: "kms.gcp:sign", asymmetricDecrypt: "kms.gcp:decrypt", getPublicKey: "kms.gcp:key-export", createCryptoKeyVersion: "kms.gcp:keygen" },
    },
  },
  tls: { library: "node:tls", apis: { createSecureContext: "tls.options:0", createServer: "tls.options:0", connect: "tls.connect" } },
  https: { library: "node:https", apis: { createServer: "tls.options:0", Agent: "tls.options:0", request: "tls.request", get: "tls.request" } },
  http2: { library: "node:http2", apis: { createSecureServer: "tls.options:0", connect: "tls.options:1" } },
};

/** Web Crypto `SubtleCrypto` methods under a prefix (`crypto.subtle.`, `webcrypto.subtle.`, `subtle.`). */
function webCryptoApis(prefix: string): Record<string, string> {
  return {
    [`${prefix}generateKey`]: "web.generateKey", [`${prefix}importKey`]: "web.importKey", [`${prefix}sign`]: "web.sign", [`${prefix}verify`]: "web.verify",
    [`${prefix}encrypt`]: "web.encrypt", [`${prefix}decrypt`]: "web.decrypt", [`${prefix}deriveKey`]: "web.derive", [`${prefix}deriveBits`]: "web.derive",
    [`${prefix}wrapKey`]: "web.wrapKey", [`${prefix}unwrapKey`]: "web.unwrapKey", [`${prefix}exportKey`]: "web.exportKey",
  };
}

/** libsodium's public-key functions: `crypto_sign*` is Ed25519, `crypto_box*`, `crypto_kx*` and `crypto_scalarmult*` are X25519. */
function sodiumApis(): Record<string, string> {
  const out: Record<string, string> = {};
  for (const f of ["crypto_sign", "crypto_sign_detached", "crypto_sign_init", "crypto_sign_final_create"]) out[f] = "fixed:Ed25519:sign";
  for (const f of ["crypto_sign_open", "crypto_sign_verify_detached", "crypto_sign_final_verify"]) out[f] = "fixed:Ed25519:verify";
  for (const f of ["crypto_sign_keypair", "crypto_sign_seed_keypair"]) out[f] = "fixed:Ed25519:keygen";
  for (const f of ["crypto_sign_ed25519_pk_to_curve25519", "crypto_sign_ed25519_sk_to_curve25519"]) out[f] = "fixed:X25519:key-import";
  for (const f of ["crypto_box_easy", "crypto_box_seal", "crypto_box_detached"]) out[f] = "fixed:X25519:encrypt";
  for (const f of ["crypto_box_open_easy", "crypto_box_seal_open", "crypto_box_open_detached"]) out[f] = "fixed:X25519:decrypt";
  for (const f of ["crypto_box_keypair", "crypto_box_seed_keypair", "crypto_kx_keypair", "crypto_kx_seed_keypair"]) out[f] = "fixed:X25519:keygen";
  for (const f of ["crypto_box_beforenm", "crypto_kx_client_session_keys", "crypto_kx_server_session_keys", "crypto_scalarmult", "crypto_scalarmult_base"]) out[f] = "fixed:X25519:key-agreement";
  return out;
}

/** `@noble/curves` curve objects: signature methods on the signing curve, `getSharedSecret` on the Montgomery one. */
function nobleCurve(signers: string[], curve: string, agreers: string[] = [], agreementCurve?: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const s of signers) {
    out[`${s}.sign`] = `fixed:${curve}:sign`;
    out[`${s}.verify`] = `fixed:${curve}:verify`;
    out[`${s}.getPublicKey`] = `fixed:${curve}:keygen`;
    out[`${s}.keygen`] = `fixed:${curve}:keygen`;
    out[`${s}.utils.randomPrivateKey`] = `fixed:${curve}:keygen`;
    out[`${s}.utils.randomSecretKey`] = `fixed:${curve}:keygen`;
    if (!agreementCurve) out[`${s}.getSharedSecret`] = `fixed:${curve}-ecdh:key-agreement`;
  }
  for (const a of agreers) {
    out[`${a}.getSharedSecret`] = `fixed:${agreementCurve}:key-agreement`;
    out[`${a}.scalarMult`] = `fixed:${agreementCurve}:key-agreement`;
    out[`${a}.scalarMultBase`] = `fixed:${agreementCurve}:keygen`;
    out[`${a}.getPublicKey`] = `fixed:${agreementCurve}:keygen`;
    out[`${a}.keygen`] = `fixed:${agreementCurve}:keygen`;
    out[`${a}.utils.randomPrivateKey`] = `fixed:${agreementCurve}:keygen`;
  }
  return out;
}

/** AWS KMS operations with a public-key side, and the input field that names their algorithm. */
function AWS_KMS_OPERATIONS(): Record<string, { op: string; field: string | null }> {
  return {
    Sign: { op: "sign", field: "SigningAlgorithm" }, Verify: { op: "verify", field: "SigningAlgorithm" },
    Encrypt: { op: "encrypt", field: "EncryptionAlgorithm" }, Decrypt: { op: "decrypt", field: "EncryptionAlgorithm" }, ReEncrypt: { op: "encrypt", field: "DestinationEncryptionAlgorithm" },
    CreateKey: { op: "keygen", field: "KeySpec" }, GenerateDataKeyPair: { op: "keygen", field: "KeyPairSpec" }, GenerateDataKeyPairWithoutPlaintext: { op: "keygen", field: "KeyPairSpec" },
    GetPublicKey: { op: "key-export", field: null }, DeriveSharedSecret: { op: "key-agreement", field: "KeyAgreementAlgorithm" },
  };
}

/** Fixed-algorithm assets named in the API table (`fixed:<id>:<operation>`). `?` means the family is not fixed. */
const FIXED_ASSETS: Record<string, { family: Family; algorithm: string | null; bits: number | null; curve?: string; note?: string }> = {
  Ed25519: { family: "EdDSA", algorithm: "Ed25519", bits: 256, curve: "Ed25519" },
  Ed448: { family: "EdDSA", algorithm: "Ed448", bits: 448, curve: "Ed448" },
  X25519: { family: "ECDH", algorithm: "X25519", bits: 256, curve: "X25519" },
  X448: { family: "ECDH", algorithm: "X448", bits: 448, curve: "X448" },
  "P-256": { family: "ECDSA", algorithm: "ECDSA P-256", bits: 256, curve: "P-256" },
  "P-384": { family: "ECDSA", algorithm: "ECDSA P-384", bits: 384, curve: "P-384" },
  "P-521": { family: "ECDSA", algorithm: "ECDSA P-521", bits: 521, curve: "P-521" },
  "P-256-ecdh": { family: "ECDH", algorithm: "ECDH P-256", bits: 256, curve: "P-256" },
  "P-384-ecdh": { family: "ECDH", algorithm: "ECDH P-384", bits: 384, curve: "P-384" },
  "P-521-ecdh": { family: "ECDH", algorithm: "ECDH P-521", bits: 521, curve: "P-521" },
  secp256k1: { family: "ECDSA", algorithm: "ECDSA secp256k1", bits: 256, curve: "secp256k1" },
  "secp256k1-ecdh": { family: "ECDH", algorithm: "ECDH secp256k1", bits: 256, curve: "secp256k1" },
  "secp256k1-schnorr": { family: "ECDSA", algorithm: "Schnorr secp256k1 (BIP-340)", bits: 256, curve: "secp256k1" },
  "RSA?": { family: "RSA", algorithm: null, bits: null, note: "this API handles RSA keys only" },
  "?": { family: "unknown", algorithm: null, bits: null },
};

/** Names worth resolving even when nothing in the file imports them: every API leaf in the tables, and crypto verbs. */
const CRYPTO_VERBS = ["sign", "verify", "encrypt", "decrypt", "generateKeyPair", "generateKeyPairSync", "generateKey", "createSign", "createVerify", "wrapKey", "unwrapKey", "deriveKey", "deriveBits", "publicEncrypt", "privateDecrypt", "importKey", "exportKey", "signAsync", "verifyAsync", "getSharedSecret", "computeSecret", "sign_detached", "verify_detached"];

/** Property names that hand key material to a call: a call into an unmodeled library with one of these is listed for a human. */
const KEY_ARGUMENT = /^(private_?key|public_?key|signing_?key|verify(ing)?_?key|private_?key_?pem|key_?pair|pkey|priv_?key|pub_?key|cert|certificate|privateKeyPath|privateKeyFile)$/i;

/** Reads target files for lookups that cross files; handed in from the step callback that owns `files`. */
interface FileReader {
  read(path: string): string;
  exists(path: string): boolean;
}

/** What the lookups of one file share: counters of every semantic lookup, and the file reader. */
interface Cx {
  lookups: Record<string, number>;
  files: FileReader;
}

/** A place in the repository, with what was found there. */
interface Hop {
  file: string;
  line: number;
  what: string;
}

/** How the root of a callee (or a value) is bound, as `definition()` and the import it lands on say. */
type Binding =
  | { t: "module"; module: string; path: string[]; hops: Hop[] }
  | { t: "global"; path: string[]; hops: Hop[] }
  | { t: "made"; module: string; path: string[]; kind: string; at: Hop; hops: Hop[]; node: any }
  | { t: "repo"; declKind: string; at: Hop; hops: Hop[]; node: any }
  | { t: "param"; at: Hop; hops: Hop[] }
  | { t: "unknown"; why: string; hops: Hop[] };

/** What `valueOf` found for an expression: literal values, or why there are none. */
interface Value {
  status: "literal" | "env" | "param" | "computed" | "multiple" | "unknown";
  values: (string | number | null)[];
  node?: any;
  hops: Hop[];
  why?: string;
}

/** A classified use of public-key crypto, before verdicts. */
interface Use {
  file: string;
  line: number;
  language: string;
  library: string;
  api: string;
  callee: string;
  operation: string;
  family: Family;
  algorithm: string | null;
  bits: number | null;
  curve: string | null;
  fn: AssetFunction;
  protocol: string | null;
  algorithmFixed: boolean;
  bitsFixed: boolean;
  how: Hop[];
  blockers: string[];
  partOf: Hop | null;
  kms: boolean;
  callers?: { function: string; count: number; sites: Hop[] } | null;
}

/** A call that resolves to the repository's own code although its name looks like crypto. */
interface Rejection {
  file: string;
  line: number;
  language: string;
  callee: string;
  reason: string;
  definedAt: Hop;
}

/** Something listed for a human: an unresolved crypto-looking call, or a key handed to an unmodeled library. */
interface Lookalike {
  file: string;
  line: number;
  language: string;
  callee: string;
  why: string;
}

/** A public-key algorithm identifier written in code but not consumed by a classified call. */
interface Marker {
  file: string;
  line: number;
  language: string;
  value: string;
  why: string;
}

/** What one source file contributes. */
interface FileFacts {
  file: string;
  uses: Use[];
  rejected: Rejection[];
  lookalikes: Lookalike[];
  markers: Marker[];
  postQuantum: Hop[];
  unmodeledImports: Hop[];
  lookups: Record<string, number>;
  skipped?: string;
}

/** The path of a definition's file, relative to the target. */
function relativePath(root: any): string {
  try {
    const rel = root.relativeFilename?.();
    if (rel && rel !== "anonymous") return String(rel).replace(/^\.\//, "");
  } catch {}
  return String(root.filename()).replace(/^.*?\/\.\//, "");
}

/** The file a node is in, relative to the target. */
function fileOfNode(node: any): string {
  try {
    return relativePath(node.getRoot());
  } catch {
    return "";
  }
}

/** 1-based line of a node. */
function lineOf(node: any): number {
  return node.range().start.line + 1;
}

/** Named children of a node, without comments. */
function namedChildren(node: any): any[] {
  return node ? node.children().filter((c: any) => c.isNamed() && c.kind() !== "comment") : [];
}

/** Arguments of a call or `new` expression, without punctuation or comments. */
function argumentsOf(call: any): any[] {
  return namedChildren(call.field("arguments"));
}

/** The text of a string literal (JS or Python), or null when it is not a plain string. */
function stringValue(node: any): string | null {
  if (!node) return null;
  const k = node.kind();
  if (k === "string" || k === "template_string") {
    if (node.children().some((c: any) => c.kind() === "template_substitution" || c.kind() === "interpolation")) return null;
    const t = node.text();
    const m = /^[rRbBuU]{0,2}("""|'''|"|'|`)([\s\S]*)\1$/.exec(t);
    return m ? m[2] : null;
  }
  return null;
}

/** Strips wrappers that do not change a value: parentheses, `await`, `as`, `satisfies`, `!`. */
function unwrap(node: any): any {
  let n = node;
  for (let i = 0; i < 8 && n; i++) {
    const k = n.kind();
    if (["parenthesized_expression", "await_expression", "as_expression", "satisfies_expression", "non_null_expression", "type_assertion"].includes(k)) n = namedChildren(n)[0];
    else break;
  }
  return n;
}

/** `definition()` that never throws. */
function definitionOf(node: any, cx: Cx, label: string): any {
  try {
    const d = node.definition();
    cx.lookups[`${label}: ${d ? d.kind : "none"}`] = (cx.lookups[`${label}: ${d ? d.kind : "none"}`] ?? 0) + 1;
    return d;
  } catch {
    cx.lookups[`${label}: error`] = (cx.lookups[`${label}: error`] ?? 0) + 1;
    return null;
  }
}

/** The callee of a call or `new` expression as a root plus member names: `a.b.c(...)` → `a`, `["b", "c"]`. */
function calleeChain(call: any): { root: any; rootKind: string; members: string[]; module?: string; text: string } {
  let node = unwrap(call.kind() === "new_expression" ? call.field("constructor") : call.field("function"));
  const text = node ? node.text().replace(/\s+/g, "").slice(0, 80) : "";
  const members: string[] = [];
  for (let i = 0; i < 12 && node; i++) {
    const k = node.kind();
    if (k === "member_expression") {
      members.unshift(node.field("property").text());
      node = unwrap(node.field("object"));
    } else if (k === "subscript_expression") {
      const key = stringValue(unwrap(node.field("index")));
      if (key === null) return { root: node, rootKind: "other", members, text };
      members.unshift(key);
      node = unwrap(node.field("object"));
    } else if (k === "identifier") {
      if (["globalThis", "window", "self", "global"].includes(node.text()) && members[0] === "crypto") return { root: node, rootKind: "global", members, text };
      return { root: node, rootKind: "identifier", members, text };
    } else if (k === "call_expression") {
      const f = node.field("function");
      const arg = argumentsOf(node)[0];
      const source = stringValue(arg);
      if (f && (f.text() === "require" || f.kind() === "import") && source !== null) return { root: node, rootKind: "module", members, module: source, text };
      if (f && /^(util\.)?promisify$/.test(f.text()) && arg) {
        node = unwrap(arg);
        continue;
      }
      return { root: node, rootKind: "call", members, text };
    } else if (k === "new_expression") return { root: node, rootKind: "new", members, text };
    else return { root: node, rootKind: k, members, text };
  }
  return { root: node, rootKind: "other", members, text };
}

/** Normalizes a module specifier: `node:crypto` → `crypto`, `jose/jwt/sign` stays (looked up with its package root as fallback). */
function normalizeModule(spec: string): string {
  let s = spec.replace(/^node:/, "").replace(/\.(m?js|cjs)$/, "");
  if (s === "crypto/webcrypto") s = "crypto";
  return s;
}
/** The package a module specifier belongs to (`@scope/name` or `name`). */
function packageRoot(spec: string): string {
  const parts = normalizeModule(spec).split("/");
  return spec.startsWith("@") ? parts.slice(0, 2).join("/") : parts[0];
}
/** Whether a module specifier points into the repository. */
function isRelativeModule(spec: string): boolean {
  return /^(\.|\/|~\/|@\/)/.test(spec);
}
/** The library table entry for a module specifier, if modeled. */
function jsLibrary(spec: string) {
  const s = normalizeModule(spec);
  return JS_LIBRARIES[s] ?? (JS_LIBRARIES[packageRoot(s)] && !s.startsWith("@noble/curves") ? JS_LIBRARIES[packageRoot(s)] : undefined);
}
/** The API kind a module path names, trying with and without a leading `default`. */
function lookupApi(spec: string, path: string[]): { kind: string; library: string; api: string } | null {
  const lib = jsLibrary(spec);
  if (!lib?.apis) return null;
  for (const p of [path, path[0] === "default" ? path.slice(1) : null, path[0] === "default" && path.length === 1 ? ["default"] : null]) {
    if (!p || !p.length) continue;
    const key = p.join(".");
    if (lib.apis[key]) return { kind: lib.apis[key], library: lib.library, api: `${lib.library} ${key}` };
  }
  return null;
}
/** The API kind of a method on an object a modeled constructor or factory made. */
function lookupInstanceMethod(spec: string, ctorPath: string[], method: string): { kind: string; library: string; api: string } | null {
  const lib = jsLibrary(spec);
  if (!lib?.instances) return null;
  const ctor = (ctorPath[0] === "default" ? ctorPath.slice(1) : ctorPath).join(".") || "default";
  const methods = lib.instances[ctor];
  if (methods?.[method]) return { kind: methods[method], library: lib.library, api: `${lib.library} ${ctor}#${method}` };
  return null;
}

/** The module named by the nearest enclosing `import` or `export ... from` statement. */
function statementSource(node: any): string | null {
  const stmt = node.kind() === "import_statement" || node.kind() === "export_statement" ? node : node.ancestors().find((a: any) => a.kind() === "import_statement" || a.kind() === "export_statement");
  return stmt ? stringValue(stmt.field("source")) : null;
}

/**
 * How an identifier is bound: follows `definition()` to the declaration, then through import
 * specifiers (into re-exporting barrels), `require` and dynamic `import()`, destructuring, and
 * variables made by a modeled constructor or factory.
 */
function bindingOf(id: any, file: string, cx: Cx, depth = 0): Binding {
  if (depth > 6) return { t: "unknown", why: "too many hops", hops: [] };
  const d = definitionOf(id, cx, "definition (callee root)");
  if (!d) {
    if (id.text() === "crypto") return { t: "global", path: ["crypto"], hops: [] };
    return { t: "unknown", why: "definition() found nothing", hops: [] };
  }
  return bindingFromDeclaration(d.node, relativePath(d.root), d.kind, file, cx, depth);
}

/** {@link bindingOf}, from the node a `definition()` landed on. */
function bindingFromDeclaration(node: any, declFile: string, kind: string, file: string, cx: Cx, depth: number): Binding {
  const at = (what: string): Hop => ({ file: declFile, line: lineOf(node), what });
  const chain = [node, ...node.ancestors().slice(0, 5)];
  const find = (k: string) => chain.find((n: any) => n.kind() === k);
  const spec = find("import_specifier");
  if (spec) {
    const imported = spec.field("name")?.text() ?? spec.text();
    const source = statementSource(spec) ?? "";
    const hop = at(`import { ${imported}${spec.field("alias") ? ` as ${spec.field("alias").text()}` : ""} } from "${source}"`);
    if (isRelativeModule(source)) return followIntoModule(spec.field("name") ?? spec, hop, declFile, file, cx, depth);
    return { t: "module", module: source, path: [imported], hops: [hop] };
  }
  const ns = find("namespace_import");
  if (ns) {
    const source = statementSource(ns) ?? "";
    return { t: "module", module: source, path: [], hops: [at(`import * as ${namedChildren(ns)[0]?.text() ?? "?"} from "${source}"`)] };
  }
  const clause = find("import_clause");
  if (clause) {
    const source = statementSource(clause) ?? "";
    const hop = at(`import ${node.text()} from "${source}" (default)`);
    if (isRelativeModule(source)) return followIntoModule(node.kind() === "identifier" ? node : clause, hop, declFile, file, cx, depth);
    return { t: "module", module: source, path: ["default"], hops: [hop] };
  }
  const exportSpec = find("export_specifier");
  if (exportSpec) {
    const name = exportSpec.field("name")?.text() ?? exportSpec.text();
    const source = statementSource(exportSpec);
    const hop = at(`export { ${name}${exportSpec.field("alias") ? ` as ${exportSpec.field("alias").text()}` : ""} }${source ? ` from "${source}"` : ""} (re-export)`);
    if (source && !isRelativeModule(source)) return { t: "module", module: source, path: [name], hops: [hop] };
    return followIntoModule(exportSpec.field("name") ?? exportSpec, hop, declFile, file, cx, depth);
  }
  const declarator = find("variable_declarator");
  const pattern = chain.find((n: any) => n.kind() === "pair_pattern" || n.kind() === "shorthand_property_identifier_pattern");
  if (declarator && pattern && declarator.field("value")) {
    const key = pattern.kind() === "pair_pattern" ? pattern.field("key").text().replace(/^["']|["']$/g, "") : pattern.text();
    const base = bindingOfExpression(declarator.field("value"), declFile, cx, depth + 1);
    const hop = at(`const { ${key}${pattern.kind() === "pair_pattern" ? `: ${pattern.field("value")?.text() ?? ""}` : ""} } = ${declarator.field("value").text().replace(/\s+/g, " ").slice(0, 60)}`);
    if (base.t === "module" || base.t === "global") return { ...base, path: [...base.path, key], hops: [...base.hops, hop] };
    if (base.t === "made") return { ...base, path: [...base.path, key], hops: [...base.hops, hop] };
    return { ...base, hops: [...base.hops, hop] } as Binding;
  }
  if (declarator && declarator.field("name")?.kind() === "identifier") {
    const value = declarator.field("value");
    if (!value) return { t: "unknown", why: "declared without a value", hops: [at("declaration without a value")] };
    const base = bindingOfExpression(value, declFile, cx, depth + 1);
    const hop = at(`const ${declarator.field("name").text()} = ${value.text().replace(/\s+/g, " ").slice(0, 60)}`);
    return { ...base, hops: [...base.hops, hop] } as Binding;
  }
  if (chain.some((n: any) => ["required_parameter", "optional_parameter", "formal_parameters", "rest_pattern"].includes(n.kind()))) return { t: "param", at: at("function parameter"), hops: [at("function parameter")] };
  const decl = chain.find((n: any) => ["function_declaration", "generator_function_declaration", "class_declaration", "method_definition", "function_expression", "arrow_function", "class", "abstract_class_declaration", "public_field_definition", "enum_declaration", "interface_declaration", "type_alias_declaration"].includes(n.kind()));
  if (decl) return { t: "repo", declKind: decl.kind().replace(/_declaration$|_definition$/, ""), at: at(`${decl.kind().replace(/_/g, " ")} in the repository`), hops: [at(`${decl.kind().replace(/_/g, " ")}`)], node: decl };
  return { t: "unknown", why: `definition() landed on ${node.kind()}`, hops: [at(node.kind())] };
}

/**
 * `definition()` on an imported name, expecting it to leave the importing statement (otherwise the
 * module was not resolved). In codemod 2.0 about one such lookup in 30,000 stops at the import on one
 * run and follows it on another; asking again in the same run gives the same answer, so it is not retried.
 */
function definitionIntoModule(nameNode: any, declFile: string, line: number, cx: Cx, label: string): any {
  let d: any = null;
  try {
    d = nameNode.definition();
  } catch {
    d = null;
  }
  if (d && !(relativePath(d.root) === declFile && lineOf(d.node) === line)) {
    cx.lookups[`${label}: followed`] = (cx.lookups[`${label}: followed`] ?? 0) + 1;
    return d;
  }
  cx.lookups[`${label}: not followed`] = (cx.lookups[`${label}: not followed`] ?? 0) + 1;
  return null;
}

/** Follows an import of a repository module: `definition()` on the imported name, into the module that declares or re-exports it. */
function followIntoModule(nameNode: any, hop: Hop, declFile: string, file: string, cx: Cx, depth: number): Binding {
  const d = definitionIntoModule(nameNode, declFile, hop.line, cx, "definition (into repository module)");
  if (!d) return { t: "unknown", why: "the repository module the name comes from was not resolved", hops: [hop] };
  const next = bindingFromDeclaration(d.node, relativePath(d.root), d.kind, file, cx, depth + 1);
  return { ...next, hops: [hop, ...next.hops] } as Binding;
}

/** How the value of an expression is bound: a module object, a global, something a modeled API made, or repository code. */
function bindingOfExpression(expr: any, file: string, cx: Cx, depth: number): Binding {
  const e = unwrap(expr);
  if (!e) return { t: "unknown", why: "no expression", hops: [] };
  const k = e.kind();
  if (k === "identifier") return bindingOf(e, file, cx, depth + 1);
  if (k === "call_expression") {
    const f = e.field("function");
    const source = stringValue(argumentsOf(e)[0]);
    if (f && (f.text() === "require" || f.kind() === "import") && source !== null) return { t: "module", module: source, path: [], hops: [{ file: fileOfNode(e), line: lineOf(e), what: `${f.text() === "require" ? "require" : "import"}("${source}")` }] };
  }
  if (k === "member_expression" || k === "call_expression" || k === "new_expression") {
    if (k === "member_expression") {
      const chain = calleeChainOfMember(e);
      const base = chainBinding(chain, file, cx, depth);
      return base;
    }
    const chain = calleeChain(e);
    if (k === "call_expression" && chain.rootKind === "module" && chain.members.length === 0) return { t: "module", module: chain.module!, path: [], hops: [{ file, line: lineOf(e), what: `${e.text().replace(/\s+/g, "").slice(0, 60)}` }] };
    const base = chainBinding(chain, file, cx, depth);
    if (base.t === "module" || base.t === "global") {
      const hop: Hop = { file: fileOfNode(e), line: lineOf(e), what: `${k === "new_expression" ? "new " : ""}${chain.text}(...)` };
      return { t: "made", module: base.t === "module" ? base.module : "<global>", path: [...base.path, "()"], kind: k === "new_expression" ? "new" : "call", at: hop, hops: [...base.hops, hop], node: e };
    }
    if (base.t === "repo") return { t: "repo", declKind: `value of ${base.declKind}`, at: { file, line: lineOf(e), what: `call of repository ${base.declKind}` }, hops: base.hops, node: base.node };
    if (base.t === "made") return { ...base, path: [...base.path, "()"], hops: [...base.hops, { file: fileOfNode(e), line: lineOf(e), what: `${chain.text}(...)` }] };
    return base;
  }
  return { t: "unknown", why: `value is a ${k}`, hops: [] };
}

/** {@link calleeChain} for a bare member expression (`globalThis.crypto.subtle`). */
function calleeChainOfMember(member: any): { root: any; rootKind: string; members: string[]; module?: string; text: string } {
  const members: string[] = [];
  let node = member;
  const text = member.text().replace(/\s+/g, "").slice(0, 80);
  for (let i = 0; i < 12 && node; i++) {
    const k = node.kind();
    if (k === "member_expression") {
      members.unshift(node.field("property").text());
      node = unwrap(node.field("object"));
    } else if (k === "identifier") {
      if (["globalThis", "window", "self", "global"].includes(node.text()) && members[0] === "crypto") return { root: node, rootKind: "global", members, text };
      return { root: node, rootKind: "identifier", members, text };
    } else if (k === "call_expression") {
      const f = node.field("function");
      const source = stringValue(argumentsOf(node)[0]);
      if (f && (f.text() === "require" || f.kind() === "import") && source !== null) return { root: node, rootKind: "module", members, module: source, text };
      return { root: node, rootKind: "call", members, text };
    } else return { root: node, rootKind: k, members, text };
  }
  return { root: node, rootKind: "other", members, text };
}

/** Combines a callee chain with its root's binding into one binding with the full export path. */
function chainBinding(chain: ReturnType<typeof calleeChain>, file: string, cx: Cx, depth: number): Binding {
  if (chain.rootKind === "global") return { t: "global", path: chain.members, hops: [] };
  if (chain.rootKind === "module") return { t: "module", module: chain.module!, path: chain.members, hops: [{ file, line: lineOf(chain.root), what: `${chain.root.text().replace(/\s+/g, "").slice(0, 60)}` }] };
  if (chain.rootKind === "new" || chain.rootKind === "call") {
    const inner = bindingOfExpression(chain.root, file, cx, depth + 1);
    if (inner.t === "made" || inner.t === "module") return { ...inner, path: [...inner.path, ...chain.members] };
    return inner;
  }
  if (chain.rootKind !== "identifier") return { t: "unknown", why: `callee starts with a ${chain.rootKind}`, hops: [] };
  const base = bindingOf(chain.root, file, cx, depth);
  if (base.t === "module" || base.t === "global" || base.t === "made") return { ...base, path: [...base.path, ...chain.members] };
  return base;
}

/**
 * What an expression's value is, as far as code says: literals, constants followed with
 * `definition()` (also into other files), object properties, `??` defaults, and where it stops
 * (environment, parameter, computed at run time).
 */
function valueOf(expr: any, file: string, cx: Cx, depth = 0): Value {
  const e = unwrap(expr);
  if (!e || depth > 8) return { status: "unknown", values: [], hops: [], why: "nothing to follow" };
  file = fileOfNode(e) || file;
  const k = e.kind();
  const here = (what: string): Hop => ({ file, line: lineOf(e), what });
  const s = stringValue(e);
  if (s !== null) return { status: "literal", values: [s], hops: [here(`"${s.slice(0, 60)}"`)] };
  if (k === "number" || k === "integer") return { status: "literal", values: [Number(e.text().replace(/_/g, ""))], hops: [here(e.text())] };
  if (k === "null" || k === "undefined" || (k === "identifier" && e.text() === "undefined") || k === "none") return { status: "literal", values: [null], hops: [here(e.text())] };
  if (k === "object" || k === "array" || k === "dictionary" || k === "list" || k === "tuple") return { status: "literal", values: [], node: e, hops: [here(k)] };
  if (k === "identifier") {
    const d = definitionOf(e, cx, "definition (value)");
    if (!d) return { status: "unknown", values: [], hops: [], why: `${e.text()} has no definition` };
    return valueFromDeclaration(d.node, relativePath(d.root), e.text(), file, cx, depth);
  }
  if (k === "member_expression") {
    const t = e.text();
    if (/^(process\.env|import\.meta\.env|Deno\.env|Bun\.env)\b/.test(t)) return { status: "env", values: [], hops: [here(t.slice(0, 60))], why: `environment (${t.slice(0, 60)})` };
    const obj = valueOf(e.field("object"), file, cx, depth + 1);
    const prop = e.field("property").text();
    if (obj.node) {
      const v = propertyOf(obj.node, prop);
      if (v) {
        const inner = valueOf(v, relativePath(v.getRoot()), cx, depth + 1);
        return { ...inner, hops: [...obj.hops, ...inner.hops] };
      }
    }
    return { status: obj.status === "env" || obj.status === "param" ? obj.status : "computed", values: [], hops: obj.hops, why: obj.why ?? `property ${prop} of a value code does not fix` };
  }
  if (k === "binary_expression") {
    const op = e.children().find((c: any) => !c.isNamed())?.text();
    if (op === "??" || op === "||") {
      const left = valueOf(e.field("left"), file, cx, depth + 1);
      if (left.status === "literal" && left.values.every((v) => v !== null)) return left;
      const right = valueOf(e.field("right"), file, cx, depth + 1);
      return { status: left.status === "literal" ? "computed" : left.status, values: [], hops: [...left.hops], why: `${left.why ?? left.status}, default ${right.values.map((v) => JSON.stringify(v)).join("/") || "computed"}` };
    }
    return { status: "computed", values: [], hops: [here("expression")], why: "computed expression" };
  }
  if (k === "ternary_expression" || k === "conditional_expression") {
    const branches = k === "ternary_expression" ? [e.field("consequence"), e.field("alternative")] : namedChildren(e).filter((_: any, i: number) => i !== 1);
    const vs = branches.map((b: any) => valueOf(b, file, cx, depth + 1));
    if (vs.every((v: Value) => v.status === "literal" && !v.node)) return { status: "multiple", values: vs.flatMap((v: Value) => v.values), hops: vs.flatMap((v: Value) => v.hops), why: "chosen at run time between several values" };
    return { status: "computed", values: [], hops: [here("conditional")], why: "chosen at run time" };
  }
  if (k === "call_expression" || k === "call") {
    const callee = (e.field("function")?.text() ?? "").replace(/\s+/g, "");
    if (/^(os\.getenv|os\.environ\.get|getenv)$/.test(callee)) return { status: "env", values: [], hops: [here(callee)], why: `environment (${callee})` };
    return { status: "computed", values: [], hops: [here(`${callee.slice(0, 40)}(...)`)], why: `computed by ${callee.slice(0, 40)}(...)` };
  }
  if (k === "attribute") {
    const t = e.text();
    if (/^os\.environ\b/.test(t)) return { status: "env", values: [], hops: [here(t)], why: "environment" };
    return pythonAttributeValue(e, file, cx, depth);
  }
  if (k === "subscript" && /^os\.environ\[/.test(e.text())) return { status: "env", values: [], hops: [here(e.text().slice(0, 40))], why: "environment" };
  return { status: "computed", values: [], hops: [here(k)], why: `a ${k.replace(/_/g, " ")}` };
}

/** {@link valueOf} from the node a `definition()` landed on. */
function valueFromDeclaration(node: any, declFile: string, name: string, file: string, cx: Cx, depth: number): Value {
  const hop = (what: string): Hop => ({ file: declFile, line: lineOf(node), what });
  const chain = [node, ...node.ancestors().slice(0, 5)];
  const find = (k: string) => chain.find((n: any) => n.kind() === k);
  const spec = find("import_specifier") ?? find("export_specifier");
  if (spec) {
    const d = definitionIntoModule(spec.field("name") ?? spec, declFile, lineOf(node), cx, "definition (constant in another file)");
    if (d) {
      const next = valueFromDeclaration(d.node, relativePath(d.root), name, file, cx, depth + 1);
      return { ...next, hops: [hop(`imported ${name}`), ...next.hops] };
    }
    return { status: "unknown", values: [], hops: [hop(`imported ${name}`)], why: `${name} is imported from a module that was not resolved` };
  }
  const declarator = find("variable_declarator");
  if (declarator && declarator.field("value")) {
    const pattern = chain.find((n: any) => n.kind() === "pair_pattern" || n.kind() === "shorthand_property_identifier_pattern");
    const v = valueOf(declarator.field("value"), declFile, cx, depth + 1);
    if (pattern) {
      const key = pattern.kind() === "pair_pattern" ? pattern.field("key").text() : pattern.text();
      const p = v.node ? propertyOf(v.node, key) : null;
      if (p) {
        const inner = valueOf(p, declFile, cx, depth + 1);
        return { ...inner, hops: [hop(`const { ${key} }`), ...inner.hops] };
      }
      return { status: v.status === "literal" ? "computed" : v.status, values: [], hops: [hop(`const { ${key} }`)], why: v.why ?? "destructured from a value code does not fix" };
    }
    return { ...v, hops: [hop(`const ${name}`), ...v.hops] };
  }
  const assignment = find("assignment");
  if (assignment && assignment.field("right")) {
    const v = valueOf(assignment.field("right"), declFile, cx, depth + 1);
    return { ...v, hops: [hop(`${name} =`), ...v.hops] };
  }
  if (chain.some((n: any) => ["required_parameter", "optional_parameter", "formal_parameters", "parameters", "default_parameter", "typed_parameter", "typed_default_parameter"].includes(n.kind()))) return { status: "param", values: [], hops: [hop(`parameter ${name}`)], why: `parameter ${name}: the caller decides` };
  const enumMember = find("enum_assignment");
  if (enumMember && enumMember.field("value")) return valueOf(enumMember.field("value"), declFile, cx, depth + 1);
  if (find("import_from_statement") || find("import_statement") || find("aliased_import")) return pythonImportedValue(chain, declFile, name, cx, depth);
  return { status: "unknown", values: [], hops: [hop(node.kind())], why: `${name} is a ${node.kind().replace(/_/g, " ")}` };
}

/** The value node of a property in an object (or dict) literal, following spreads one level. */
function propertyOf(obj: any, name: string): any {
  for (const c of namedChildren(obj)) {
    const k = c.kind();
    if (k === "pair") {
      const key = c.field("key");
      const keyText = stringValue(key) ?? key?.text();
      if (keyText === name) return c.field("value");
    } else if (k === "shorthand_property_identifier" && c.text() === name) return c;
  }
  return null;
}

/** All values an expression can take, flattened (array literals and multiple-choice values). */
function listValues(v: Value, file: string, cx: Cx): { values: (string | number | null)[]; status: string; why?: string; hops: Hop[] } {
  if (v.node && ["array", "list", "tuple"].includes(v.node.kind())) {
    const items = namedChildren(v.node).map((c: any) => valueOf(c, relativePath(c.getRoot()), cx));
    const bad = items.find((i: Value) => i.status !== "literal" && i.status !== "multiple");
    return { values: items.flatMap((i: Value) => i.values), status: bad ? bad.status : "literal", why: bad?.why, hops: [...v.hops, ...items.flatMap((i: Value) => i.hops)] };
  }
  return { values: v.values, status: v.status, why: v.why, hops: v.hops };
}

/** Joins what several algorithm identifiers say: one family when they agree, otherwise unknown. */
function assetOfIds(ids: (string | number | null)[]): { asset: IdAsset | null; ambiguous: boolean; symmetricOnly: boolean } {
  const assets = ids.map((i) => idAsset(typeof i === "string" ? i : null)).filter(Boolean) as IdAsset[];
  if (!assets.length) return { asset: null, ambiguous: false, symmetricOnly: false };
  const pk = assets.filter((a) => !a.symmetric && !a.postQuantum);
  if (!pk.length) return { asset: null, ambiguous: false, symmetricOnly: assets.every((a) => a.symmetric) };
  if (pk.length === 1 && assets.length === 1) return { asset: pk[0], ambiguous: false, symmetricOnly: false };
  const fams = new Set(pk.map((a) => a.family));
  if (fams.size === 1 && pk.length === assets.length) {
    const algs = new Set(pk.map((a) => a.algorithm));
    const bits = new Set(pk.map((a) => a.bits));
    return { asset: { family: pk[0].family, algorithm: algs.size === 1 ? pk[0].algorithm : [...algs].join(" | "), bits: bits.size === 1 ? pk[0].bits : null, curve: algs.size === 1 ? pk[0].curve : undefined, fn: pk[0].fn }, ambiguous: algs.size > 1, symmetricOnly: false };
  }
  return { asset: { family: "unknown", algorithm: [...new Set(assets.map((a) => a.algorithm))].join(" | "), bits: null }, ambiguous: true, symmetricOnly: false };
}

/** The schema's asset function for an operation and family. */
function functionOf(operation: string, family: Family, hint?: AssetFunction): AssetFunction {
  if (hint) return hint;
  if (/sign|verify|jwt/.test(operation)) return "signature";
  if (/encrypt|decrypt|wrap/.test(operation)) return "public_key_encryption";
  if (/agreement|exchange|derive/.test(operation)) return "key_exchange";
  if (family === "ECDH" || family === "DH") return "key_exchange";
  if (family === "EdDSA" || family === "DSA" || family === "ECDSA") return "signature";
  return "other";
}

/** A draft {@link Use} with the call's position and callee filled in. */
function newUse(call: any, file: string, language: string, hit: { library: string; api: string }, operation: string, callee: string, how: Hop[]): Use {
  return {
    file, line: calleeLine(call), language, library: hit.library, api: hit.api, callee, operation,
    family: "unknown", algorithm: null, bits: null, curve: null, fn: "other", protocol: null,
    algorithmFixed: false, bitsFixed: false, how, blockers: [], partOf: null, kms: false,
  };
}

/** The line holding the callee's name (for a multi-line member chain, the line of the last member). */
function calleeLine(call: any): number {
  const f = call.kind() === "new_expression" ? call.field("constructor") : call.field("function");
  if (f && (f.kind() === "member_expression" || f.kind() === "attribute")) {
    const p = f.field(f.kind() === "member_expression" ? "property" : "attribute");
    if (p) return lineOf(p);
  }
  return lineOf(call);
}

/** Applies what an identifier says to a use: family, algorithm, size, curve. */
function applyAsset(use: Use, a: IdAsset, how: string, fixed: boolean, bitsFixed: boolean) {
  use.family = a.family;
  use.algorithm = a.algorithm;
  use.curve = a.curve ?? use.curve;
  if (a.bits !== null) use.bits = a.bits;
  use.algorithmFixed = fixed && a.family !== "unknown";
  use.bitsFixed = bitsFixed && use.bits !== null;
  if (a.fn) use.fn = a.fn;
  if (how) use.how.push({ file: use.file, line: use.line, what: how });
}

/** Records why a value does not fix the algorithm. */
function blockedBy(use: Use, what: string, v: { status: string; why?: string }) {
  use.blockers.push(`${what}: ${v.why ?? v.status}`);
}

/**
 * Classifies one call that reaches a modeled JS library: operation, family, algorithm and key size,
 * and what fixed each (a literal, a constant followed into another file, a key generated in code, a
 * runtime key-type check), or why nothing does.
 */
function classifyJs(call: any, kind: string, hit: { library: string; api: string }, callee: string, binding: Binding, file: string, language: string, cx: Cx, depth = 0): Use | null {
  const args = argumentsOf(call);
  const how = binding.hops.slice(0, 8);
  const [base, variant] = kind.split(":");
  const use = (op: string) => newUse(call, file, language, hit, op, callee, how);
  const algFrom = (u: Use, node: any, label: string, opts: { bitsFromName?: boolean } = {}) => {
    if (!node) {
      u.blockers.push(`${label}: not given`);
      return null;
    }
    const v = listValues(valueOf(node, file, cx), file, cx);
    if (v.status === "literal" || v.status === "multiple") {
      const r = assetOfIds(v.values);
      if (r.symmetricOnly) return "symmetric";
      if (r.asset) {
        applyAsset(u, r.asset, "", !r.ambiguous && v.status === "literal", (opts.bitsFromName ?? true) && !r.ambiguous && v.status === "literal" && r.asset.bits !== null);
        u.how.push(...v.hops.slice(-3).map((h) => ({ ...h, what: `${label} ${h.what}` })));
        if (r.ambiguous || v.status === "multiple") u.blockers.push(`${label}: several values (${v.values.map((x) => JSON.stringify(x)).join(", ")}), chosen at run time`);
        return r.asset;
      }
      u.blockers.push(`${label}: ${v.values.map((x) => JSON.stringify(x)).join(", ") || "no value"} is not a public-key algorithm identifier`);
      return null;
    }
    blockedBy(u, label, v);
    u.how.push(...v.hops.slice(-2).map((h) => ({ ...h, what: `${label} ${h.what}` })));
    return null;
  };
  const optionOf = (objArg: any, prop: string) => {
    if (!objArg) return null;
    const v = valueOf(objArg, file, cx);
    return v.node && v.node.kind() === "object" ? propertyOf(v.node, prop) : null;
  };
  const keyFrom = (u: Use, keyArg: any) => {
    const k = keyAsset(keyArg, call, file, cx, depth);
    if (k) {
      if (u.family === "unknown" || u.family === k.family || (u.family === "ECDSA" && k.family === "ECDSA")) {
        if (u.family === "unknown") {
          u.family = k.family;
          u.algorithm = k.algorithm;
        }
        if (k.bits !== null) {
          u.bits = k.bits;
          u.bitsFixed = k.fixed;
        }
        if (k.curve) u.curve = k.curve;
        u.algorithmFixed = u.algorithmFixed || (k.fixed && u.algorithm !== null);
        if (k.fixed && u.family !== "unknown" && !u.algorithmFixed) u.algorithmFixed = true;
      }
      u.how.push(...k.how);
      if (k.part) u.partOf = k.part;
    } else u.blockers.push("key: comes from outside the code (parameter, file, configuration or KMS); its type and size decide");
  };

  if (base === "fixed") {
    const [, id, op] = kind.split(":");
    const a = FIXED_ASSETS[id];
    const u = use(op);
    u.family = a.family;
    u.algorithm = a.algorithm;
    u.bits = a.bits;
    u.curve = a.curve ?? null;
    u.algorithmFixed = a.family !== "unknown" && a.algorithm !== null;
    u.bitsFixed = a.bits !== null;
    u.fn = functionOf(op, a.family);
    if (a.note) u.how.push({ file, line: u.line, what: a.note });
    if (!u.algorithmFixed) u.blockers.push(a.family === "unknown" ? "algorithm: decided by the key material" : "key size: decided by the key material");
    if (a.family === "unknown" || a.bits === null) {
      const keyArg = args.find((x: any) => /key/i.test(x.text()));
      if (keyArg && op !== "keygen") keyFrom(u, keyArg);
    }
    if (/^key-(import|export)$/.test(op) && a.family === "unknown") u.fn = "other";
    return u;
  }
  if (base === "cert") {
    const u = use(variant);
    u.protocol = "X.509";
    u.blockers.push("algorithm and key size: decided by the certificate or key, not by this call");
    return u;
  }
  if (base === "node.oneShot") {
    const u = use(variant);
    u.fn = "signature";
    const alg = valueOf(args[0], file, cx);
    if (alg.status === "literal" && alg.values[0] !== null) u.how.push({ file, line: u.line, what: `digest ${JSON.stringify(alg.values[0])} (picks the hash; the key picks the algorithm)` });
    keyFrom(u, args[2]);
    return u;
  }
  if (base === "node.stream") {
    const u = use(variant);
    u.fn = "signature";
    u.blockers.push("algorithm: createSign/createVerify name only the hash; the key passed to .sign()/.verify() decides RSA or ECDSA");
    return u;
  }
  if (base === "made.method") {
    const maker = (hit as any).maker as { kind: string; library: string; api: string } | undefined;
    if (!maker || binding.t !== "made") return null;
    const made = depth < 2 ? classifyJs(binding.node, maker.kind, maker, calleeChain(binding.node).text, { ...binding, path: binding.path.slice(0, binding.path.indexOf("()")) } as Binding, fileOfNode(binding.node), language, cx, depth + 1) : null;
    const u = use(variant);
    u.partOf = binding.at;
    if (made) {
      Object.assign(u, { family: made.family, algorithm: made.algorithm, bits: made.bits, curve: made.curve, protocol: made.protocol, algorithmFixed: made.algorithmFixed, bitsFixed: made.bitsFixed, kms: made.kms });
      u.how.push({ file: made.file, line: made.line, what: `value made by ${made.api}${made.algorithm ? ` (${made.algorithm}${made.bits ? `, ${made.bits} bits` : ""})` : ""}` });
      u.blockers.push(...made.blockers);
    } else u.blockers.push("algorithm and key size: decided by the object's maker, which was not classified");
    u.fn = functionOf(variant, u.family, variant === "key-export" || variant === "key-import" ? "other" : undefined);
    return u;
  }
  if (base === "node.signObject") {
    const u = use(variant);
    u.fn = "signature";
    u.blockers.push("algorithm: createSign/createVerify name only the hash; the key passed here decides RSA or ECDSA");
    keyFrom(u, args[0]);
    if (binding.t === "made") u.partOf = binding.at;
    return u;
  }
  if (base === "node.keygen") {
    const u = use("keygen");
    const type = valueOf(args[0], file, cx);
    const t = type.status === "literal" && typeof type.values[0] === "string" ? String(type.values[0]).toLowerCase() : null;
    if (!t) {
      blockedBy(u, "key type", type);
      u.how.push(...type.hops.slice(-2));
      return u;
    }
    if (["hmac", "aes"].includes(t)) return null;
    u.how.push(...type.hops.slice(-2).map((h) => ({ ...h, what: `key type ${h.what}` })));
    const opts = args[1];
    if (t === "rsa" || t === "rsa-pss" || t === "dsa" || t === "dh") {
      u.family = t === "dsa" ? "DSA" : t === "dh" ? "DH" : "RSA";
      u.algorithm = t === "rsa-pss" ? "RSA-PSS" : t.toUpperCase();
      u.algorithmFixed = true;
      const bitsNode = optionOf(opts, t === "dh" ? "primeLength" : "modulusLength");
      const groupNode = t === "dh" ? optionOf(opts, "group") : null;
      const v = groupNode ? valueOf(groupNode, file, cx) : bitsNode ? valueOf(bitsNode, file, cx) : null;
      if (v && v.status === "literal" && typeof v.values[0] === "number") {
        u.bits = v.values[0];
        u.bitsFixed = true;
        u.how.push(...v.hops.slice(-2).map((h) => ({ ...h, what: `size ${h.what}` })));
      } else if (v && v.status === "literal" && typeof v.values[0] === "string" && MODP_BITS[String(v.values[0]).toLowerCase()]) {
        u.bits = MODP_BITS[String(v.values[0]).toLowerCase()];
        u.bitsFixed = true;
      } else if (v) {
        blockedBy(u, "key size", v);
        u.how.push(...v.hops.slice(-2));
      } else u.blockers.push("key size: not given in code");
    } else if (t === "ec") {
      u.family = "ECDSA";
      u.algorithm = "EC";
      const curveNode = optionOf(opts, "namedCurve");
      const v = curveNode ? valueOf(curveNode, file, cx) : null;
      const a = v && v.status === "literal" ? idAsset(v.values[0] as string) : null;
      if (a && a.curve) {
        u.algorithm = `EC ${a.curve}`;
        u.curve = a.curve;
        u.bits = a.bits;
        u.algorithmFixed = u.bitsFixed = true;
        u.how.push(...v!.hops.slice(-2).map((h) => ({ ...h, what: `curve ${h.what}` })));
      } else if (v) {
        blockedBy(u, "curve", v);
        u.how.push(...v.hops.slice(-2));
      } else u.blockers.push("curve: not given in code");
    } else {
      const a = idAsset(t);
      if (!a) return null;
      applyAsset(u, a, "", true, true);
    }
    return u;
  }
  if (base === "node.ecdh") {
    const u = use("key-agreement");
    u.family = "ECDH";
    u.algorithm = "ECDH";
    u.algorithmFixed = true;
    u.fn = "key_exchange";
    const v = valueOf(args[0], file, cx);
    const a = v.status === "literal" ? idAsset(v.values[0] as string) : null;
    if (a?.curve) {
      u.algorithm = `ECDH ${a.curve}`;
      u.curve = a.curve;
      u.bits = a.bits;
      u.bitsFixed = true;
      u.how.push(...v.hops.slice(-2).map((h) => ({ ...h, what: `curve ${h.what}` })));
    } else {
      blockedBy(u, "curve", v.status === "multiple" ? { status: "multiple", why: `several curves (${v.values.join(", ")}), chosen at run time` } : v);
      u.how.push(...v.hops.slice(-2));
    }
    return u;
  }
  if (base === "node.dh" || base === "node.dhGroup") {
    const u = use("key-agreement");
    u.family = "DH";
    u.algorithm = "DH";
    u.algorithmFixed = true;
    u.fn = "key_exchange";
    const v = valueOf(args[0], file, cx);
    const n = v.status === "literal" ? v.values[0] : null;
    if (typeof n === "number") (u.bits = n), (u.bitsFixed = true);
    else if (typeof n === "string" && MODP_BITS[n.toLowerCase()]) (u.bits = MODP_BITS[n.toLowerCase()]), (u.bitsFixed = true), (u.algorithm = `DH ${n}`);
    else u.blockers.push(base === "node.dh" ? "prime: given as data; its size is not fixed in code" : `group: ${v.why ?? "not a known group"}`);
    return u;
  }
  if (base === "node.diffieHellman") {
    const u = use("key-agreement");
    u.fn = "key_exchange";
    keyFrom(u, optionOf(args[0], "privateKey"));
    if (u.family === "ECDSA") u.family = "ECDH";
    return u;
  }
  if (base === "node.rsa") {
    const u = use(variant);
    u.family = "RSA";
    u.algorithm = "RSA";
    u.algorithmFixed = true;
    u.fn = variant === "encrypt" || variant === "decrypt" ? "public_key_encryption" : "signature";
    const keyArg = args[0] && unwrap(args[0]).kind() === "object" ? propertyOf(unwrap(args[0]), "key") : args[0];
    keyFrom(u, keyArg);
    return u;
  }
  if (base === "node.keyImport") {
    const u = use("key-import");
    const declarator = call.ancestors().find((a: any) => a.kind() === "variable_declarator");
    const name = declarator && unwrap(declarator.field("value"))?.id() === call.id() && declarator.field("name")?.kind() === "identifier" ? declarator.field("name").text() : null;
    const fn = name ? call.ancestors().find((a: any) => FUNCTION_KINDS.includes(a.kind())) : null;
    const g = fn ? findGuard(fn, name!, file, cx, null) : null;
    if (g) {
      Object.assign(u, { family: g.family, algorithm: g.algorithm, bits: g.bits, curve: g.curve ?? null, algorithmFixed: true, bitsFixed: g.fixed });
      u.how.push(...g.how);
      u.fn = "other";
    } else u.blockers.push("algorithm and key size: decided by the key material that is imported");
    return u;
  }
  if (base === "node.x509") {
    const u = use("cert-parse");
    u.protocol = "X.509";
    u.blockers.push("algorithm and key size: decided by the certificate");
    return u;
  }
  if (base.startsWith("web.")) return classifyWebCrypto(call, base.slice(4), use, args, file, cx, depth, keyFrom, algFrom);
  if (base === "jwt.sign" || base === "jwt.verify") {
    const u = use(base === "jwt.sign" ? "jwt-sign" : "jwt-verify");
    u.protocol = "JWT";
    u.fn = "signature";
    const opts = args[2] && !["arrow_function", "function_expression", "function"].includes(unwrap(args[2]).kind()) ? args[2] : null;
    const algNode = optionOf(opts, base === "jwt.sign" ? "algorithm" : "algorithms");
    if (!algNode) {
      if (base === "jwt.sign") return null;
      if (looksLikeSharedSecret(args[1], file, cx)) return null;
      u.blockers.push("algorithms: not pinned; jsonwebtoken accepts what the key type allows");
      return u;
    }
    if (algFrom(u, algNode, "algorithm") === "symmetric") return null;
    if (u.family === "ECDSA" && u.bits) u.bitsFixed = u.algorithmFixed;
    return u;
  }
  if (base === "jose.signer" || base === "jose.encrypter") {
    const u = use(base === "jose.signer" ? "jwt-sign" : "encrypt");
    u.protocol = base === "jose.signer" ? "JWS/JWT" : "JWE";
    const header = joseProtectedHeader(call);
    const algNode = header ? propertyOf(header, "alg") : null;
    if (!algNode) {
      u.blockers.push("alg: the protected header is not set in this expression");
      return u;
    }
    if (algFrom(u, algNode, "alg") === "symmetric") return null;
    return u;
  }
  if (base === "jose.verify" || base === "jose.decrypt") {
    const u = use(base === "jose.verify" ? "jwt-verify" : "decrypt");
    u.protocol = base === "jose.verify" ? "JWS/JWT" : "JWE";
    const algNode = optionOf(args[2], base === "jose.verify" ? "algorithms" : "keyManagementAlgorithms");
    if (!algNode) {
      u.blockers.push(`${base === "jose.verify" ? "algorithms" : "keyManagementAlgorithms"}: not pinned; the key (or key set) decides what is accepted`);
      const k = keyAsset(args[1], call, file, cx, depth);
      if (k) u.how.push(...k.how);
      return u;
    }
    if (algFrom(u, algNode, "algorithms") === "symmetric") return null;
    if (!(u.family === "ECDSA" && u.bits)) u.bitsFixed = false;
    return u;
  }
  if (base === "jose.keygen") {
    const u = use("keygen");
    const a = algFrom(u, args[0], "alg");
    if (a === "symmetric") return null;
    if (u.family === "RSA") {
      const m = optionOf(args[1], "modulusLength");
      const v = m ? valueOf(m, file, cx) : null;
      if (v && v.status === "literal" && typeof v.values[0] === "number") (u.bits = v.values[0]), (u.bitsFixed = true);
      else u.blockers.push(m ? `modulusLength: ${v?.why ?? "not fixed"}` : "modulusLength: library default (2048 in jose), not written in code");
    }
    if (u.algorithm === "EdDSA") {
      const crv = optionOf(args[1], "crv");
      const v = crv ? valueOf(crv, file, cx) : null;
      const c = v && v.status === "literal" ? idAsset(v.values[0] as string) : null;
      if (c) applyAsset(u, c, "crv", true, true);
      else u.blockers.push("crv: library default (Ed25519 in jose), not written in code");
    }
    return u;
  }
  if (base === "jose.import" || base === "jose.importJwk") {
    const u = use("key-import");
    const algNode = args[1];
    if (algNode) {
      if (algFrom(u, algNode, "alg") === "symmetric") return null;
    } else if (base === "jose.importJwk") {
      const jwk = valueOf(args[0], file, cx);
      const kty = jwk.node ? propertyOf(jwk.node, "crv") ?? propertyOf(jwk.node, "kty") : null;
      if (kty) algFrom(u, kty, "jwk");
      else u.blockers.push("alg: not given; the key material decides");
    } else u.blockers.push("alg: not given");
    return u;
  }
  if (base === "jose.export") {
    const u = use("key-export");
    keyFrom(u, args[0]);
    return u;
  }
  if (base === "jose.jwks" || base === "jwks.client") {
    const u = use("jwks");
    u.protocol = "JWKS";
    u.fn = "signature";
    u.blockers.push("algorithm and key size: decided by the keys the key set serves");
    return u;
  }
  if (base === "jws.sign" || base === "jws.stream") {
    const u = use(variant ?? "jwt-sign");
    u.protocol = "JWS";
    const header = optionOf(args[0], "header");
    const hv = header ? valueOf(header, file, cx) : null;
    const algNode = (hv?.node ? propertyOf(hv.node, "alg") : null) ?? optionOf(args[0], "algorithm");
    if (!algNode) {
      u.blockers.push("alg: not set in this call");
      return u;
    }
    if (algFrom(u, algNode, "alg") === "symmetric") return null;
    return u;
  }
  if (base === "jws.verify") {
    const u = use("jwt-verify");
    u.protocol = "JWS";
    if (algFrom(u, args[1], "alg") === "symmetric") return null;
    if (u.family !== "ECDSA") u.bitsFixed = false;
    return u;
  }
  if (base === "forge.rsaKeygen") {
    const u = use("keygen");
    u.family = "RSA";
    u.algorithm = "RSA";
    u.algorithmFixed = true;
    const a0 = args[0];
    const bitsNode = a0 && unwrap(a0).kind() === "object" ? propertyOf(unwrap(a0), "bits") : a0;
    const v = bitsNode ? valueOf(bitsNode, file, cx) : null;
    if (v && v.status === "literal" && typeof v.values[0] === "number") (u.bits = v.values[0]), (u.bitsFixed = true), u.how.push(...v.hops.slice(-2));
    else if (v) blockedBy(u, "bits", v);
    else u.blockers.push("bits: library default (2048 in node-forge), not written in code");
    return u;
  }
  if (base === "elliptic.ec" || base === "elliptic.eddsa") {
    const u = use("keygen");
    const a = algFrom(u, args[0], "curve");
    if (a && base === "elliptic.ec" && a.family === "EdDSA") u.family = "EdDSA";
    if (base === "elliptic.eddsa" && !a) u.family = "EdDSA";
    return u;
  }
  if (base === "nodeRsa") {
    const u = use("keygen");
    u.family = "RSA";
    u.algorithm = "RSA";
    u.algorithmFixed = true;
    const b = optionOf(args[0], "b");
    const v = b ? valueOf(b, file, cx) : null;
    if (v && v.status === "literal" && typeof v.values[0] === "number") (u.bits = v.values[0]), (u.bitsFixed = true);
    else {
      u.operation = args.length ? "key-import" : "keygen";
      u.blockers.push(b ? `bits: ${v?.why ?? "not fixed"}` : "key size: decided by the key material passed in");
    }
    return u;
  }
  if (base === "jsrsasign.keygen") {
    const u = use("keygen");
    const a = algFrom(u, args[0], "key type");
    const v = args[1] ? valueOf(args[1], file, cx) : null;
    if (a && u.family === "RSA" && v && v.status === "literal" && typeof v.values[0] === "number") (u.bits = v.values[0]), (u.bitsFixed = true);
    else if (a && u.family === "ECDSA" && v && v.status === "literal") {
      const c = idAsset(v.values[0] as string);
      if (c) applyAsset(u, { ...c, family: "ECDSA" }, "curve", true, true);
    }
    return u;
  }
  if (base === "jsrsasign.signature") {
    const u = use("sign");
    if (algFrom(u, optionOf(args[0], "alg"), "alg") === "symmetric") return null;
    u.bitsFixed = false;
    return u;
  }
  if (base === "jsrsasign.jwsSign" || base === "jsrsasign.jwsVerify") {
    const u = use(base === "jsrsasign.jwsSign" ? "jwt-sign" : "jwt-verify");
    u.protocol = "JWS";
    const node = base === "jsrsasign.jwsSign" ? args[0] : args[2];
    if (node && algFrom(u, base === "jsrsasign.jwsSign" ? node : optionOf(node, "alg") ?? node, "alg") === "symmetric") return null;
    return u;
  }
  if (base === "ssh2.keygen" || base === "sshpk.keygen") {
    const u = use("keygen");
    u.protocol = "SSH";
    const a = algFrom(u, args[0], "key type");
    if (a && (u.family === "RSA" || u.family === "ECDSA") && !u.bits) {
      const b = optionOf(args[1], "bits");
      const v = b ? valueOf(b, file, cx) : null;
      if (v && v.status === "literal" && typeof v.values[0] === "number") (u.bits = v.values[0]), (u.bitsFixed = true);
      else u.blockers.push("bits: not written in code");
    }
    return u;
  }
  if (base === "ssh2.server" || base === "ssh2.connect") {
    const u = use(base === "ssh2.server" ? "host-key" : "ssh-auth");
    u.protocol = "SSH";
    u.blockers.push("algorithm and key size: decided by the SSH key material");
    return u;
  }
  if (base === "openpgp.keygen") {
    const u = use("keygen");
    u.protocol = "OpenPGP";
    const type = optionOf(args[0], "type");
    const tv = type ? valueOf(type, file, cx) : null;
    const t = tv && tv.status === "literal" ? String(tv.values[0]).toLowerCase() : null;
    if (t === "rsa") {
      u.family = "RSA";
      u.algorithm = "RSA";
      u.algorithmFixed = true;
      const b = optionOf(args[0], "rsaBits");
      const v = b ? valueOf(b, file, cx) : null;
      if (v && v.status === "literal" && typeof v.values[0] === "number") (u.bits = v.values[0]), (u.bitsFixed = true);
      else u.blockers.push("rsaBits: library default (4096 in openpgp), not written in code");
    } else if (t === "ecc" || t === "curve25519" || t === null) {
      const c = optionOf(args[0], "curve");
      const v = c ? valueOf(c, file, cx) : null;
      const a = v && v.status === "literal" ? idAsset(String(v.values[0]).replace(/Legacy$/i, "")) : null;
      if (a) applyAsset(u, a, "curve", true, true);
      else if (t === null) u.blockers.push("type: library default (ECC Curve25519 in openpgp v5+), not written in code");
      else u.blockers.push("curve: library default, not written in code");
    }
    return u;
  }
  if (base === "saml") {
    const u = use("sign");
    u.protocol = "SAML";
    u.family = "RSA";
    u.algorithm = "RSA (XML-DSig)";
    u.fn = "signature";
    const opts = args[0];
    const sa = optionOf(opts, "signatureAlgorithm");
    const v = sa ? valueOf(sa, file, cx) : null;
    if (v && v.status === "literal") u.algorithm = `RSA-${String(v.values[0]).toUpperCase()} (XML-DSig)`;
    u.algorithmFixed = false;
    u.blockers.push("key size: decided by the certificate and key configured for SAML");
    return u;
  }
  if (base === "xmlcrypto") {
    const u = use("sign");
    u.protocol = "XML-DSig";
    const sa = optionOf(args[0], "signatureAlgorithm");
    if (sa) {
      if (algFrom(u, sa, "signatureAlgorithm") === "symmetric") return null;
    } else u.blockers.push("signatureAlgorithm: set elsewhere or library default");
    u.bitsFixed = false;
    return u;
  }
  if (base === "kms.aws") return classifyAwsKms(call, variant, use, args, file, cx, algFrom);
  if (base === "kms.azure.alg") {
    const u = use(variant);
    u.kms = true;
    u.protocol = "KMS (Azure Key Vault)";
    const a0 = args[0];
    const node = a0 && unwrap(a0).kind() === "object" ? propertyOf(unwrap(a0), "algorithm") : a0;
    if (algFrom(u, node, "algorithm") === "symmetric") return null;
    u.bitsFixed = false;
    u.blockers.push("key size: KMS key metadata, not code");
    return u;
  }
  if (base === "kms.azure.createKey" || base === "kms.azure.createRsaKey" || base === "kms.azure.createEcKey") {
    const u = use("keygen");
    u.kms = true;
    u.protocol = "KMS (Azure Key Vault)";
    const opts = base === "kms.azure.createKey" ? args[2] : args[1];
    if (base === "kms.azure.createKey") {
      if (algFrom(u, args[1], "key type") === "symmetric") return null;
    } else {
      u.family = base === "kms.azure.createRsaKey" ? "RSA" : "ECDSA";
      u.algorithm = u.family === "RSA" ? "RSA" : "EC";
      u.algorithmFixed = true;
    }
    if (u.family === "RSA") {
      const n = optionOf(opts, "keySize");
      const v = n ? valueOf(n, file, cx) : null;
      if (v && v.status === "literal" && typeof v.values[0] === "number") (u.bits = v.values[0]), (u.bitsFixed = true);
      else u.blockers.push("keySize: service default, not written in code");
    } else if (u.family === "ECDSA") {
      const n = optionOf(opts, "curve");
      const v = n ? valueOf(n, file, cx) : null;
      const c = v && v.status === "literal" ? idAsset(v.values[0] as string) : null;
      if (c) applyAsset(u, { ...c, family: "ECDSA" }, "curve", true, true);
      else u.blockers.push("curve: service default, not written in code");
    }
    return u;
  }
  if (base === "kms.azure.getKey") return null;
  if (base === "kms.gcp.create") {
    const u = use("keygen");
    u.kms = true;
    u.protocol = "KMS (Google Cloud)";
    const req = valueOf(args[0], file, cx);
    const ck = req.node ? propertyOf(req.node, "cryptoKey") : null;
    const ckv = ck ? valueOf(ck, file, cx) : null;
    const vt = ckv?.node ? propertyOf(ckv.node, "versionTemplate") : null;
    const vtv = vt ? valueOf(vt, file, cx) : null;
    const alg = vtv?.node ? propertyOf(vtv.node, "algorithm") : null;
    if (!alg) {
      u.blockers.push("versionTemplate.algorithm: not written in this call");
      return u;
    }
    if (algFrom(u, alg, "algorithm") === "symmetric") return null;
    return u;
  }
  if (base === "kms.gcp") {
    const u = use(variant);
    u.kms = true;
    u.protocol = "KMS (Google Cloud)";
    u.blockers.push("algorithm and key size: KMS key metadata, not code");
    return u;
  }
  if (base === "tls.options" || base === "tls.connect" || base === "tls.request") {
    const idx = base === "tls.options" ? Number(variant ?? 0) : base === "tls.connect" ? args.findIndex((a: any) => unwrap(a).kind() === "object" || unwrap(a).kind() === "identifier") : args.findIndex((a: any) => unwrap(a).kind() === "object");
    const opts = idx >= 0 ? args[idx] : null;
    const v = opts ? valueOf(opts, file, cx) : null;
    if (!v?.node || v.node.kind() !== "object") return null;
    const pins = ["ciphers", "ecdhCurve", "sigalgs", "minVersion", "maxVersion", "secureProtocol", "honorCipherOrder", "dhparam", "privateKeyEngine"].filter((p) => propertyOf(v.node, p));
    const certs = ["key", "cert", "pfx", "ca", "privateKey"].filter((p) => propertyOf(v.node, p));
    const relaxed = propertyOf(v.node, "rejectUnauthorized");
    const relaxedFalse = relaxed && valueOf(relaxed, file, cx).values[0] === false || (relaxed && relaxed.text() === "false");
    if (!pins.length && !certs.length && !relaxedFalse) return null;
    const u = use("tls-config");
    u.protocol = "TLS";
    u.how.push({ file, line: u.line, what: `options: ${[...pins, ...certs, ...(relaxedFalse ? ["rejectUnauthorized: false"] : [])].join(", ")}` });
    u.blockers.push(pins.length ? "cipher suites and groups: written as options; the peer and the TLS library still negotiate" : "algorithm and key size: decided by the certificate and key configured");
    if (relaxedFalse) u.blockers.push("certificate verification is turned off (rejectUnauthorized: false)");
    return u;
  }
  return null;
}

/** Web Crypto: the algorithm object names the family; the curve or modulus comes from it or from the key's maker. */
function classifyWebCrypto(call: any, op: string, use: (op: string) => Use, args: any[], file: string, cx: Cx, depth: number, keyFrom: (u: Use, k: any) => void, algFrom: (u: Use, n: any, l: string) => any): Use | null {
  const algIndex: Record<string, number> = { generateKey: 0, importKey: 2, sign: 0, verify: 0, encrypt: 0, decrypt: 0, derive: 0, wrapKey: 3, unwrapKey: 3, exportKey: -1 };
  const keyIndex: Record<string, number> = { sign: 1, verify: 1, encrypt: 1, decrypt: 1, derive: 1, wrapKey: 2, unwrapKey: 2, exportKey: 1 };
  const operation = ({ generateKey: "keygen", importKey: "key-import", derive: "key-agreement", wrapKey: "encrypt", unwrapKey: "decrypt", exportKey: "key-export" } as Record<string, string>)[op] ?? op;
  const u = use(operation);
  if (op === "exportKey") {
    keyFrom(u, args[1]);
    return u.family === "unknown" && !u.partOf ? u : u;
  }
  const algArg = args[algIndex[op]];
  const v = algArg ? valueOf(algArg, file, cx) : null;
  let nameNode: any = null;
  let algObj: any = null;
  if (v?.node && v.node.kind() === "object") {
    algObj = v.node;
    nameNode = propertyOf(algObj, "name");
  } else nameNode = algArg;
  const a = algFrom(u, nameNode, "algorithm");
  if (a === "symmetric" || (!a && u.blockers.some((b) => /not a public-key/.test(b)))) return null;
  u.bitsFixed = u.bits !== null && u.algorithmFixed;
  if (u.family === "unknown") return u;
  if (algObj) {
    const curve = propertyOf(algObj, "namedCurve");
    const modulus = propertyOf(algObj, "modulusLength");
    if (curve) {
      const cv = valueOf(curve, file, cx);
      const c = cv.status === "literal" ? idAsset(cv.values[0] as string) : null;
      if (c?.curve) {
        u.curve = c.curve;
        u.bits = c.bits;
        u.bitsFixed = true;
        u.algorithm = `${u.algorithm} ${c.curve}`;
        u.how.push(...cv.hops.slice(-2).map((h) => ({ ...h, what: `namedCurve ${h.what}` })));
      } else blockedBy(u, "namedCurve", cv);
    } else if (modulus) {
      const mv = valueOf(modulus, file, cx);
      if (mv.status === "literal" && typeof mv.values[0] === "number") {
        u.bits = mv.values[0];
        u.bitsFixed = true;
        u.how.push(...mv.hops.slice(-2).map((h) => ({ ...h, what: `modulusLength ${h.what}` })));
      } else blockedBy(u, "modulusLength", mv);
    }
  }
  if (u.bits === null && keyIndex[op] !== undefined) {
    keyFrom(u, args[keyIndex[op]]);
  } else if (u.bits === null && op === "importKey") u.blockers.push("key size: decided by the key material that is imported");
  else if (u.bits === null && op === "generateKey") u.blockers.push("key size: not written in code");
  return u;
}

/** AWS KMS commands and client methods: the input object's algorithm or key-spec field. */
function classifyAwsKms(call: any, operation: string, use: (op: string) => Use, args: any[], file: string, cx: Cx, algFrom: (u: Use, n: any, l: string) => any): Use | null {
  const spec = AWS_KMS_OPERATIONS()[operation];
  if (!spec) return null;
  const u = use(spec.op);
  u.kms = true;
  u.protocol = "KMS (AWS)";
  if (!spec.field) {
    u.blockers.push("algorithm and key size: KMS key metadata, not code");
    return u;
  }
  const input = valueOf(args[0], file, cx);
  let node = input.node ? propertyOf(input.node, spec.field) : null;
  if (!node && operation === "CreateKey" && input.node) node = propertyOf(input.node, "CustomerMasterKeySpec");
  if (!node) {
    if (operation === "CreateKey" || /Encrypt|Decrypt/.test(operation)) return null;
    u.blockers.push(`${spec.field}: not written in this call`);
    return u;
  }
  if (algFrom(u, node, spec.field) === "symmetric") return null;
  if (!/^CreateKey|GenerateDataKeyPair/.test(operation)) {
    u.bitsFixed = false;
    u.blockers.push("key size: KMS key metadata, not code");
  }
  return u;
}

/** The object literal passed to `.setProtectedHeader(...)` further up a jose builder chain. */
function joseProtectedHeader(newExpr: any): any {
  let node = newExpr;
  for (let i = 0; i < 12; i++) {
    const parent = node.parent();
    if (!parent) return null;
    if (parent.kind() === "member_expression" && parent.field("object")?.id() === node.id()) {
      const call = parent.parent();
      if (call?.kind() === "call_expression") {
        if (parent.field("property").text() === "setProtectedHeader") {
          const arg = argumentsOf(call)[0];
          return arg && unwrap(arg).kind() === "object" ? unwrap(arg) : null;
        }
        node = call;
        continue;
      }
    }
    if (parent.kind() === "parenthesized_expression" || parent.kind() === "await_expression") {
      node = parent;
      continue;
    }
    return null;
  }
  return null;
}

/** Whether a key argument is evidently a shared secret (a string, or a name that says secret). */
function looksLikeSharedSecret(keyArg: any, file: string, cx: Cx): boolean {
  if (!keyArg) return false;
  if (/secret/i.test(keyArg.text())) return true;
  const v = valueOf(keyArg, file, cx);
  return v.status === "literal" && typeof v.values[0] === "string";
}

/** What the code says about a key: the modeled call that made it, or a runtime key-type check on it. */
function keyAsset(keyArg: any, call: any, file: string, cx: Cx, depth: number): { family: Family; algorithm: string | null; bits: number | null; curve?: string | null; fixed: boolean; how: Hop[]; part: Hop | null } | null {
  if (!keyArg || depth > 2) return null;
  const guard = keyTypeGuard(keyArg, call, file, cx);
  if (guard) return guard;
  const e = unwrap(keyArg);
  let b: Binding;
  if (e.kind() === "call_expression" || e.kind() === "new_expression") b = bindingOfExpression(e, file, cx, depth + 1);
  else {
    const chain = e.kind() === "identifier" ? { root: e, rootKind: "identifier", members: [] as string[], text: e.text() } : e.kind() === "member_expression" ? calleeChainOfMember(e) : null;
    if (chain?.rootKind === "this" && chain.members.length >= 1) {
      let member = e;
      for (let i = 0; i < chain.members.length - 1 && member?.kind() === "member_expression"; i++) member = member.field("object");
      const fb = classFieldBinding(member, chain.members, file, cx);
      if (!fb) return null;
      b = fb;
    } else {
      if (!chain || chain.rootKind !== "identifier") return null;
      b = bindingOf(chain.root, file, cx);
    }
  }
  if (b.t === "made") {
    const callee = calleeChain(b.node);
    const madeAt = b.path.indexOf("()");
    const hit = lookupApi(b.module, madeAt >= 0 ? b.path.slice(0, madeAt) : b.path) ?? null;
    if (!hit) return null;
    const made = classifyJs(b.node, hit.kind, hit, callee.text, b, relativePath(b.node.getRoot()), "typescript", cx, depth + 1);
    if (!made || made.family === "unknown") return null;
    return { family: made.family, algorithm: made.algorithm, bits: made.bits, curve: made.curve, fixed: made.algorithmFixed && made.bitsFixed, how: [{ file: made.file, line: made.line, what: `key made by ${made.api}${made.algorithm ? ` (${made.algorithm}${made.bits ? `, ${made.bits} bits` : ""})` : ""}` }], part: { file: made.file, line: made.line, what: made.api } };
  }
  if (b.t === "repo" && b.node) {
    const g = guardInsideFunction(b.node, cx);
    if (g) return g;
  }
  return null;
}

/**
 * A runtime check that pins the key type, such as `if (key.asymmetricKeyType !== "ed25519") throw ...`
 * before the call, in the same function (the compared value may be a constant in another file).
 */
function keyTypeGuard(keyArg: any, call: any, file: string, cx: Cx) {
  const keyText = unwrap(keyArg).text();
  for (const fn of call.ancestors().filter((a: any) => FUNCTION_KINDS.includes(a.kind()))) {
    const g = findGuard(fn, keyText, file, cx, call);
    if (g) return g;
  }
  return null;
}

/** Node kinds of JS/TS functions (the grammar names function expressions `function` or `function_expression`). */
const FUNCTION_KINDS = ["function_declaration", "function_expression", "function", "arrow_function", "method_definition", "generator_function_declaration", "generator_function"];

/** {@link keyTypeGuard} inside a repository function that returns the key (`assertEd25519(key)`). */
function guardInsideFunction(decl: any, cx: Cx) {
  const fn = FUNCTION_KINDS.includes(decl.kind()) ? decl : [decl, ...decl.findAll({ rule: { kind: "arrow_function" } })].find((n: any) => FUNCTION_KINDS.includes(n.kind()));
  if (!fn) return null;
  const params = namedChildren(fn.field("parameters"));
  const file = relativePath(fn.getRoot());
  for (const p of params) {
    const name = (p.field?.("pattern") ?? p).text().replace(/[?:].*$/, "").trim();
    const g = findGuard(fn, name, file, cx, null);
    if (g) return g;
  }
  return null;
}

/** Looks for a comparison of `<key>.asymmetricKeyType` with a key type in a function, as an early exit or an enclosing `if`. */
function findGuard(fn: any, keyText: string, file: string, cx: Cx, call: any) {
  for (const cmp of fn.findAll({ rule: { kind: "binary_expression", has: { kind: "member_expression", regex: "asymmetricKeyType$" } } })) {
    const kids = namedChildren(cmp);
    const member = kids.find((k: any) => k.kind() === "member_expression" && /asymmetricKeyType$/.test(k.text()));
    if (!member || member.field("object").text() !== keyText) continue;
    const other = kids.find((k: any) => k !== member && k.id() !== member.id());
    const op = cmp.children().find((c: any) => !c.isNamed())?.text() ?? "";
    const ifStmt = cmp.ancestors().find((a: any) => a.kind() === "if_statement");
    if (!ifStmt) continue;
    const exits = /\b(throw|return)\b/.test(ifStmt.field("consequence")?.text() ?? "");
    const consequence = ifStmt.field("consequence");
    const wraps = call && consequence && call.range().start.index >= consequence.range().start.index && call.range().end.index <= consequence.range().end.index;
    if (!((/^!==?$/.test(op) && exits) || (/^===?$/.test(op) && wraps))) continue;
    const v = valueOf(other, file, cx);
    const a = v.status === "literal" ? idAsset(v.values[0] as string) : null;
    if (!a || a.family === "unknown") continue;
    return { family: a.family, algorithm: a.algorithm, bits: a.bits, curve: a.curve ?? null, fixed: a.bits !== null, how: [{ file, line: lineOf(cmp), what: `key type checked at run time: asymmetricKeyType ${op} ${JSON.stringify(v.values[0])}` }, ...v.hops.slice(-2)], part: null };
  }
  return null;
}

/**
 * Step 4 for one JavaScript/TypeScript file: every call whose callee is imported, required, a Web
 * Crypto global, or named like a crypto operation is resolved with `definition()` and classified.
 */
function analyzeJsFile(path: string, text: string, language: string, reader: FileReader): FileFacts | undefined {
  const facts: FileFacts = { file: path, uses: [], rejected: [], lookalikes: [], markers: [], postQuantum: [], unmodeledImports: [], lookups: {} };
  if (text.length > MAX_FILE_BYTES) return { ...facts, skipped: "larger than 2 MB" };
  if (/\.min\.js$/.test(path) || text.split("\n", 50).some((l) => l.length > 5000)) return { ...facts, skipped: "minified or generated (very long lines)" };
  let root: any;
  try {
    root = parse({ text, path, language }).root();
  } catch (error) {
    return { ...facts, skipped: `parse failed: ${String(error).slice(0, 80)}` };
  }
  const cx: Cx = { lookups: facts.lookups, files: reader };
  const imported = importedNames(root);
  const interesting = interestingNames();
  const keyArgumentIn = (call: any) =>
    argumentsOf(call).some((a: any) => {
      const o = unwrap(a);
      return o.kind() === "object" && namedChildren(o).some((p: any) => KEY_ARGUMENT.test((p.kind() === "pair" ? p.field("key")?.text() : p.text()) ?? ""));
    });
  const consumed = new Set<string>();
  for (const call of root.findAll({ rule: { any: [{ kind: "call_expression" }, { kind: "new_expression" }] } })) {
    const chain = calleeChain(call);
    const leaf = chain.members.length ? chain.members[chain.members.length - 1] : chain.rootKind === "identifier" ? chain.root.text() : "";
    const rootName = chain.rootKind === "identifier" ? chain.root.text() : "";
    const importedFrom = chain.rootKind === "identifier" ? imported.byName.get(rootName) : undefined;
    if (importedFrom && !isRelativeModule(importedFrom.module) && !jsLibrary(importedFrom.module)) {
      if (keyArgumentIn(call)) facts.lookalikes.push({ file: path, line: calleeLine(call), language, callee: chain.text, why: `call into ${importedFrom.module} (not in the library table) that is handed key material` });
      else if (CRYPTO_VERBS.includes(leaf)) facts.lookalikes.push({ file: path, line: calleeLine(call), language, callee: chain.text, why: `named like a crypto operation; ${importedFrom.module} is not in the library table` });
      continue;
    }
    if (chain.rootKind === "this" && chain.members.length >= 2 && interesting.has(leaf)) {
      const binding = thisFieldBinding(call, chain.members, path, cx);
      const hit = binding ? bindingApi(binding) : null;
      const use = hit && binding && hit.kind !== "symmetric" && hit.kind !== "postQuantum" ? classifyJs(call, hit.kind, hit, chain.text, binding, path, language, cx) : null;
      if (use) facts.uses.push(use);
      else if (CRYPTO_VERBS.includes(leaf)) facts.lookalikes.push({ file: path, line: calleeLine(call), language, callee: chain.text, why: "method of a class field whose value was not followed" });
      continue;
    }
    const worth =
      chain.rootKind === "global" || chain.rootKind === "module" ||
      (chain.rootKind === "identifier" && (!!importedFrom || interesting.has(leaf) || rootName === "crypto" || (chain.members.length > 0 && interesting.has(chain.members[0]))));
    if (!worth) continue;
    const binding = chainBinding(chain, path, cx, 0);
    const hit = bindingApi(binding);
    if (hit && hit.kind === "symmetric") continue;
    if (hit && hit.kind === "postQuantum") {
      facts.postQuantum.push({ file: path, line: calleeLine(call), what: `${hit.library}: ${chain.text}` });
      continue;
    }
    if (hit) {
      const use = classifyJs(call, hit.kind, hit, chain.text, binding, path, language, cx);
      if (use?.kms && !use.algorithmFixed) {
        facts.markers.push({ file: path, line: use.line, language, value: use.api, why: `KMS call whose algorithm is not fixed in code (${use.blockers[0] ?? "decided by key metadata"}): listed, not a finding` });
        continue;
      }
      if (use) {
        facts.uses.push(use);
        for (const h of use.how) if (h.file === path) consumed.add(`${h.line}`);
        consumed.add(`${use.line}`);
      }
      continue;
    }
    if (binding.t === "made" && (binding.path.includes("()") || binding.kind)) continue;
    const verb = CRYPTO_VERBS.includes(leaf);
    if (binding.t === "repo" && verb && repositoryCodeUsesCrypto(binding, cx)) {
      facts.lookalikes.push({ file: path, line: calleeLine(call), language, callee: chain.text, why: `calls the repository's own ${binding.declKind} (${binding.at.file}:${binding.at.line}), whose file uses a crypto library: the library calls are reported where they happen` });
      continue;
    }
    if (binding.t === "repo" && verb) {
      facts.rejected.push({ file: path, line: calleeLine(call), language, callee: chain.text, reason: `\`${chain.text}\` resolves to the repository's own ${binding.declKind} (${binding.at.file}:${binding.at.line}), not to a crypto library`, definedAt: binding.at });
      continue;
    }
    if (binding.t === "module" && !jsLibrary(binding.module) && !isRelativeModule(binding.module)) {
      if (keyArgumentIn(call)) facts.lookalikes.push({ file: path, line: calleeLine(call), language, callee: chain.text, why: `call into ${binding.module} (not in the library table) that is handed key material` });
      else if (verb) facts.lookalikes.push({ file: path, line: calleeLine(call), language, callee: chain.text, why: `named like a crypto operation; ${binding.module} is not in the library table` });
      continue;
    }
    if (verb && (binding.t === "param" || binding.t === "unknown")) facts.lookalikes.push({ file: path, line: calleeLine(call), language, callee: chain.text, why: binding.t === "param" ? "method of a value passed in as a parameter: what it is cannot be followed" : `not resolved (${binding.why})` });
  }
  addCallers(root, facts, cx, FUNCTION_KINDS);
  for (const mod of imported.modules) if (!jsLibrary(mod.module) && !isRelativeModule(mod.module) && /crypt|sign|jwt|jws|jwk|saml|pgp|ssh|tls|x509|cert|kms|keyvault|ecdsa|ed25519|rsa|secp|curve/i.test(mod.module)) facts.unmodeledImports.push({ file: path, line: mod.line, what: mod.module });
  for (const s of root.findAll({ rule: { any: [{ kind: "string" }, { kind: "template_string" }] } })) {
    const v = stringValue(s);
    if (v === null || !isMarkerIdentifier(v)) continue;
    const line = lineOf(s);
    if (consumed.has(`${line}`) && facts.uses.some((u) => u.algorithmFixed && u.how.some((h) => h.file === path && h.line === line))) continue;
    facts.markers.push({ file: path, line, language, value: v, why: "algorithm identifier outside a classified call that fixes it" });
  }
  return JSON.parse(JSON.stringify(facts));
}

/**
 * `this.<field>.<method>(...)`: `definition()` on the field, then the value the class gives it (a field
 * initializer, or an assignment `this.<field> = ...` in the class).
 */
function thisFieldBinding(call: any, members: string[], file: string, cx: Cx): Binding | null {
  let member = call.field("function");
  for (let i = 0; i < members.length - 1 && member?.kind() === "member_expression"; i++) member = member.field("object");
  return classFieldBinding(member, members, file, cx);
}

/** {@link thisFieldBinding} from the `this.<field>` member expression, with the member names that follow it. */
function classFieldBinding(member: any, members: string[], file: string, cx: Cx): Binding | null {
  const field = members[0];
  const call = member;
  const prop = member?.kind() === "member_expression" ? member.field("property") : null;
  const d = prop ? definitionOf(prop, cx, "definition (class field)") : null;
  const cls = (d ? [d.node, ...d.node.ancestors()] : call.ancestors()).find((a: any) => a.kind() === "class_declaration" || a.kind() === "class" || a.kind() === "class_body");
  if (!cls) return null;
  let value: any = null;
  for (const f of cls.findAll({ rule: { kind: "public_field_definition" } })) {
    if (f.field("name")?.text() === field && f.field("value")) value = f.field("value");
  }
  if (!value) {
    for (const a of cls.findAll({ rule: { kind: "assignment_expression" } })) {
      if (a.field("left")?.text() === `this.${field}`) {
        value = a.field("right");
        break;
      }
    }
  }
  if (!value) return null;
  const base = bindingOfExpression(value, file, cx, 1);
  const hop: Hop = { file: fileOfNode(value), line: lineOf(value), what: `this.${field} = ${value.text().replace(/\s+/g, " ").slice(0, 60)}` };
  if (base.t === "made" || base.t === "module" || base.t === "global") return { ...base, path: [...base.path, ...members.slice(1)], hops: [...base.hops, hop] } as Binding;
  return null;
}

/** Methods of key, key-pair and certificate objects, by the operation they do: classified through the call that made the object. */
const KEY_OBJECT_METHODS: Record<string, string> = {
  export: "key-export", toCryptoKey: "key-export", getPublicKey: "key-export", getPrivateKey: "key-export", getPublic: "key-export", getPrivate: "key-export",
  sign: "sign", verify: "verify", encrypt: "encrypt", decrypt: "decrypt", computeSecret: "key-agreement", derive: "key-agreement", generateKeys: "keygen",
  keyFromPublic: "key-import", keyFromPrivate: "key-import", keyFromSecret: "key-import", genKeyPair: "keygen", keyPair: "keygen",
  checkIssued: "cert-verify", checkPrivateKey: "cert-verify",
};

/**
 * One level of reach for each use: `references()` on the name of the function the use sits in gives
 * the places that call it (in this file for Python, across the selected files for JS/TS).
 */
function addCallers(root: any, facts: FileFacts, cx: Cx, kinds: string[]) {
  if (!facts.uses.length) return;
  const functions = kinds.flatMap((k) => {
    try {
      return root.findAll({ rule: { kind: k } });
    } catch {
      return [];
    }
  });
  for (const use of facts.uses) {
    if (use.file !== facts.file) continue;
    const around = functions.filter((f: any) => f.range().start.line + 1 <= use.line && f.range().end.line + 1 >= use.line).sort((a: any, b: any) => b.range().start.index - a.range().start.index)[0];
    if (!around) continue;
    const declarator = around.parent()?.kind() === "variable_declarator" ? around.parent() : null;
    const nameNode = around.field("name") ?? declarator?.field("name");
    if (!nameNode || nameNode.kind() === "object_pattern" || nameNode.kind() === "array_pattern") continue;
    let refs: any[] = [];
    try {
      refs = nameNode.references();
    } catch {
      refs = [];
    }
    cx.lookups[`references (callers of the enclosing function): ${refs.length ? "found" : "none"}`] = (cx.lookups[`references (callers of the enclosing function): ${refs.length ? "found" : "none"}`] ?? 0) + 1;
    const sites: Hop[] = [];
    for (const r of refs) {
      const f = relativePath(r.root);
      for (const n of r.nodes) {
        if (f === facts.file && n.range().start.index === nameNode.range().start.index) continue;
        sites.push({ file: f, line: lineOf(n), what: `uses ${nameNode.text()}` });
      }
    }
    sites.sort((a, b) => (a.file === b.file ? a.line - b.line : a.file < b.file ? -1 : 1));
    use.callers = { function: nameNode.text(), count: sites.length, sites: sites.slice(0, 5) };
  }
}

/** The API a binding names, or what kind of non-finding it is. */
function bindingApi(b: Binding): { kind: string; library: string; api: string } | null {
  if (b.t === "global") return lookupApi("<global>", b.path);
  if (b.t === "module") {
    const lib = jsLibrary(b.module);
    if (lib?.symmetricOnly) return { kind: "symmetric", library: lib.library, api: lib.library };
    if (lib?.postQuantum) return { kind: "postQuantum", library: lib.library, api: lib.library };
    return lookupApi(b.module, b.path);
  }
  if (b.t === "made") {
    const i = b.path.indexOf("()");
    if (i < 0) return null;
    const ctor = b.path.slice(0, i);
    const rest = b.path.slice(i + 1).filter((p) => p !== "()");
    const method = rest[rest.length - 1];
    if (rest.length === 1) {
      const instance = lookupInstanceMethod(b.module, ctor, method);
      if (instance) return instance;
    }
    const maker = lookupApi(b.module, ctor);
    if (maker && method && KEY_OBJECT_METHODS[method]) return { kind: `made.method:${KEY_OBJECT_METHODS[method]}`, library: maker.library, api: `${maker.api} → .${method}()`, maker };
    return null;
  }
  return null;
}

/**
 * Whether repository code a call resolves to sits in a file that imports a modeled public-key library:
 * then the call is a wrapper, not "not cryptography", and is listed rather than rejected.
 */
function repositoryCodeUsesCrypto(binding: Binding, cx: Cx): boolean {
  if (binding.t !== "repo" || !binding.node) return false;
  const root = binding.node.getRoot().root();
  const cryptoNames = new Set<string>();
  for (const [name, imp] of importedNames(root).byName) {
    const lib = jsLibrary(imp.module);
    if (lib && !lib.symmetricOnly && !lib.postQuantum) cryptoNames.add(name);
  }
  if (/\bcrypto\.subtle\b/.test(binding.node.text())) return true;
  return binding.node.findAll({ rule: { kind: "identifier" } }).some((id: any) => cryptoNames.has(id.text()));
}

/** Local names bound by `import` and `require` in a file (read syntactically, as a filter before any lookup), and the modules imported. */
function importedNames(root: any): { byName: Map<string, { module: string; line: number }>; modules: { module: string; line: number }[] } {
  const byName = new Map<string, { module: string; line: number }>();
  const modules: { module: string; line: number }[] = [];
  for (const stmt of root.findAll({ rule: { kind: "import_statement" } })) {
    const source = stringValue(stmt.field("source"));
    if (!source) continue;
    modules.push({ module: source, line: lineOf(stmt) });
    for (const id of stmt.findAll({ rule: { kind: "identifier" } })) byName.set(id.text(), { module: source, line: lineOf(stmt) });
  }
  for (const req of root.findAll({ rule: { kind: "call_expression" } })) {
    const f = req.field("function");
    if (!f || (f.text() !== "require" && f.kind() !== "import")) continue;
    const source = stringValue(argumentsOf(req)[0]);
    if (!source) continue;
    modules.push({ module: source, line: lineOf(req) });
    const decl = req.ancestors().find((a: any) => a.kind() === "variable_declarator");
    if (!decl || unwrap(decl.field("value"))?.id() !== req.id()) continue;
    for (const id of decl.field("name")?.findAll({ rule: { any: [{ kind: "identifier" }, { kind: "shorthand_property_identifier_pattern" }] } }) ?? []) byName.set(id.text(), { module: source, line: lineOf(req) });
    if (decl.field("name")?.kind() === "identifier") byName.set(decl.field("name").text(), { module: source, line: lineOf(req) });
  }
  return { byName, modules };
}

/** Every API leaf name in the JS table, plus {@link CRYPTO_VERBS}. */
function interestingNames(): Set<string> {
  const out = new Set<string>([...CRYPTO_VERBS, ...Object.keys(KEY_OBJECT_METHODS)]);
  for (const lib of Object.values(JS_LIBRARIES)) {
    for (const key of Object.keys(lib.apis ?? {})) for (const part of key.split(".")) out.add(part);
    for (const [ctor, methods] of Object.entries(lib.instances ?? {})) {
      for (const part of ctor.split(".")) out.add(part);
      for (const m of Object.keys(methods)) out.add(m);
    }
  }
  return out;
}

/* ================================================================================================ */
/* Python: which library each call really reaches                                                   */
/* ================================================================================================ */

/**
 * Modeled Python APIs by full dotted path, written from each library's documented API. A call is
 * looked up by the dotted path its callee resolves to (`rsa.generate_private_key` imported from
 * `cryptography.hazmat.primitives.asymmetric` → `cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key`).
 * Values say how to read the call (see {@link classifyPython}); `#` marks methods of objects made by a
 * modeled constructor or factory.
 */
const PY_APIS: Record<string, string> = {
  ...pyCryptography(),
  "jwt.encode": "py.jwtEncode", "jwt.decode": "py.jwtDecode", "jwt.PyJWKClient": "py.jwks", "jwt.api_jwt.encode": "py.jwtEncode", "jwt.api_jwt.decode": "py.jwtDecode", "jwt.PyJWT.encode": "py.jwtEncode",
  "jose.jwt.encode": "py.jwtEncode", "jose.jwt.decode": "py.jwtDecode", "jose.jws.sign": "py.jwtEncode", "jose.jws.verify": "py.jwtDecode", "jose.jwk.construct": "py.algArg:key-import:1:algorithm", "jose.jwe.encrypt": "py.algArg:encrypt:3:algorithm",
  "authlib.jose.JsonWebToken": "py.algArg:jwt-verify:0:algorithms", "authlib.jose.JsonWebSignature": "py.algArg:jwt-sign:0:algorithms", "authlib.jose.jwt.encode": "py.headerAlg:jwt-sign:0", "authlib.jose.jwt.decode": "py.unknown:jwt-verify",
  "authlib.jose.RSAKey.generate_key": "py.bitsArg:RSA:0:key_size", "authlib.jose.ECKey.generate_key": "py.algArg:keygen:0:crv", "authlib.jose.OKPKey.generate_key": "py.algArg:keygen:0:crv", "authlib.jose.JsonWebKey.import_key": "py.unknown:key-import",
  ...pyCryptodome("Crypto"), ...pyCryptodome("Cryptodome"),
  "nacl.signing.SigningKey": "py.fixed:Ed25519:key-import", "nacl.signing.SigningKey.generate": "py.fixed:Ed25519:keygen", "nacl.signing.VerifyKey": "py.fixed:Ed25519:key-import",
  "nacl.public.PrivateKey": "py.fixed:X25519:key-import", "nacl.public.PrivateKey.generate": "py.fixed:X25519:keygen", "nacl.public.PublicKey": "py.fixed:X25519:key-import", "nacl.public.Box": "py.fixed:X25519:key-agreement", "nacl.public.SealedBox": "py.fixed:X25519:encrypt",
  "nacl.bindings.crypto_sign": "py.fixed:Ed25519:sign", "nacl.bindings.crypto_sign_open": "py.fixed:Ed25519:verify", "nacl.bindings.crypto_sign_keypair": "py.fixed:Ed25519:keygen", "nacl.bindings.crypto_box": "py.fixed:X25519:encrypt", "nacl.bindings.crypto_box_keypair": "py.fixed:X25519:keygen", "nacl.bindings.crypto_scalarmult": "py.fixed:X25519:key-agreement",
  "paramiko.RSAKey.generate": "py.bitsArg:RSA:0:bits", "paramiko.DSSKey.generate": "py.bitsArg:DSA:0:bits", "paramiko.ECDSAKey.generate": "py.ecdsaBits", "paramiko.RSAKey": "py.fixed:RSA?:key-import", "paramiko.RSAKey.from_private_key_file": "py.fixed:RSA?:key-import", "paramiko.RSAKey.from_private_key": "py.fixed:RSA?:key-import",
  "paramiko.Ed25519Key": "py.fixed:Ed25519:key-import", "paramiko.Ed25519Key.from_private_key_file": "py.fixed:Ed25519:key-import", "paramiko.ECDSAKey": "py.unknown:key-import", "paramiko.ECDSAKey.from_private_key_file": "py.unknown:key-import", "paramiko.DSSKey": "py.fixed:DSA?:key-import",
  "paramiko.SSHClient#connect": "py.unknown:ssh-auth", "paramiko.Transport": "py.unknown:ssh-auth", "paramiko.SSHClient#load_host_keys": "py.unknown:host-key",
  "OpenSSL.crypto.PKey#generate_key": "py.pyopensslGen", "OpenSSL.crypto.load_privatekey": "py.unknown:key-import", "OpenSSL.crypto.load_publickey": "py.unknown:key-import", "OpenSSL.crypto.load_certificate": "py.cert:cert-parse", "OpenSSL.crypto.X509": "py.cert:cert-create", "OpenSSL.crypto.sign": "py.unknown:sign", "OpenSSL.crypto.verify": "py.unknown:verify",
  "OpenSSL.SSL.Context#set_cipher_list": "py.tls", "OpenSSL.SSL.Context#use_privatekey_file": "py.tls", "OpenSSL.SSL.Context#use_certificate_file": "py.tls", "OpenSSL.SSL.Context#set_tmp_ecdh": "py.tls",
  "ecdsa.SigningKey.generate": "py.algArg:keygen:-:curve", "ecdsa.SigningKey.from_pem": "py.unknown:key-import", "ecdsa.SigningKey.from_string": "py.algArg:key-import:-:curve", "ecdsa.VerifyingKey.from_pem": "py.unknown:key-import", "ecdsa.VerifyingKey.from_string": "py.algArg:key-import:-:curve", "ecdsa.VerifyingKey.from_der": "py.unknown:key-import", "ecdsa.SigningKey.from_der": "py.unknown:key-import",
  "rsa.newkeys": "py.bitsArg:RSA:0:nbits", "rsa.sign": "py.fixed:RSA?:sign", "rsa.verify": "py.fixed:RSA?:verify", "rsa.encrypt": "py.fixed:RSA?:encrypt", "rsa.decrypt": "py.fixed:RSA?:decrypt", "rsa.PrivateKey.load_pkcs1": "py.fixed:RSA?:key-import", "rsa.PublicKey.load_pkcs1": "py.fixed:RSA?:key-import", "rsa.PublicKey.load_pkcs1_openssl_pem": "py.fixed:RSA?:key-import",
  "josepy.JWKRSA": "py.fixed:RSA?:key-import", "josepy.JWKRSA.load": "py.fixed:RSA?:key-import", "josepy.JWKEC": "py.unknown:key-import", "josepy.JWS.sign": "py.algArg:jwt-sign:-:alg",
  "onelogin.saml2.auth.OneLogin_Saml2_Auth": "py.saml", "onelogin.saml2.utils.OneLogin_Saml2_Utils.add_sign": "py.saml", "onelogin.saml2.utils.OneLogin_Saml2_Utils.validate_sign": "py.saml", "saml2.client.Saml2Client": "py.saml", "saml2.server.Server": "py.saml",
  "oqs.Signature": "py.pq", "oqs.KeyEncapsulation": "py.pq", "pqcrypto": "py.pq",
  "boto3.client": "py.awsClient", "boto3.session.Session#client": "py.awsClient", "boto3.Session#client": "py.awsClient",
  "google.cloud.kms.KeyManagementServiceClient": "py.maker", "google.cloud.kms_v1.KeyManagementServiceClient": "py.maker",
  "google.cloud.kms.KeyManagementServiceClient#asymmetric_sign": "py.kmsUnknown:sign", "google.cloud.kms.KeyManagementServiceClient#asymmetric_decrypt": "py.kmsUnknown:decrypt", "google.cloud.kms.KeyManagementServiceClient#get_public_key": "py.kmsUnknown:key-export", "google.cloud.kms.KeyManagementServiceClient#create_crypto_key": "py.gcpCreate",
  "google.cloud.kms_v1.KeyManagementServiceClient#asymmetric_sign": "py.kmsUnknown:sign", "google.cloud.kms_v1.KeyManagementServiceClient#asymmetric_decrypt": "py.kmsUnknown:decrypt", "google.cloud.kms_v1.KeyManagementServiceClient#create_crypto_key": "py.gcpCreate",
  "azure.keyvault.keys.crypto.CryptographyClient#sign": "py.azureAlg:sign", "azure.keyvault.keys.crypto.CryptographyClient#verify": "py.azureAlg:verify", "azure.keyvault.keys.crypto.CryptographyClient#encrypt": "py.azureAlg:encrypt", "azure.keyvault.keys.crypto.CryptographyClient#decrypt": "py.azureAlg:decrypt",
  "azure.keyvault.keys.crypto.CryptographyClient#wrap_key": "py.azureAlg:encrypt", "azure.keyvault.keys.crypto.CryptographyClient#unwrap_key": "py.azureAlg:decrypt",
  "azure.keyvault.keys.KeyClient#create_rsa_key": "py.azureCreate:RSA", "azure.keyvault.keys.KeyClient#create_ec_key": "py.azureCreate:EC", "azure.keyvault.keys.KeyClient#create_key": "py.azureCreate:?",
  "ssl.SSLContext#set_ciphers": "py.tls", "ssl.SSLContext#set_ecdh_curve": "py.tls", "ssl.SSLContext#load_cert_chain": "py.tls", "ssl.create_default_context#set_ciphers": "py.tls", "ssl.create_default_context#set_ecdh_curve": "py.tls", "ssl.create_default_context#load_cert_chain": "py.tls", "ssl.wrap_socket": "py.tlsWrap",
};

/** Makers whose result gets methods in {@link PY_APIS} (`ssl.create_default_context(...)` → `#set_ciphers`). */
const PY_MAKERS = new Set(["paramiko.SSHClient", "OpenSSL.crypto.PKey", "OpenSSL.SSL.Context", "ssl.SSLContext", "ssl.create_default_context", "google.cloud.kms.KeyManagementServiceClient", "google.cloud.kms_v1.KeyManagementServiceClient", "azure.keyvault.keys.crypto.CryptographyClient", "azure.keyvault.keys.KeyClient", "boto3.session.Session", "boto3.Session"]);

/** pyca/cryptography: key generation, loading, certificates, and the padding and signature objects that name the family. */
function pyCryptography(): Record<string, string> {
  const a = "cryptography.hazmat.primitives.asymmetric";
  const out: Record<string, string> = {
    [`${a}.rsa.generate_private_key`]: "py.bitsArg:RSA:1:key_size", [`${a}.rsa.RSAPublicNumbers`]: "py.fixed:RSA?:key-import", [`${a}.rsa.RSAPrivateNumbers`]: "py.fixed:RSA?:key-import",
    [`${a}.dsa.generate_private_key`]: "py.bitsArg:DSA:0:key_size", [`${a}.dsa.generate_parameters`]: "py.bitsArg:DSA:0:key_size",
    [`${a}.dh.generate_parameters`]: "py.bitsArg:DH:1:key_size",
    [`${a}.ec.generate_private_key`]: "py.ecCurve:keygen:0", [`${a}.ec.derive_private_key`]: "py.ecCurve:key-import:1", [`${a}.ec.EllipticCurvePublicKey.from_encoded_point`]: "py.ecCurve:key-import:0",
    [`${a}.ec.ECDSA`]: "py.sigObject:ECDSA", [`${a}.ec.ECDH`]: "py.sigObject:ECDH", [`${a}.padding.PSS`]: "py.sigObject:RSA-PSS", [`${a}.padding.PKCS1v15`]: "py.sigObject:RSA", [`${a}.padding.OAEP`]: "py.sigObject:RSA-OAEP",
    "cryptography.x509.load_pem_x509_certificate": "py.cert:cert-parse", "cryptography.x509.load_der_x509_certificate": "py.cert:cert-parse", "cryptography.x509.load_pem_x509_certificates": "py.cert:cert-parse",
    "cryptography.x509.CertificateBuilder": "py.cert:cert-create", "cryptography.x509.load_pem_x509_csr": "py.cert:cert-parse", "cryptography.x509.CertificateSigningRequestBuilder": "py.cert:cert-create",
  };
  for (const [mod, id] of [["ed25519.Ed25519PrivateKey", "Ed25519"], ["ed25519.Ed25519PublicKey", "Ed25519"], ["ed448.Ed448PrivateKey", "Ed448"], ["ed448.Ed448PublicKey", "Ed448"], ["x25519.X25519PrivateKey", "X25519"], ["x25519.X25519PublicKey", "X25519"], ["x448.X448PrivateKey", "X448"], ["x448.X448PublicKey", "X448"]]) {
    out[`${a}.${mod}.generate`] = `py.fixed:${id}:keygen`;
    out[`${a}.${mod}.from_private_bytes`] = `py.fixed:${id}:key-import`;
    out[`${a}.${mod}.from_public_bytes`] = `py.fixed:${id}:key-import`;
  }
  for (const f of ["load_pem_private_key", "load_pem_public_key", "load_der_private_key", "load_der_public_key", "load_ssh_private_key", "load_ssh_public_key", "load_pem_parameters"]) out[`cryptography.hazmat.primitives.serialization.${f}`] = "py.unknown:key-import";
  return out;
}

/** PyCryptodome (`Crypto`) and PyCryptodomex (`Cryptodome`). */
function pyCryptodome(p: string): Record<string, string> {
  return {
    [`${p}.PublicKey.RSA.generate`]: "py.bitsArg:RSA:0:bits", [`${p}.PublicKey.RSA.import_key`]: "py.fixed:RSA?:key-import", [`${p}.PublicKey.RSA.importKey`]: "py.fixed:RSA?:key-import", [`${p}.PublicKey.RSA.construct`]: "py.fixed:RSA?:key-import",
    [`${p}.PublicKey.ECC.generate`]: "py.algArg:keygen:-:curve", [`${p}.PublicKey.ECC.import_key`]: "py.unknown:key-import", [`${p}.PublicKey.ECC.construct`]: "py.algArg:key-import:-:curve",
    [`${p}.PublicKey.DSA.generate`]: "py.bitsArg:DSA:0:bits", [`${p}.PublicKey.DSA.import_key`]: "py.fixed:DSA?:key-import",
    [`${p}.Signature.pkcs1_15.new`]: "py.fixed:RSA?:sign", [`${p}.Signature.PKCS1_v1_5.new`]: "py.fixed:RSA?:sign", [`${p}.Signature.pss.new`]: "py.fixed:RSA?:sign", [`${p}.Signature.PKCS1_PSS.new`]: "py.fixed:RSA?:sign",
    [`${p}.Signature.DSS.new`]: "py.unknown:sign", [`${p}.Signature.eddsa.new`]: "py.fixed:EdDSA?:sign",
    [`${p}.Cipher.PKCS1_OAEP.new`]: "py.fixed:RSA?:encrypt", [`${p}.Cipher.PKCS1_v1_5.new`]: "py.fixed:RSA?:encrypt", [`${p}.Protocol.DH.key_agreement`]: "py.unknown:key-agreement",
  };
}

/** Python fixed assets that only fix the family (key size from the key material). */
const PY_FIXED_EXTRA: Record<string, { family: Family; algorithm: string | null; bits: null }> = {
  "DSA?": { family: "DSA", algorithm: null, bits: null },
  "EdDSA?": { family: "EdDSA", algorithm: null, bits: null },
};

/** Curve classes and constants of pyca/cryptography and python-ecdsa, by name. */
function pythonCurveName(name: string): IdAsset | null {
  const n = name.replace(/\(\)$/, "").split(".").pop() ?? name;
  const map: Record<string, string> = { SECP256R1: "P-256", SECP384R1: "P-384", SECP521R1: "P-521", SECP224R1: "P-224", SECP192R1: "P-192", SECP256K1: "secp256k1", NIST256p: "P-256", NIST384p: "P-384", NIST521p: "P-521", NIST224p: "P-224", NIST192p: "P-192", SECP256k1: "secp256k1", BrainpoolP256R1: "brainpoolP256r1", BrainpoolP384R1: "brainpoolP384r1", BrainpoolP512R1: "brainpoolP512r1", BRAINPOOLP256r1: "brainpoolP256r1", BRAINPOOLP384r1: "brainpoolP384r1", BRAINPOOLP512r1: "brainpoolP512r1", Ed25519: "Ed25519", Ed448: "Ed448" };
  return map[n] ? idAsset(map[n]) : null;
}

/** Arguments of a Python call: positional list and keyword map. */
function pyArguments(call: any): { positional: any[]; keyword: Record<string, any> } {
  const positional: any[] = [];
  const keyword: Record<string, any> = {};
  for (const a of namedChildren(call.field("arguments"))) {
    if (a.kind() === "keyword_argument") keyword[a.field("name").text()] = a.field("value");
    else if (a.kind() !== "list_splat" && a.kind() !== "dictionary_splat") positional.push(a);
  }
  return { positional, keyword };
}

/** A Python callee as root identifier and attribute names: `a.b.c(...)` → `a`, `["b", "c"]`. */
function pyCalleeChain(call: any): { root: any; rootKind: string; members: string[]; text: string } {
  let node = call.field("function");
  const text = node ? node.text().replace(/\s+/g, "").slice(0, 80) : "";
  const members: string[] = [];
  for (let i = 0; i < 12 && node; i++) {
    const k = node.kind();
    if (k === "attribute") {
      members.unshift(node.field("attribute").text());
      node = node.field("object");
    } else if (k === "identifier") return { root: node, rootKind: "identifier", members, text };
    else if (k === "call") return { root: node, rootKind: "call", members, text };
    else if (k === "parenthesized_expression") node = namedChildren(node)[0];
    else return { root: node, rootKind: k, members, text };
  }
  return { root: node, rootKind: "other", members, text };
}

/** How a Python name is bound: an import (followed into repository modules by reading them), an assignment from a modeled maker, or repository code. */
type PyBinding =
  | { t: "module"; path: string; hops: Hop[] }
  | { t: "made"; maker: string; node: any; hops: Hop[] }
  | { t: "repo"; declKind: string; at: Hop; hops: Hop[] }
  | { t: "param"; hops: Hop[] }
  | { t: "unknown"; why: string; hops: Hop[] };

/** Resolves a relative or absolute Python module to a repository file, if it is one. */
function pythonModuleFile(fromFile: string, module: string, cx: Cx): string | null {
  const dir = fromFile.split("/").slice(0, -1);
  let base: string[];
  let rest: string;
  const m = /^(\.+)(.*)$/.exec(module);
  if (m) {
    base = dir.slice(0, dir.length - (m[1].length - 1));
    rest = m[2];
  } else {
    base = [];
    rest = module;
  }
  const parts = rest ? rest.split(".") : [];
  const roots = m ? [base] : [[], ["src"], ["lib"], dir.slice(0, 1)];
  for (const r of roots) {
    const p = [...r, ...parts].join("/");
    for (const candidate of [`${p}.py`, `${p}/__init__.py`]) {
      const c = candidate.replace(/^\//, "");
      if (c && cx.files.exists(c)) return c;
    }
  }
  return null;
}

/** How a Python identifier is bound: `definition()` in its file, then imports followed by module path or into repository files. */
function pyBindingOf(id: any, file: string, cx: Cx, depth = 0): PyBinding {
  if (depth > 5) return { t: "unknown", why: "too many hops", hops: [] };
  const d = definitionOf(id, cx, "definition (python callee root)");
  if (!d) return { t: "unknown", why: "definition() found nothing", hops: [] };
  return pyBindingFromDeclaration(d.node, relativePath(d.root), id.text(), cx, depth);
}

/** {@link pyBindingOf} from the node `definition()` landed on. */
function pyBindingFromDeclaration(node: any, declFile: string, name: string, cx: Cx, depth: number): PyBinding {
  const hop = (what: string): Hop => ({ file: declFile, line: lineOf(node), what });
  const chain = [node, ...node.ancestors().slice(0, 4)];
  const fromStmt = chain.find((n: any) => n.kind() === "import_from_statement");
  if (fromStmt) {
    const module = fromStmt.field("module_name").text();
    const aliased = chain.find((n: any) => n.kind() === "aliased_import");
    const imported = aliased ? aliased.field("name").text() : node.text();
    const h = hop(`from ${module} import ${imported}${aliased ? ` as ${aliased.field("alias").text()}` : ""}`);
    const local = pythonModuleFile(declFile, module, cx);
    const submodule = pythonModuleFile(declFile, `${module}${module.endsWith(".") ? "" : "."}${imported}`, cx);
    if (!local && submodule) return { t: "repo", declKind: "module", at: { file: submodule, line: 1, what: "repository module" }, hops: [h] };
    if (local) {
      const inner = pyNameInModule(local, imported, cx, depth + 1);
      if (inner) return { ...inner, hops: [h, ...inner.hops] } as PyBinding;
      const sub = pythonModuleFile(declFile, `${module}.${imported}`.replace(/^(\.+)\./, "$1"), cx);
      if (sub) return { t: "repo", declKind: "module", at: { file: sub, line: 1, what: "repository module" }, hops: [h] };
      return { t: "unknown", why: `${imported} not found in ${local}`, hops: [h] };
    }
    if (module.startsWith(".")) return { t: "unknown", why: `relative module ${module} not found`, hops: [h] };
    return { t: "module", path: `${module}.${imported}`, hops: [h] };
  }
  const importStmt = chain.find((n: any) => n.kind() === "import_statement");
  if (importStmt) {
    const aliased = chain.find((n: any) => n.kind() === "aliased_import");
    const module = aliased ? aliased.field("name").text() : node.text().split(".")[0];
    const h = hop(`import ${aliased ? `${module} as ${aliased.field("alias").text()}` : module}`);
    const local = pythonModuleFile(declFile, module, cx);
    if (local) return { t: "repo", declKind: "module", at: { file: local, line: 1, what: "repository module" }, hops: [h] };
    return { t: "module", path: module, hops: [h] };
  }
  const assignment = chain.find((n: any) => n.kind() === "assignment");
  if (assignment && assignment.field("right")) {
    const right = assignment.field("right");
    const h = hop(`${name} = ${right.text().replace(/\s+/g, " ").slice(0, 60)}`);
    if (right.kind() === "call") {
      const c = pyCalleeChain(right);
      if (c.rootKind === "identifier") {
        const b = pyBindingOf(c.root, declFile, cx, depth + 1);
        if (b.t === "module") return { t: "made", maker: [b.path, ...c.members].join("."), node: right, hops: [...b.hops, h] };
        if (b.t === "made") return { t: "made", maker: `${b.maker}#${c.members.join(".")}`, node: right, hops: [...b.hops, h] };
      }
      return { t: "unknown", why: "assigned from a call that is not modeled", hops: [h] };
    }
    if (right.kind() === "identifier" || right.kind() === "attribute") {
      const c = right.kind() === "identifier" ? { root: right, members: [] as string[] } : pyCalleeChain({ field: () => right });
      if (c.root?.kind?.() === "identifier") {
        const b = pyBindingOf(c.root, declFile, cx, depth + 1);
        if (b.t === "module") return { t: "module", path: [b.path, ...c.members].join("."), hops: [...b.hops, h] };
      }
    }
    return { t: "unknown", why: "assigned from an expression", hops: [h] };
  }
  if (chain.some((n: any) => ["parameters", "default_parameter", "typed_parameter", "typed_default_parameter", "lambda_parameters"].includes(n.kind()))) return { t: "param", hops: [hop(`parameter ${name}`)] };
  const def = chain.find((n: any) => n.kind() === "function_definition" || n.kind() === "class_definition");
  if (def) return { t: "repo", declKind: def.kind() === "class_definition" ? "class" : "function", at: hop(`${def.kind() === "class_definition" ? "class" : "def"} ${name}`), hops: [hop(`${def.kind() === "class_definition" ? "class" : "def"} ${name}`)] };
  return { t: "unknown", why: `definition() landed on ${node.kind()}`, hops: [hop(node.kind())] };
}

/**
 * A top-level name in a repository Python module, by reading and parsing that module: 2.0's Python
 * `definition()` stays inside one file, so imports between repository modules are followed here.
 */
function pyNameInModule(path: string, name: string, cx: Cx, depth: number): PyBinding | null {
  if (depth > 5 || isSecretFile(path) || isKeyFile(path)) return null;
  let root: any;
  try {
    root = parse({ text: cx.files.read(path), path, language: "python" }).root();
  } catch {
    return null;
  }
  cx.lookups["python module read (cross-file name)"] = (cx.lookups["python module read (cross-file name)"] ?? 0) + 1;
  for (const stmt of namedChildren(root)) {
    const k = stmt.kind();
    if (k === "import_from_statement" || k === "import_statement") {
      for (const n of stmt.findAll({ rule: { any: [{ kind: "aliased_import" }, { kind: "dotted_name" }] } })) {
        if (n.parent()?.kind() === "aliased_import" && n.kind() === "dotted_name") continue;
        if (k === "import_from_statement" && n.id() === stmt.field("module_name")?.id()) continue;
        const bound = n.kind() === "aliased_import" ? n.field("alias").text() : n.text().split(".").pop();
        if (bound === name) return pyBindingFromDeclaration(n.kind() === "aliased_import" ? n.field("name") : n, path, name, cx, depth);
      }
    } else if (k === "function_definition" || k === "class_definition" || k === "decorated_definition") {
      const def = k === "decorated_definition" ? stmt.field("definition") : stmt;
      if (def?.field("name")?.text() === name) return { t: "repo", declKind: def.kind() === "class_definition" ? "class" : "function", at: { file: path, line: lineOf(def), what: `def ${name}` }, hops: [{ file: path, line: lineOf(def), what: `${def.kind() === "class_definition" ? "class" : "def"} ${name}` }] };
    } else if (k === "expression_statement") {
      const a = namedChildren(stmt)[0];
      if (a?.kind() === "assignment" && a.field("left")?.text() === name) return pyBindingFromDeclaration(a.field("left"), path, name, cx, depth);
    }
  }
  return null;
}

/** A Python value imported from another module: read that module and follow the assignment. */
function pythonImportedValue(chain: any[], declFile: string, name: string, cx: Cx, depth: number): Value {
  const fromStmt = chain.find((n: any) => n.kind() === "import_from_statement");
  if (!fromStmt) return { status: "unknown", values: [], hops: [], why: `${name} is a module` };
  const module = fromStmt.field("module_name").text();
  const aliased = chain.find((n: any) => n.kind() === "aliased_import");
  const imported = aliased ? aliased.field("name").text() : name;
  const local = pythonModuleFile(declFile, module, cx);
  const hop: Hop = { file: declFile, line: lineOf(fromStmt), what: `from ${module} import ${imported}` };
  if (!local || depth > 6) return { status: "unknown", values: [], hops: [hop], why: `${imported} comes from ${module}, outside the repository` };
  let root: any;
  try {
    root = parse({ text: cx.files.read(local), path: local, language: "python" }).root();
  } catch {
    return { status: "unknown", values: [], hops: [hop], why: `${local} could not be read` };
  }
  cx.lookups["python module read (cross-file value)"] = (cx.lookups["python module read (cross-file value)"] ?? 0) + 1;
  for (const stmt of namedChildren(root)) {
    const a = stmt.kind() === "expression_statement" ? namedChildren(stmt)[0] : null;
    if (a?.kind() === "assignment" && a.field("left")?.text() === imported && a.field("right")) {
      const v = valueOf(a.field("right"), local, cx, depth + 1);
      return { ...v, hops: [hop, { file: local, line: lineOf(a), what: `${imported} =` }, ...v.hops] };
    }
  }
  return { status: "unknown", values: [], hops: [hop], why: `${imported} is not a top-level assignment in ${local}` };
}

/** A top-level constant in a repository Python module (`security.ALGORITHM` with `from app.core import security`). */
function pythonModuleConstant(path: string, name: string, cx: Cx, depth: number): Value | null {
  if (isSecretFile(path) || isKeyFile(path)) return null;
  let root: any;
  try {
    root = parse({ text: cx.files.read(path), path, language: "python" }).root();
  } catch {
    return null;
  }
  cx.lookups["python module read (module attribute)"] = (cx.lookups["python module read (module attribute)"] ?? 0) + 1;
  for (const stmt of namedChildren(root)) {
    const a = stmt.kind() === "expression_statement" ? namedChildren(stmt)[0] : null;
    if (a?.kind() === "assignment" && a.field("left")?.text() === name && a.field("right")) {
      const v = valueOf(a.field("right"), path, cx, depth + 1);
      return { ...v, hops: [{ file: path, line: lineOf(a), what: `${name} =` }, ...v.hops] };
    }
  }
  return null;
}

/** A Python attribute used as a value: a curve class, an enum member such as `SignatureAlgorithm.rs256`, or a constant on a repository object. */
function pythonAttributeValue(e: any, file: string, cx: Cx, depth: number): Value {
  const attr = e.field("attribute").text();
  const here: Hop = { file, line: lineOf(e), what: e.text().slice(0, 60) };
  const curve = pythonCurveName(attr);
  if (curve) return { status: "literal", values: [curve.algorithm], hops: [here] };
  if (/^(TYPE_RSA|TYPE_DSA|TYPE_EC|TYPE_DH)$/.test(attr)) return { status: "literal", values: [attr.slice(5).toLowerCase()], hops: [here] };
  if (/^(rs|ps|es)(256|384|512)k?$|^rsa_oaep(_256)?$|^rsa1_5$|^p_(256|384|521)(_k)?$|^ed25519$|^ecdh_es/i.test(attr)) {
    const v = attr.toLowerCase().startsWith("p_") ? attr.toUpperCase().replace("_", "-").replace(/_K$/, "K") : attr.toUpperCase().replace(/^RSA_OAEP_256$/, "RSA-OAEP-256").replace(/^RSA_OAEP$/, "RSA-OAEP");
    return { status: "literal", values: [v], hops: [here] };
  }
  if (/^[A-Z][A-Z0-9_]+$/.test(attr) && idAsset(attr)) return { status: "literal", values: [attr], hops: [here] };
  const object = e.field("object");
  if (object?.kind() === "identifier" && depth < 6) {
    const b = pyBindingOf(object, file, cx, depth + 1);
    if (b.t === "repo" && b.declKind === "module") {
      const v = pythonModuleConstant(b.at.file, attr, cx, depth + 1);
      if (v) return { ...v, hops: [here, ...v.hops] };
    }
  }
  return { status: "computed", values: [], hops: [here], why: `attribute ${e.text().slice(0, 40)}` };
}

/**
 * Step 5 for one Python file: calls whose callee is imported (or a method of an object a modeled
 * maker made) are resolved and classified; local functions named like crypto are rejected.
 */
function analyzePythonFile(path: string, text: string, reader: FileReader): FileFacts | undefined {
  const facts: FileFacts = { file: path, uses: [], rejected: [], lookalikes: [], markers: [], postQuantum: [], unmodeledImports: [], lookups: {} };
  if (text.length > MAX_FILE_BYTES) return { ...facts, skipped: "larger than 2 MB" };
  let root: any;
  try {
    root = parse({ text, path, language: "python" }).root();
  } catch (error) {
    return { ...facts, skipped: `parse failed: ${String(error).slice(0, 80)}` };
  }
  const cx: Cx = { lookups: facts.lookups, files: reader };
  const importedRoots = new Set<string>();
  for (const stmt of root.findAll({ rule: { any: [{ kind: "import_statement" }, { kind: "import_from_statement" }] } })) {
    for (const n of stmt.findAll({ rule: { any: [{ kind: "aliased_import" }, { kind: "dotted_name" }] } })) {
      if (stmt.kind() === "import_from_statement" && n.id() === stmt.field("module_name")?.id()) continue;
      if (n.kind() === "dotted_name" && n.parent()?.kind() === "aliased_import") continue;
      importedRoots.add(n.kind() === "aliased_import" ? n.field("alias").text() : stmt.kind() === "import_statement" ? n.text().split(".")[0] : n.text());
    }
    const first = namedChildren(stmt)[0];
    const mod = stmt.kind() === "import_from_statement" ? stmt.field("module_name").text() : (first?.kind() === "aliased_import" ? first.field("name").text() : first?.text()) ?? "";
    if (!mod.startsWith(".") && !pythonModuleFile(path, mod, cx) && !Object.keys(PY_APIS).some((k) => k.startsWith(mod.split(".")[0] + ".") || k === mod) && /crypt|sign|jwt|jose|jwk|saml|pgp|ssh|tls|x509|cert|kms|keyvault|ecdsa|ed25519|rsa|secp|curve|nacl|sodium/i.test(mod)) facts.unmodeledImports.push({ file: path, line: lineOf(stmt), what: mod });
  }
  const consumed = new Set<number>();
  const pyVerbs = new Set(["sign", "verify", "encrypt", "decrypt", "generate_private_key", "generate_key", "generate", "exchange", "sign_detached", "verify_detached", "encode", "decode", "newkeys"]);
  const makerVars = new Set<string>();
  for (const call of root.findAll({ rule: { kind: "call" } })) {
    const chain = pyCalleeChain(call);
    if (chain.rootKind !== "identifier") continue;
    const rootName = chain.root.text();
    const leaf = chain.members.length ? chain.members[chain.members.length - 1] : rootName;
    if (!importedRoots.has(rootName) && !pyVerbs.has(leaf) && !makerVars.has(rootName) && !/^(set_ciphers|set_ecdh_curve|load_cert_chain|set_cipher_list|use_privatekey_file|use_certificate_file|generate_key|asymmetric_sign|asymmetric_decrypt|get_public_key|create_crypto_key|wrap_key|unwrap_key|create_rsa_key|create_ec_key|create_key|connect|create_key|get_public_key)$/.test(leaf)) continue;
    const b = pyBindingOf(chain.root, path, cx);
    if (b.t === "module") {
      const full = [b.path, ...chain.members].join(".");
      const kind = PY_APIS[full] ?? PY_APIS[full.split(".").slice(0, 1).join(".")];
      if (PY_MAKERS.has(full)) {
        const target = call.parent()?.kind() === "assignment" ? call.parent().field("left")?.text() : null;
        if (target) makerVars.add(target);
      }
      if (!kind) {
        if (pyVerbs.has(leaf) && !PY_KNOWN_PREFIXES.some((p) => full.startsWith(p))) {
          const keyArg = namedChildren(call.field("arguments")).some((a: any) => a.kind() === "keyword_argument" && KEY_ARGUMENT.test(a.field("name").text()));
          if (keyArg) facts.lookalikes.push({ file: path, line: calleeLine(call), language: "python", callee: chain.text, why: `call into ${b.path.split(".")[0]} (not in the library table) that is handed key material` });
        }
        continue;
      }
      if (kind === "py.pq") {
        facts.postQuantum.push({ file: path, line: lineOf(call), what: full });
        continue;
      }
      const use = classifyPython(call, kind, full, chain.text, b.hops, path, cx);
      if (use?.kms && !use.algorithmFixed) {
        facts.markers.push({ file: path, line: use.line, language: "python", value: use.api, why: "KMS call whose algorithm is not fixed in code: listed, not a finding" });
        continue;
      }
      if (use) {
        facts.uses.push(use);
        consumed.add(use.line);
        for (const h of use.how) if (h.file === path) consumed.add(h.line);
      }
      continue;
    }
    if (b.t === "made") {
      const key = `${b.maker}#${chain.members.join(".")}`;
      const makerBase = b.maker.split("#")[0];
      if (/^boto3\.(client|session\.Session#client|Session#client)$/.test(b.maker) && chain.members.length === 1) {
        const use = classifyBotoKms(call, b.node, chain.members[0], chain.text, b.hops, path, cx);
        if (use?.kms && !use.algorithmFixed) facts.markers.push({ file: path, line: use.line, language: "python", value: use.api, why: "KMS call whose algorithm is not fixed in code: listed, not a finding" });
        else if (use) {
          facts.uses.push(use);
          consumed.add(use.line);
        }
        continue;
      }
      const kind = PY_APIS[key] ?? PY_APIS[`${makerBase}#${chain.members.join(".")}`];
      if (kind) {
        const use = classifyPython(call, kind, key, chain.text, b.hops, path, cx, b.node);
        if (use?.kms && !use.algorithmFixed) {
          facts.markers.push({ file: path, line: use.line, language: "python", value: use.api, why: "KMS call whose algorithm is not fixed in code: listed, not a finding" });
          continue;
        }
        if (use) {
          facts.uses.push(use);
          consumed.add(use.line);
        }
        continue;
      }
      if (pyVerbs.has(leaf) && chain.members.length === 1 && ["sign", "verify", "encrypt", "decrypt", "exchange"].includes(leaf)) {
        const maker = PY_APIS[b.maker];
        if (maker) {
          const made = classifyPython(b.node, maker, b.maker, b.maker.split(".").slice(-2).join("."), b.hops, relativePath(b.node.getRoot()), cx);
          if (made && made.family !== "unknown") {
            const use = { ...made, file: path, line: calleeLine(call), operation: leaf === "exchange" ? "key-agreement" : leaf, callee: chain.text, api: `${made.api} → .${leaf}()`, how: [...b.hops, { file: made.file, line: made.line, what: `key made by ${made.api}` }], partOf: { file: made.file, line: made.line, what: made.api }, blockers: [...made.blockers] };
            use.fn = functionOf(use.operation, use.family);
            facts.uses.push(use);
            consumed.add(use.line);
            continue;
          }
        }
      }
    }
    if (["sign", "verify", "encrypt", "decrypt", "exchange"].includes(leaf) && chain.members.length >= 1) {
      const sigObj = pySignatureObjectArg(call, path, cx);
      if (sigObj) {
        facts.uses.push(sigObj);
        consumed.add(sigObj.line);
        continue;
      }
    }
    if (b.t === "repo" && ["sign", "verify", "encrypt", "decrypt", "generate_private_key", "generate_key", "exchange"].includes(leaf) && pythonFunctionUsesCrypto(b.at.file, b.at.line, cx)) {
      facts.lookalikes.push({ file: path, line: calleeLine(call), language: "python", callee: chain.text, why: `calls the repository's own ${b.declKind} (${b.at.file}:${b.at.line}), whose module uses a crypto library: the library calls are reported where they happen` });
      continue;
    }
    if (b.t === "repo" && pyVerbs.has(leaf) && ["sign", "verify", "encrypt", "decrypt", "generate_private_key", "generate_key", "exchange"].includes(leaf)) {
      facts.rejected.push({ file: path, line: calleeLine(call), language: "python", callee: chain.text, reason: `\`${chain.text}\` resolves to the repository's own ${b.declKind} (${b.at.file}:${b.at.line}), not to a crypto library`, definedAt: b.at });
      continue;
    }
    if (["sign", "verify", "encrypt", "decrypt", "exchange"].includes(leaf) && (b.t === "param" || b.t === "unknown" || b.t === "made") && chain.members.length >= 1) facts.lookalikes.push({ file: path, line: calleeLine(call), language: "python", callee: chain.text, why: b.t === "param" ? "method of a value passed in as a parameter: what it is cannot be followed" : `not resolved (${b.t === "unknown" ? b.why : "made by an unmodeled call"})` });
  }
  addCallers(root, facts, cx, ["function_definition"]);
  for (const s of root.findAll({ rule: { kind: "string" } })) {
    const v = stringValue(s);
    if (v === null || !isMarkerIdentifier(v)) continue;
    const line = lineOf(s);
    if (consumed.has(line) && facts.uses.some((u) => u.algorithmFixed && u.how.some((h) => h.file === path && h.line === line))) continue;
    facts.markers.push({ file: path, line, language: "python", value: v, why: "algorithm identifier outside a classified call that fixes it" });
  }
  return JSON.parse(JSON.stringify(facts));
}

/** boto3 KMS client methods: the service name must be "kms"; the keyword argument names the algorithm or key spec. */
function classifyBotoKms(call: any, maker: any, method: string, callee: string, hops: Hop[], file: string, cx: Cx): Use | null {
  const m = pyArguments(maker);
  const svc = m.positional[0] ?? m.keyword.service_name;
  const sv = svc ? valueOf(svc, file, cx) : null;
  if (!sv || sv.status !== "literal" || sv.values[0] !== "kms") return null;
  const op = Object.keys(AWS_KMS_OPERATIONS()).find((o) => o.replace(/([a-z])([A-Z])/g, "$1_$2").toLowerCase() === method);
  if (!op) return null;
  const spec = AWS_KMS_OPERATIONS()[op];
  const { keyword } = pyArguments(call);
  const u: Use = { file, line: calleeLine(call), language: "python", library: "boto3 (AWS KMS)", api: `boto3 kms.${method}`, callee, operation: spec.op, family: "unknown", algorithm: null, bits: null, curve: null, fn: functionOf(spec.op, "unknown"), protocol: "KMS (AWS)", algorithmFixed: false, bitsFixed: false, how: hops.slice(0, 6), blockers: [], partOf: null, kms: true };
  if (!spec.field) {
    u.blockers.push("algorithm and key size: KMS key metadata, not code");
    return u;
  }
  const node = keyword[spec.field] ?? (op === "CreateKey" ? keyword.CustomerMasterKeySpec : undefined);
  if (!node) {
    if (op === "CreateKey" || /Encrypt|Decrypt/.test(op)) return null;
    u.blockers.push(`${spec.field}: not written in this call`);
    return u;
  }
  const v = valueOf(node, file, cx);
  const a = v.status === "literal" ? idAsset(v.values[0] as string) : null;
  if (a?.symmetric) return null;
  if (a) {
    applyAsset(u, a, "", true, true);
    u.how.push(...v.hops.slice(-2).map((h) => ({ ...h, what: `${spec.field} ${h.what}` })));
  } else blockedBy(u, spec.field, v);
  if (!/^CreateKey|GenerateDataKeyPair/.test(op)) {
    u.bitsFixed = false;
    u.blockers.push("key size: KMS key metadata, not code");
  }
  return u;
}

/**
 * Whether a repository Python function's body uses a name its module imports from a modeled crypto
 * library: then a call to it is a wrapper and is listed, not rejected.
 */
function pythonFunctionUsesCrypto(path: string, line: number, cx: Cx): boolean {
  if (!path || isSecretFile(path) || isKeyFile(path)) return false;
  let root: any;
  try {
    root = parse({ text: cx.files.read(path), path, language: "python" }).root();
  } catch {
    return false;
  }
  const def = root.findAll({ rule: { any: [{ kind: "function_definition" }, { kind: "class_definition" }] } }).find((d: any) => lineOf(d) === line);
  if (!def) return false;
  const cryptoNames = new Set<string>();
  for (const stmt of root.findAll({ rule: { any: [{ kind: "import_statement" }, { kind: "import_from_statement" }] } })) {
    const mod = stmt.kind() === "import_from_statement" ? stmt.field("module_name").text() : "";
    for (const n of stmt.findAll({ rule: { any: [{ kind: "aliased_import" }, { kind: "dotted_name" }] } })) {
      if (stmt.kind() === "import_from_statement" && n.id() === stmt.field("module_name")?.id()) continue;
      if (n.kind() === "dotted_name" && n.parent()?.kind() === "aliased_import") continue;
      const full = stmt.kind() === "import_from_statement" ? `${mod}.${n.kind() === "aliased_import" ? n.field("name").text() : n.text()}` : (n.kind() === "aliased_import" ? n.field("name").text() : n.text());
      if (!PY_KNOWN_PREFIXES.some((p) => `${full}.`.startsWith(p)) || /^(hashlib|hmac|secrets)\b/.test(full)) continue;
      cryptoNames.add(n.kind() === "aliased_import" ? n.field("alias").text() : stmt.kind() === "import_statement" ? n.text().split(".")[0] : n.text());
    }
  }
  return def.findAll({ rule: { kind: "identifier" } }).some((id: any) => cryptoNames.has(id.text()));
}

/** Module prefixes the Python table models (calls into them that are not listed are not lookalikes). */
const PY_KNOWN_PREFIXES = ["cryptography.", "jwt.", "jose.", "authlib.", "Crypto.", "Cryptodome.", "nacl.", "paramiko.", "OpenSSL.", "ecdsa.", "rsa.", "josepy.", "onelogin.", "saml2.", "oqs.", "boto3.", "google.cloud.kms", "azure.keyvault.", "ssl.", "hashlib.", "hmac.", "secrets."];

/** `key.sign(data, padding.PSS(...), hashes.SHA256())`: a pyca padding or signature object argument names the family. */
function pySignatureObjectArg(call: any, file: string, cx: Cx): Use | null {
  const chain = pyCalleeChain(call);
  const leaf = chain.members[chain.members.length - 1];
  for (const a of namedChildren(call.field("arguments"))) {
    const arg = a.kind() === "keyword_argument" ? a.field("value") : a;
    if (arg?.kind() !== "call") continue;
    const inner = pyCalleeChain(arg);
    if (inner.rootKind !== "identifier") continue;
    const b = pyBindingOf(inner.root, file, cx);
    if (b.t !== "module") continue;
    const kind = PY_APIS[[b.path, ...inner.members].join(".")];
    if (!kind?.startsWith("py.sigObject:")) continue;
    const fam = kind.split(":")[1];
    const family: Family = fam.startsWith("RSA") ? "RSA" : fam === "ECDSA" ? "ECDSA" : "ECDH";
    const use: Use = {
      file, line: calleeLine(call), language: "python", library: "cryptography", api: `cryptography ${inner.text}(...) passed to .${leaf}()`, callee: chain.text,
      operation: leaf === "exchange" ? "key-agreement" : leaf, family, algorithm: fam, bits: null, curve: null, fn: functionOf(leaf, family), protocol: null,
      algorithmFixed: true, bitsFixed: false, how: [...b.hops, { file, line: lineOf(arg), what: `${inner.text}(...) names ${fam}` }], blockers: ["key size: decided by the key object, which arrives from outside this call"], partOf: null, kms: false,
    };
    const keyRoot = chain.rootKind === "identifier" ? pyBindingOf(chain.root, file, cx) : null;
    if (keyRoot?.t === "made") {
      const maker = PY_APIS[keyRoot.maker];
      if (maker) {
        const made = classifyPython(keyRoot.node, maker, keyRoot.maker, keyRoot.maker, keyRoot.hops, relativePath(keyRoot.node.getRoot()), cx);
        if (made && made.bits !== null && (made.family === family || (family === "ECDH" && made.family === "ECDSA"))) {
          use.bits = made.bits;
          use.bitsFixed = made.bitsFixed;
          use.curve = made.curve;
          use.blockers = made.blockers;
          use.how.push({ file: made.file, line: made.line, what: `key made by ${made.api}` });
          use.partOf = { file: made.file, line: made.line, what: made.api };
        }
      }
    }
    return use;
  }
  return null;
}

/** Classifies one Python call that reaches a modeled library (see {@link PY_APIS}). */
function classifyPython(call: any, kind: string, full: string, callee: string, hops: Hop[], file: string, cx: Cx, makerNode?: any): Use | null {
  const { positional, keyword } = pyArguments(call);
  const library = full.split(/[.#]/)[0] === "Crypto" ? "pycryptodome" : full.split(/[.#]/)[0] === "Cryptodome" ? "pycryptodomex" : full.split(/[.#]/)[0] === "jwt" ? "pyjwt" : full.split(/[.#]/)[0] === "jose" ? "python-jose" : full.split(/[.#]/)[0] === "nacl" ? "pynacl" : full.split(/[.#]/)[0] === "OpenSSL" ? "pyopenssl" : full.split(/[.#]/)[0] === "onelogin" ? "python3-saml" : full.split(/[.#]/)[0] === "saml2" ? "pysaml2" : full.split(/[.#]/)[0];
  const parts = kind.split(":");
  const base = parts[0];
  const u: Use = {
    file, line: calleeLine(call), language: "python", library, api: full, callee, operation: parts[2] ?? parts[1] ?? "other",
    family: "unknown", algorithm: null, bits: null, curve: null, fn: "other", protocol: null, algorithmFixed: false, bitsFixed: false, how: hops.slice(0, 8), blockers: [], partOf: null, kms: false,
  };
  const arg = (index: string | number | undefined, name: string) => keyword[name] ?? (index === "-" || index === undefined ? undefined : positional[Number(index)]);
  const fromIds = (node: any, label: string, bitsToo = true): "symmetric" | IdAsset | null => {
    if (!node) {
      u.blockers.push(`${label}: not given in code`);
      return null;
    }
    const v = listValues(valueOf(node, file, cx), file, cx);
    if (v.status !== "literal" && v.status !== "multiple") {
      blockedBy(u, label, v);
      u.how.push(...v.hops.slice(-2));
      return null;
    }
    const r = assetOfIds(v.values);
    if (r.symmetricOnly) return "symmetric";
    if (!r.asset) {
      u.blockers.push(`${label}: ${v.values.map((x) => JSON.stringify(x)).join(", ")} is not a public-key algorithm identifier`);
      return null;
    }
    applyAsset(u, r.asset, "", !r.ambiguous && v.status === "literal", bitsToo && !r.ambiguous && v.status === "literal");
    u.how.push(...v.hops.slice(-3).map((h) => ({ ...h, what: `${label} ${h.what}` })));
    if (r.ambiguous) u.blockers.push(`${label}: several values, chosen at run time`);
    return r.asset;
  };
  if (base === "py.fixed") {
    const a = FIXED_ASSETS[parts[1]] ?? PY_FIXED_EXTRA[parts[1]];
    u.operation = parts[2];
    u.family = a.family;
    u.algorithm = a.algorithm;
    u.bits = a.bits;
    u.curve = (a as any).curve ?? null;
    u.algorithmFixed = a.family !== "unknown";
    u.bitsFixed = a.bits !== null;
    u.fn = functionOf(u.operation, a.family);
    if (!u.bitsFixed) u.blockers.push("key size: decided by the key material");
    return u;
  }
  if (base === "py.unknown" || base === "py.kmsUnknown") {
    u.operation = parts[1];
    u.fn = functionOf(u.operation, "unknown");
    if (base === "py.kmsUnknown") (u.kms = true), (u.protocol = "KMS");
    if (/ssh|host-key/.test(u.operation)) u.protocol = "SSH";
    u.blockers.push(base === "py.kmsUnknown" ? "algorithm and key size: KMS key metadata, not code" : "algorithm and key size: decided by the key material or the peer");
    return u;
  }
  if (base === "py.cert") {
    u.operation = parts[1];
    u.protocol = "X.509";
    u.blockers.push("algorithm and key size: decided by the certificate or key");
    return u;
  }
  if (base === "py.bitsArg") {
    const [, fam, idx, name] = parts;
    u.operation = "keygen";
    u.family = fam as Family;
    u.algorithm = fam;
    u.algorithmFixed = true;
    u.fn = functionOf("keygen", u.family);
    const node = arg(idx, name);
    const v = node ? valueOf(node, file, cx) : null;
    if (v && v.status === "literal" && typeof v.values[0] === "number") {
      u.bits = v.values[0];
      u.bitsFixed = true;
      u.how.push(...v.hops.slice(-3).map((h) => ({ ...h, what: `${name} ${h.what}` })));
    } else if (v) {
      blockedBy(u, name, v);
      u.how.push(...v.hops.slice(-2));
    } else u.blockers.push(`${name}: library default, not written in code`);
    return u;
  }
  if (base === "py.ecdsaBits") {
    u.operation = "keygen";
    u.family = "ECDSA";
    u.algorithm = "ECDSA";
    u.algorithmFixed = true;
    const node = arg(0, "bits");
    const v = node ? valueOf(node, file, cx) : null;
    if (v && v.status === "literal" && typeof v.values[0] === "number") (u.bits = v.values[0]), (u.bitsFixed = true);
    else u.blockers.push("bits: library default (256 in paramiko), not written in code");
    return u;
  }
  if (base === "py.ecCurve") {
    u.operation = parts[1];
    u.family = "ECDSA";
    u.algorithm = "EC";
    u.algorithmFixed = true;
    const node = arg(parts[2], "curve");
    const c = node?.kind() === "call" ? pythonCurveName(pyCalleeChain(node).members.slice(-1)[0] ?? pyCalleeChain(node).root.text()) : null;
    if (c) {
      u.algorithm = `EC ${c.curve}`;
      u.curve = c.curve ?? null;
      u.bits = c.bits;
      u.bitsFixed = true;
      u.how.push({ file, line: lineOf(node), what: `curve ${node.text().slice(0, 40)}` });
    } else if (node) {
      const v = valueOf(node, file, cx);
      const a = v.status === "literal" ? idAsset(v.values[0] as string) : null;
      if (a?.curve) applyAsset(u, { ...a, family: "ECDSA" }, "", true, true);
      else blockedBy(u, "curve", v);
    } else u.blockers.push("curve: not given in code");
    return u;
  }
  if (base === "py.algArg") {
    const [, op, idx, name] = parts;
    u.operation = op;
    if (/jwt/.test(op)) u.protocol = "JWT";
    const r = fromIds(arg(idx, name), name);
    if (r === "symmetric") return null;
    if (u.family === "ECDSA" && u.curve && op === "keygen") u.algorithm = `EC ${u.curve}`;
    if (!/keygen|key-import/.test(op) && !(u.family === "ECDSA" && u.bits)) u.bitsFixed = false;
    return u;
  }
  if (base === "py.headerAlg") {
    u.operation = parts[1];
    u.protocol = "JWT";
    const header = arg(parts[2], "header");
    const hv = header ? valueOf(header, file, cx) : null;
    const alg = hv?.node ? propertyOf(hv.node, "alg") : null;
    const r = fromIds(alg, "alg");
    if (r === "symmetric") return null;
    if (u.family !== "ECDSA") u.bitsFixed = false;
    return u;
  }
  if (base === "py.jwtEncode" || base === "py.jwtDecode") {
    u.operation = base === "py.jwtEncode" ? "jwt-sign" : "jwt-verify";
    u.protocol = "JWT";
    u.fn = "signature";
    const node = base === "py.jwtEncode" ? arg(2, "algorithm") : arg(2, "algorithms");
    if (!node) {
      if (base === "py.jwtEncode") return null;
      if (looksLikeSharedSecret(arg(1, "key"), file, cx)) return null;
      u.blockers.push("algorithms: not pinned in this call");
      return u;
    }
    const r = fromIds(node, base === "py.jwtEncode" ? "algorithm" : "algorithms");
    if (r === "symmetric") return null;
    if (u.family !== "ECDSA") u.bitsFixed = false;
    return u;
  }
  if (base === "py.jwks") {
    u.operation = "jwks";
    u.protocol = "JWKS";
    u.fn = "signature";
    u.blockers.push("algorithm and key size: decided by the keys the key set serves");
    return u;
  }
  if (base === "py.pyopensslGen") {
    u.operation = "keygen";
    const t = positional[0] ? valueOf(positional[0], file, cx) : null;
    const type = t?.status === "literal" ? String(t.values[0]) : null;
    if (type) {
      u.family = type === "rsa" ? "RSA" : type === "dsa" ? "DSA" : type === "ec" ? "ECDSA" : "DH";
      u.algorithm = u.family;
      u.algorithmFixed = true;
    } else u.blockers.push("key type: not fixed in code");
    const b = positional[1] ? valueOf(positional[1], file, cx) : null;
    if (b?.status === "literal" && typeof b.values[0] === "number") (u.bits = b.values[0]), (u.bitsFixed = true);
    else u.blockers.push("bits: not fixed in code");
    return u;
  }
  if (base === "py.saml") {
    u.operation = "sign";
    u.protocol = "SAML";
    u.fn = "signature";
    u.blockers.push("algorithm and key size: decided by the SAML settings and the configured certificate");
    return u;
  }
  if (base === "py.awsClient") {
    return null;
  }
  if (base === "py.gcpCreate") {
    u.operation = "keygen";
    u.kms = true;
    u.protocol = "KMS (Google Cloud)";
    const req = arg(0, "request") ?? keyword.crypto_key;
    const v = req ? valueOf(req, file, cx) : null;
    const ck = v?.node ? propertyOf(v.node, "crypto_key") ?? propertyOf(v.node, "cryptoKey") : null;
    const ckv = ck ? valueOf(ck, file, cx) : null;
    const vt = ckv?.node ? propertyOf(ckv.node, "version_template") : null;
    const vtv = vt ? valueOf(vt, file, cx) : null;
    const alg = vtv?.node ? propertyOf(vtv.node, "algorithm") : null;
    const r = fromIds(alg, "algorithm");
    if (r === "symmetric") return null;
    return u;
  }
  if (base === "py.azureAlg") {
    u.operation = parts[1];
    u.kms = true;
    u.protocol = "KMS (Azure Key Vault)";
    const r = fromIds(arg(0, "algorithm"), "algorithm");
    if (r === "symmetric") return null;
    u.bitsFixed = false;
    u.blockers.push("key size: KMS key metadata, not code");
    return u;
  }
  if (base === "py.azureCreate") {
    u.operation = "keygen";
    u.kms = true;
    u.protocol = "KMS (Azure Key Vault)";
    if (parts[1] === "?") {
      const r = fromIds(arg(1, "key_type"), "key_type", false);
      if (r === "symmetric") return null;
    } else {
      u.family = parts[1] === "RSA" ? "RSA" : "ECDSA";
      u.algorithm = parts[1];
      u.algorithmFixed = true;
    }
    if (u.family === "RSA") {
      const v = keyword.size ? valueOf(keyword.size, file, cx) : null;
      if (v?.status === "literal" && typeof v.values[0] === "number") (u.bits = v.values[0]), (u.bitsFixed = true);
      else u.blockers.push("size: service default, not written in code");
    } else if (u.family === "ECDSA") {
      const v = keyword.curve ? valueOf(keyword.curve, file, cx) : null;
      const c = v?.status === "literal" ? idAsset(v.values[0] as string) : null;
      if (c) applyAsset(u, { ...c, family: "ECDSA" }, "", true, true);
      else u.blockers.push("curve: service default, not written in code");
    }
    return u;
  }
  if (base === "py.tls" || base === "py.tlsWrap") {
    u.operation = "tls-config";
    u.protocol = "TLS";
    if (base === "py.tlsWrap" && !keyword.ciphers && !keyword.certfile && !keyword.keyfile) return null;
    u.blockers.push("cipher suites, groups and certificates: configured here; the peer and the TLS library still negotiate");
    return u;
  }
  if (base === "py.maker" || base === "py.sigObject") return null;
  return null;
}

/* ================================================================================================ */
/* Step 6: Rust, Go, Java, config files and command lines (text match, not verified)                */
/* ================================================================================================ */

/**
 * Line patterns per file kind, from each ecosystem's documented crypto APIs and configuration
 * directives. A match is a candidate labeled "text match, not verified": it is never a finding.
 */
const TEXT_MATCH_RULES: { kinds: string[]; id: string; family: string; regex: string; hint: string }[] = [
  { kinds: ["rs"], id: "rust-crate", family: "unknown", regex: "\\b(use|extern crate)\\s+(ring|rustls|tokio_rustls|rustls_pemfile|webpki|openssl|aws_lc_rs|rsa|p256|p384|p521|k256|ecdsa|ed25519_dalek|ed25519|x25519_dalek|curve25519_dalek|jsonwebtoken|ml_kem|ml_dsa|pqcrypto|oqs|signature|pkcs8|spki|x509_parser|rcgen|ssh_key|minisign_verify|sequoia_openpgp|pgp)\\b", hint: "use of a crypto crate" },
  { kinds: ["rs"], id: "rust-api", family: "unknown", regex: "\\b(Ed25519KeyPair|EcdsaKeyPair|RsaKeyPair|UnparsedPublicKey|signature::(ED25519|ECDSA_|RSA_)\\w*|agreement::(X25519|ECDH_P256|ECDH_P384)|EphemeralPrivateKey|SigningKey|VerifyingKey|RsaPrivateKey|RsaPublicKey|Pkcs1v15Sign|Oaep::new|EncodingKey::from_(rsa|ec|ed)_(pem|der)|DecodingKey::from_(rsa|ec|ed|jwk)\\w*|Algorithm::(RS|PS|ES)\\d+|Algorithm::EdDSA|PKey::|Rsa::generate|EcKey::|EcGroup::from_curve_name|X509::|X509Builder|ClientConfig::builder|ServerConfig::builder|with_no_client_auth|dangerous\\(\\)|danger_accept_invalid_certs|StaticSecret|PublicKey::from_base64|Signature::decode)\\b", hint: "call of a public-key crate API" },
  { kinds: ["go"], id: "go-import", family: "unknown", regex: "\"(crypto/(rsa|ecdsa|ecdh|ed25519|elliptic|tls|x509|dsa)|golang\\.org/x/crypto/(ssh|ed25519|curve25519|nacl/box|nacl/sign|openpgp|acme)[^\"]*|github\\.com/(golang-jwt/jwt|go-jose/go-jose|lestrrat-go/jwx|cloudflare/circl|ProtonMail/go-crypto)[^\"]*)\"", hint: "import of a crypto package" },
  { kinds: ["go"], id: "go-api", family: "unknown", regex: "\\b(rsa\\.(GenerateKey|SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS|EncryptOAEP|DecryptOAEP|EncryptPKCS1v15)|ecdsa\\.(GenerateKey|Sign|SignASN1|Verify|VerifyASN1)|ed25519\\.(GenerateKey|Sign|Verify|NewKeyFromSeed)|ecdh\\.(P256|P384|P521|X25519)\\(\\)|elliptic\\.P(224|256|384|521)\\(\\)|x509\\.(ParseCertificate|CreateCertificate|ParsePKCS1PrivateKey|ParsePKCS8PrivateKey|ParsePKIXPublicKey|MarshalPKCS1PrivateKey)|tls\\.Config\\s*\\{|InsecureSkipVerify|CipherSuites:|CurvePreferences:|MinVersion:|jwt\\.SigningMethod(RS|ES|PS|EdDSA)\\w*|ssh\\.(ParsePrivateKey|NewSignerFromKey|PublicKeys|ParseAuthorizedKey|NewPublicKey))", hint: "call of a public-key API" },
  { kinds: ["java", "kt", "kts"], id: "java-import", family: "unknown", regex: "^\\s*import\\s+(java\\.security\\.(KeyPairGenerator|Signature|KeyFactory|interfaces\\.\\w+|spec\\.(EC|RSA)\\w+)|javax\\.crypto\\.(KeyAgreement|Cipher)|javax\\.net\\.ssl\\.\\w+|org\\.bouncycastle\\.\\S+|com\\.nimbusds\\.\\S+|io\\.jsonwebtoken\\.\\S+|com\\.auth0\\.jwt\\.\\S+)", hint: "import of a crypto API" },
  { kinds: ["java", "kt", "kts"], id: "java-api", family: "unknown", regex: "(KeyPairGenerator|Signature|KeyAgreement|KeyFactory)\\.getInstance\\(|Cipher\\.getInstance\\(\"RSA|\\.initialize\\(\\s*\\d{3,4}|new ECGenParameterSpec\\(|SignatureAlgorithm\\.(RS|ES|PS)\\d+|Algorithm\\.(RSA|ECDSA)\\d+\\(|JWSAlgorithm\\.(RS|ES|PS|EdDSA)\\w*|SSLContext\\.getInstance\\(|setEnabledCipherSuites|setEnabledProtocols", hint: "call of a public-key API" },
  { kinds: ["conf", "cnf", "cfg", "ini", "nginx.conf", "httpd.conf", "haproxy.cfg", "service"], id: "tls-server-config", family: "unknown", regex: "^\\s*(ssl_protocols|ssl_ciphers|ssl_ecdh_curve|ssl_certificate(_key)?|ssl_conf_command|ssl_prefer_server_ciphers|ssl_dhparam|SSLCipherSuite|SSLProtocol|SSLCertificate(Key)?File|SSLOpenSSLConfCmd|ssl-default-bind-ciphers|ssl-default-bind-options|ssl-min-ver|ciphersuites|ECDHParameters|CipherString|MinProtocol)\\b", hint: "TLS server or library setting" },
  { kinds: ["sshd_config", "ssh_config", "conf"], id: "ssh-config", family: "unknown", regex: "^\\s*(HostKey|HostKeyAlgorithms|KexAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms|HostbasedAcceptedAlgorithms|Ciphers|MACs|IdentityFile)\\b", hint: "SSH setting" },
  { kinds: ["yaml", "yml"], id: "yaml-tls-or-keys", family: "unknown", regex: "^\\s*(algorithm|keyAlgorithm|key_algorithm|privateKey|signatureAlgorithm|keySize|size|curve|minTLSVersion|min_tls_version|minVersion|cipherSuites|ciphers|tlsVersion|secretName|issuerRef|key_type|key_size|key_spec|KeySpec|customer_master_key_spec)\\s*:", hint: "key, certificate or TLS setting" },
  { kinds: ["tf", "hcl"], id: "terraform-keys-tls", family: "unknown", regex: "\\b(tls_private_key|tls_self_signed_cert|tls_cert_request|aws_kms_key|aws_acm_certificate|google_kms_crypto_key|azurerm_key_vault_key|azurerm_key_vault_certificate|ssl_policy|minimum_tls_version|min_tls_version|tls_min_version|customer_master_key_spec|key_spec|rsa_bits|ecdsa_curve|key_algorithm|key_type|key_size|curve)\\b", hint: "key, certificate or TLS resource or setting" },
  { kinds: ["toml", "properties", "xml", "ini"], id: "config-crypto-setting", family: "unknown", regex: "(?i)\\b(signing[_.-]?alg(orithm)?|jwt[_.-]?alg(orithm)?|key[_.-]?algorithm|tls[_.-]?(min|max)?[_.-]?version|ssl[_.-]?protocols?|cipher[_.-]?suites?|ecdh[_.-]?curve|rsa[_.-]?bits|key[_.-]?size)\\b\\s*[:=]", hint: "crypto setting" },
  { kinds: ["sh", "bash", "zsh", "ps1", "mk", "Makefile", "makefile", "GNUmakefile", "Justfile", "justfile", "Dockerfile", "Containerfile", "yaml", "yml"], id: "crypto-command", family: "unknown", regex: "\\b(openssl\\s+(genrsa|genpkey|req|ecparam|dgst|x509|rsa|ec|pkeyutl|s_client|s_server|dhparam|ca)|ssh-keygen|ssh-keyscan|cosign\\s+(sign|verify|attest|generate-key-pair)|gpg2?\\s+(--?\\S*\\s+)*(--sign|--detach-sign|-s\\b|--clearsign|--verify|--gen-key|--full-generate-key|--quick-gen-key|--import)|minisign\\s+-[SVG]|codesign\\s|signtool\\s+sign|jarsigner\\s|apksigner\\s+(sign|verify)|step\\s+(certificate|crypto)\\s|certbot\\s|mkcert\\s|age-keygen|notation\\s+sign|sigstore/cosign-installer|actions/attest-build-provenance|slsa-framework/)", hint: "command line of a signing or key tool" },
];

/** The candidates the rules give for one file. */
function textMatchCandidates(path: string, text: string) {
  const base = path.split("/").pop() ?? path;
  const kinds = new Set([extensionOf(path), base, base.startsWith("Dockerfile") ? "Dockerfile" : ""]);
  const rules = TEXT_MATCH_RULES.filter((r) => r.kinds.some((k) => kinds.has(k))).map((r) => ({ ...r, re: new RegExp(r.regex.replace(/^\(\?i\)/, ""), r.regex.startsWith("(?i)") ? "i" : "") }));
  if (!rules.length) return [];
  const out: { file: string; line: number; rule: string; family: string; hint: string; algorithmHint: string | null }[] = [];
  const lines = text.split(/\r?\n/);
  let inPrivateKey = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (inPrivateKey) {
      if (/-----END ([A-Z0-9 ]+ )?PRIVATE KEY-----/.test(line)) inPrivateKey = false;
      continue;
    }
    if (/-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----/.test(line)) {
      inPrivateKey = true;
      continue;
    }
    if (line.length > 4000) continue;
    for (const r of rules) {
      if (!r.re.test(line)) continue;
      out.push({ file: path, line: i + 1, rule: r.id, family: familyHint(line), hint: r.hint, algorithmHint: algorithmHint(line) });
      break;
    }
  }
  const language = ({ rs: "rust", go: "go", java: "java", kt: "java", kts: "java" } as Record<string, string>)[extensionOf(path)];
  if (language && out.some((o) => /-(crate|import)$/.test(o.rule))) {
    const taken = new Set(out.map((o) => o.line));
    lines.forEach((line, i) => {
      if (taken.has(i + 1) || line.length > 4000 || !CRYPTO_METHOD_CALL.test(line)) return;
      out.push({ file: path, line: i + 1, rule: `${language}-method`, family: familyHint(line), hint: "sign/verify/encrypt/decrypt call in a file that uses a crypto package", algorithmHint: algorithmHint(line) });
    });
    out.sort((a, b) => a.line - b.line);
  }
  return out;
}

/** A sign, verify, encrypt or decrypt method call (Rust, Go, Java), marked only in files that use a crypto package. */
const CRYPTO_METHOD_CALL = /(\.|::)(sign|verify|verify_strict|verify_stream|verify_prehashed|sign_prehashed|try_sign|encrypt|decrypt|Sign|Verify|Encrypt|Decrypt|initSign|initVerify)\s*\(/;

/** A family hint read off one line (for text matches): never a verdict. */
function familyHint(line: string): string {
  if (/ed25519|eddsa|ed448/i.test(line)) return "EdDSA?";
  if (/x25519|curve25519|ecdh|x448/i.test(line)) return "ECDH?";
  if (/ecdsa|secp\d+|prime256v1|P-?(256|384|521)\b|ES(256|384|512)\b|ECC_|EC_SIGN/i.test(line)) return "ECDSA?";
  if (/\brsa|RS(256|384|512)\b|PS(256|384|512)\b|PKCS1|OAEP|genrsa/i.test(line)) return "RSA?";
  if (/\bdsa\b|ssh-dss/i.test(line)) return "DSA?";
  if (/diffie|dhparam|\bDHE?\b|ffdhe|modp/i.test(line)) return "DH?";
  return "unknown";
}

/** An algorithm or size written on one line (for text matches): never a verdict. */
function algorithmHint(line: string): string | null {
  const m = /\b(RS|PS|ES)(256|384|512)K?\b|\bEd(25519|448)\b|\bX(25519|448)\b|\b(secp(256|384|521)[rk]1|prime256v1|P-(256|384|521))\b|\bRSA[-_ ]?(1024|2048|3072|4096)\b|\b(rsa_bits|key_size|keySize|size|bits)\s*[:=]\s*"?(\d{3,4})|-newkey\s+rsa:(\d{3,4})|genrsa(\s+\S+)*\s+(\d{3,4})|-t\s+(rsa|ecdsa|ed25519|dsa)(\s+-b\s+(\d+))?/i.exec(line);
  return m ? m[0].replace(/\s+/g, " ").slice(0, 40) : null;
}

/* ================================================================================================ */
/* Assembly: verdicts, coverage, and the outputs                                                    */
/* ================================================================================================ */

/** One finding in our own simple format. */
interface Finding {
  id: string;
  verdict: "confirmed" | "needs_validation" | "rejected";
  evidence_level: "code";
  file: string;
  line: number;
  language: string;
  library: string | null;
  api: string;
  callee: string;
  operation: string;
  asset: { family: Family; algorithm: string | null; key_bits: number | null; curve: string | null; function: AssetFunction; protocol: string | null; quantum_status: "vulnerable" | "unknown" };
  code_fixes: { algorithm: boolean; key_bits: boolean };
  how: Hop[];
  blockers: string[];
  part_of: Hop | null;
  kms: boolean;
  reach: { function: string; count: number; sites: Hop[] } | null;
  review: Record<string, unknown> | null;
  reason?: string;
}

/** Everything the steps found, sorted, with verdicts and coverage. */
function assembleAudit(input: { name: string; unit: string; listing: any; lines: any; dependencies: any[]; semanticRuns: Record<string, any>; textMatches: any[]; review: any }) {
  const byPlace = (a: { file: string; line: number }, b: { file: string; line: number }) => (a.file === b.file ? a.line - b.line : a.file < b.file ? -1 : 1);
  const semanticFacts: FileFacts[] = Object.values(input.semanticRuns).flatMap((r: any) => r.outputs as FileFacts[]);
  const reviewEntries: any[] = Array.isArray(input.review?.data?.entries) ? input.review.data.entries : Array.isArray(input.review?.data) ? input.review.data : [];
  const reviewFor = (u: { file: string; line: number }) => reviewEntries.find((e) => e && e.file === u.file && Number(e.line) === u.line && (!e.unit || e.unit === input.unit)) ?? null;

  const uses = semanticFacts.flatMap((f) => f.uses).sort(byPlace);
  const seen = new Map<string, number>();
  const findings: Finding[] = uses.map((u) => {
    const fixes = { algorithm: u.algorithmFixed && u.family !== "unknown", key_bits: u.bitsFixed && u.bits !== null };
    const codeDetermined = fixes.algorithm && fixes.key_bits && !u.kms;
    const review = reviewFor(u);
    const verdict = codeDetermined && review?.severity ? "confirmed" : "needs_validation";
    const blockers = [...new Set(u.blockers)];
    if (!fixes.algorithm && !blockers.some((b) => /algorithm|alg\b|key type|curve|family/i.test(b))) blockers.push("algorithm: not fixed in code (decided by the key, certificate or peer)");
    if (fixes.algorithm && !fixes.key_bits && !blockers.some((b) => /size|bits|curve|modulus/i.test(b))) blockers.push("key size: not fixed in code (decided by the key or certificate)");
    if (codeDetermined && verdict !== "confirmed") blockers.push("severity: the code fixes algorithm and key size, but severity, exposure and blast radius are judgment: no review entry rates this finding");
    if (!blockers.length) blockers.push("not established from code");
    const baseId = `${input.unit}:${u.fn}:${slug(u.algorithm ?? "unknown")}:${u.file}:${u.line}`;
    const n = (seen.get(baseId) ?? 0) + 1;
    seen.set(baseId, n);
    return {
      id: fingerprint(n > 1 ? `${baseId}:${n}` : baseId), verdict, evidence_level: "code", file: u.file, line: u.line, language: u.language, library: u.library, api: u.api, callee: redact(u.callee), operation: u.operation,
      asset: { family: u.family, algorithm: u.algorithm, key_bits: u.bits, curve: u.curve, function: u.fn, protocol: u.protocol, quantum_status: u.family === "unknown" ? "unknown" : "vulnerable" },
      code_fixes: fixes, how: dedupeHops(u.how), blockers: verdict === "confirmed" ? [] : blockers, part_of: u.partOf, kms: u.kms, reach: u.callers ?? null, review: verdict === "confirmed" ? review : null,
    };
  });
  const rejected: Finding[] = semanticFacts.flatMap((f) => f.rejected).sort(byPlace).map((r) => ({
    id: fingerprint(`${input.unit}:rejected:${r.file}:${r.line}`), verdict: "rejected", evidence_level: "code", file: r.file, line: r.line, language: r.language, library: null, api: "repository code", callee: r.callee, operation: "none",
    asset: { family: "unknown", algorithm: null, key_bits: null, curve: null, function: "other", protocol: null, quantum_status: "unknown" }, code_fixes: { algorithm: false, key_bits: false }, how: [r.definedAt], blockers: [], part_of: null, kms: false, review: null, reason: r.reason,
  }));
  const allFindings = [...findings, ...rejected].sort(byPlace);

  const candidates: Candidate[] = input.lines.outputs.flatMap((o: any) => o.candidates).sort(byPlace);
  const textMatches = input.textMatches.flatMap((o: any) => o.found).sort(byPlace).map((t: any) => ({ ...t, label: "text match, not verified" }));
  const lookalikes = semanticFacts.flatMap((f) => f.lookalikes).map((l) => ({ ...l, callee: redact(l.callee) })).sort(byPlace);
  const usedBy = new Set(uses.filter((u) => u.algorithmFixed).flatMap((u) => u.how.map((h) => `${h.file}:${h.line}`)));
  const markers = semanticFacts.flatMap((f) => f.markers).filter((m) => !usedBy.has(`${m.file}:${m.line}`)).sort(byPlace);
  const postQuantum = semanticFacts.flatMap((f) => f.postQuantum).sort(byPlace);
  const unmodeledImports = semanticFacts.flatMap((f) => f.unmodeledImports).sort(byPlace);
  const dependencies: Dependency[] = [...input.dependencies].sort(byPlace);
  const privateKeyBlocks = input.lines.outputs.flatMap((o: any) => (o.privateKeyBlocks ?? []).map((line: number) => ({ file: o.file, line }))).sort(byPlace);

  const lookups: Record<string, number> = {};
  for (const f of semanticFacts) for (const [k, n] of Object.entries(f.lookups)) lookups[k] = (lookups[k] ?? 0) + n;

  const scanned = new Set<string>(input.lines.outputs.filter((o: any) => !o.skipped).map((o: any) => o.file));
  const semanticSkipped = semanticFacts.filter((f) => f.skipped).map((f) => ({ file: f.file, reason: f.skipped! }));
  const semanticFiles = new Set(semanticFacts.filter((f) => !f.skipped).map((f) => f.file));
  const keyNames = new Set<string>(input.listing.keyAndSecretFiles.map((k: any) => k.file));
  const failures = [
    ...input.lines.failures.map((f: any) => ({ step: "line scan", ...f })),
    ...Object.entries(input.semanticRuns).flatMap(([lang, r]: [string, any]) => r.failures.map((f: any) => ({ step: lang, ...f }))),
  ].map((f) => ({ step: f.step, path: f.path, error: String(f.error).slice(0, 200) }));

  const languages: Record<string, { language: string; coverage: string; files: number; filesRead: number; semanticFiles: number; candidates: number; textMatches: number }> = {};
  const candByFile = new Map<string, number>();
  for (const c of candidates) candByFile.set(c.file, (candByFile.get(c.file) ?? 0) + 1);
  const tmByFile = new Map<string, number>();
  for (const t of textMatches) tmByFile.set(t.file, (tmByFile.get(t.file) ?? 0) + 1);
  const skipped: Record<string, number> = {};
  for (const f of input.listing.all as string[]) {
    const ext = extensionOf(f);
    const lang = LANGUAGES[ext];
    if (lang) {
      const key = `${lang.language}|${lang.coverage}`;
      const l = (languages[key] ??= { language: lang.language, coverage: lang.coverage, files: 0, filesRead: 0, semanticFiles: 0, candidates: 0, textMatches: 0 });
      l.files += 1;
      if (scanned.has(f)) l.filesRead += 1;
      if (semanticFiles.has(f)) l.semanticFiles += 1;
      l.candidates += candByFile.get(f) ?? 0;
      l.textMatches += tmByFile.get(f) ?? 0;
    }
    if (scanned.has(f)) continue;
    const reason = keyNames.has(f) ? "key or secret file: listed by name, never opened" : failures.some((x) => x.path === f) ? "read failed (see failures)" : input.lines.outputs.some((o: any) => o.file === f && o.skipped) ? "larger than 2 MB" : "not a text type the line scan reads (binary, media, data or other)";
    skipped[reason] = (skipped[reason] ?? 0) + 1;
  }
  const coverage = {
    files: { listed: input.listing.all.length, read: scanned.size, notRead: skipped, accountedFor: scanned.size + Object.values(skipped).reduce((a, b) => a + b, 0) },
    languages: Object.values(languages).sort((a, b) => (a.coverage === b.coverage ? (a.language < b.language ? -1 : 1) : COVERAGE_ORDER.indexOf(a.coverage) - COVERAGE_ORDER.indexOf(b.coverage))),
    semanticSkipped,
    failures,
    lookups,
    suppressedCandidates: input.lines.outputs.reduce((n: number, o: any) => n + (o.suppressed ?? 0), 0),
    notDone: [
      "Rust, Go and Java: pattern-level candidates only (text match, not verified); no definition() lookups",
      "Kotlin, Ruby, PHP, C#, Swift, Scala, C/C++ and other languages: not covered beyond upstream's generic line patterns",
      "Python: definition() stays inside one file in codemod 2.0; names imported from other repository modules are followed by reading those modules",
      "No types: a method on a value that arrives as a parameter (key.sign()) is listed as a lookalike, not classified",
      "No dataflow beyond definition(): values computed at run time, read from config or the environment are reported as such",
      "TLS that code only inherits (default HTTPS clients, database ssl options) is not reported",
      "Live systems, infrastructure and vendors are out of scope: code and configuration in this repository only",
    ],
  };
  return {
    schema: "pqc-audit-2.0/1",
    tool: { name: "pqc-audit", engine: "codemod@2.0.0", upstream: "Factory-AI/migrate-post-quantum@6f636d23bbcb2585ba2bcef72fcd117725a4a403 (MIT)" },
    scope: { name: input.name, unit: input.unit },
    summary: {
      findings: { confirmed: findings.filter((f) => f.verdict === "confirmed").length, needs_validation: findings.filter((f) => f.verdict === "needs_validation").length, rejected: rejected.length },
      codeDetermined: findings.filter((f) => f.code_fixes.algorithm && f.code_fixes.key_bits && !f.kms).length,
      byFamily: countBy(findings, (f) => f.asset.family),
      textMatches: textMatches.length,
      candidates: candidates.length,
      lookalikes: lookalikes.length,
      markers: markers.length,
      dependencies: dependencies.length,
      keyAndSecretFiles: input.listing.keyAndSecretFiles.length,
      review: { source: input.review?.source ?? null, entries: reviewEntries.length, error: input.review?.error ?? null },
    },
    findings: allFindings,
    textMatches,
    lookalikes,
    markers,
    postQuantum,
    unmodeledImports,
    dependencies,
    keyAndSecretFiles: input.listing.keyAndSecretFiles,
    privateKeyBlocks,
    candidates,
    coverage,
  };
}

/** Order of the coverage levels in the report. */
const COVERAGE_ORDER = ["semantic", "text match", "config", "not covered"];

/** Counts items by a key, sorted by key. */
function countBy<T>(xs: T[], key: (x: T) => string): Record<string, number> {
  const m: Record<string, number> = {};
  for (const x of xs) m[key(x)] = (m[key(x)] ?? 0) + 1;
  return Object.fromEntries(Object.entries(m).sort());
}
/**
 * Source text quoted in evidence, with anything that could be key material taken out: string literals
 * longer than 24 characters, long base64 or hex runs, and PEM markers.
 */
function redact(text: string): string {
  return text
    .replace(/-----BEGIN[^-]*-----[\s\S]*/g, "[redacted: PEM block]")
    .replace(/(["'`])([^"'`]{25,})\1/g, "$1[redacted string]$1")
    .replace(/[A-Za-z0-9+/_=-]{32,}/g, "[redacted]");
}

/** Removes repeated hops, keeping order, and redacts quoted source text. */
function dedupeHops(hops: Hop[]): Hop[] {
  const seen = new Set<string>();
  return hops.map((h) => ({ ...h, what: redact(h.what) })).filter((h) => {
    const k = `${h.file}:${h.line}:${h.what}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}
/** A short identifier-safe form of a string. */
function slug(s: string): string {
  return s.replace(/[^A-Za-z0-9]+/g, "-").replace(/^-|-$/g, "") || "unknown";
}
/** A fingerprint the Factory schema accepts. */
function fingerprint(s: string): string {
  return s.replace(/[^A-Za-z0-9._:/@+-]/g, "-").replace(/^[^A-Za-z0-9]+/, "");
}
/** A deterministic 128-bit hex digest (FNV-1a, four lanes), for the CBOM serial number. */
function digest(s: string): string {
  const lanes = [0x811c9dc5, 0x01000193 ^ 0x9e3779b9, 0x2545f491, 0x6c8e9cf5];
  for (let i = 0; i < s.length; i++) for (let l = 0; l < 4; l++) lanes[l] = Math.imul(lanes[l] ^ (s.charCodeAt(i) + l * 131), 16777619) >>> 0;
  return lanes.map((x) => x.toString(16).padStart(8, "0")).join("");
}

type Audit = ReturnType<typeof assembleAudit>;

/** The readable markdown report. */
function renderReport(audit: Audit, asOf: string | null): string {
  const L: string[] = [];
  const f = audit.findings;
  const live = f.filter((x) => x.verdict !== "rejected");
  L.push(`# Public-key crypto audit: ${audit.scope.name}`, "");
  L.push(`Read-only audit by a Codemod 2.0 workflow (\`codemod@2.0.0\`), based on Factory-AI/migrate-post-quantum @ 6f636d23 (MIT). Code and configuration in this repository only: nothing was observed on a running system, no key material was read, and this is not a certification.${asOf ? ` As of ${asOf}.` : ""}`, "");
  L.push("## Summary", "");
  L.push(`| | count |`, `|---|---|`);
  L.push(`| Findings: confirmed | ${audit.summary.findings.confirmed} |`, `| Findings: needs validation | ${audit.summary.findings.needs_validation} |`, `| of which the code fixes algorithm and key size | ${audit.summary.codeDetermined} |`);
  L.push(`| Rejected (looked like crypto, resolved to repository code) | ${audit.summary.findings.rejected} |`, `| Text matches, not verified (Rust, Go, Java, config, commands) | ${audit.summary.textMatches} |`);
  L.push(`| Lookalikes listed (not resolved) | ${audit.summary.lookalikes} |`, `| Algorithm identifiers outside a classified call | ${audit.summary.markers} |`, `| Crypto libraries in manifests | ${audit.summary.dependencies} |`, `| Key and secret files (by name only) | ${audit.summary.keyAndSecretFiles} |`);
  L.push("", `By family: ${Object.entries(audit.summary.byFamily).map(([k, n]) => `${k} ${n}`).join(", ") || "none"}.`, "");
  L.push("## Findings", "");
  if (!live.length) L.push("No public-key use was found by the semantic checks. Read the text matches and coverage below before concluding anything.", "");
  else {
    L.push("| Verdict | Where | Library / API | Operation | Family | Algorithm | Key bits | Code fixes | Severity |", "|---|---|---|---|---|---|---|---|---|");
    for (const x of live) L.push(`| ${x.verdict} | ${x.file}:${x.line} | ${x.api} | ${x.operation} | ${x.asset.family} | ${x.asset.algorithm ?? "-"} | ${x.asset.key_bits ?? "-"} | ${x.code_fixes.algorithm ? "alg" : "-"}${x.code_fixes.key_bits ? "+size" : ""} | ${(x.review as any)?.severity?.level ?? "-"} |`);
    L.push("");
    L.push("### Why each finding is not confirmed", "");
    for (const x of live.filter((y) => y.verdict === "needs_validation")) L.push(`- ${x.file}:${x.line} (${x.api}): ${x.blockers.join("; ")}`);
    L.push("");
    L.push("### How each call was resolved", "");
    for (const x of live) L.push(`- ${x.file}:${x.line} \`${x.callee}\`: ${x.how.map((h) => `${h.what} (${h.file}:${h.line})`).join(" → ")}${x.reach ? `. Enclosing \`${x.reach.function}\` is used at ${x.reach.count} place(s)${x.reach.sites.length ? `: ${x.reach.sites.map((s) => `${s.file}:${s.line}`).join(", ")}${x.reach.count > x.reach.sites.length ? ", …" : ""}` : ""} (references())` : ""}`);
    L.push("");
  }
  const rej = f.filter((x) => x.verdict === "rejected");
  L.push("## Rejected", "");
  if (!rej.length) L.push("None.", "");
  for (const x of rej) L.push(`- ${x.file}:${x.line}: ${x.reason}`);
  if (rej.length) L.push("");
  L.push("## Text matches, not verified", "", "Rust, Go, Java, config files and command lines are matched by line patterns only. Each is a place to read; none is a finding.", "");
  const tmByFile = groupByFile(audit.textMatches);
  if (!tmByFile.length) L.push("None.", "");
  for (const [file, items] of tmByFile) L.push(`- ${file}: ${items.map((t: any) => `${t.line} (${t.rule}${t.family !== "unknown" ? `, ${t.family}` : ""}${t.algorithmHint ? `, "${t.algorithmHint}"` : ""})`).join(", ")}`);
  if (tmByFile.length) L.push("");
  L.push("## Listed for a human", "");
  L.push(`Lookalikes (named like crypto, not resolved): ${audit.lookalikes.length ? "" : "none."}`);
  for (const [file, items] of groupByFile(audit.lookalikes)) L.push(`- ${file}: ${items.map((x: any) => `${x.line} \`${x.callee}\` (${x.why})`).join("; ")}`);
  L.push("", `Algorithm identifiers outside a classified call: ${audit.markers.length ? "" : "none."}`);
  for (const [file, items] of groupByFile(audit.markers)) L.push(`- ${file}: ${items.map((x: any) => `${x.line} "${x.value}"`).join(", ")}`);
  L.push("", `Imports of crypto-looking packages the library table does not model: ${audit.unmodeledImports.length ? "" : "none."}`);
  for (const [file, items] of groupByFile(audit.unmodeledImports)) L.push(`- ${file}: ${items.map((x: any) => `${x.line} ${x.what}`).join(", ")}`);
  L.push("", `Post-quantum libraries in use: ${audit.postQuantum.length ? audit.postQuantum.map((p) => `${p.file}:${p.line} (${p.what})`).join(", ") : "none."}`);
  L.push("", "## Dependencies", "");
  if (!audit.dependencies.length) L.push("No crypto library in a dependency manifest.");
  for (const d of audit.dependencies.filter((x) => !x.lockFile)) L.push(`- ${d.file}:${d.line} ${d.ecosystem} ${d.library}`);
  const locks = audit.dependencies.filter((x) => x.lockFile);
  if (locks.length) L.push(`- lock files name ${[...new Set(locks.map((d) => d.library))].sort().join(", ")}`);
  L.push("", "## Key and secret files (names only, never opened)", "");
  if (!audit.keyAndSecretFiles.length) L.push("None.");
  for (const k of audit.keyAndSecretFiles) L.push(`- ${k.file}: ${k.kind}`);
  if (audit.privateKeyBlocks.length) L.push(`- private key blocks inside other files (location only): ${audit.privateKeyBlocks.map((p: any) => `${p.file}:${p.line}`).join(", ")}`);
  L.push("", "## Coverage", "");
  L.push("| Language | Coverage | Files | Read | Semantic | Line candidates | Text matches |", "|---|---|---|---|---|---|---|");
  for (const l of audit.coverage.languages) L.push(`| ${l.language} | ${l.coverage === "semantic" ? "semantic (definition/references)" : l.coverage === "text match" ? "text match, not verified" : l.coverage === "config" ? "config: text match, not verified" : "**not covered**"} | ${l.files} | ${l.filesRead} | ${l.semanticFiles} | ${l.candidates} | ${l.textMatches} |`);
  L.push("", `Files: ${audit.coverage.files.listed} listed, ${audit.coverage.files.read} read, ${audit.coverage.files.accountedFor} accounted for. Not read: ${Object.entries(audit.coverage.files.notRead).map(([r, n]) => `${n} ${r}`).join("; ") || "none"}.`);
  if (audit.coverage.semanticSkipped.length) L.push(`Skipped by the semantic checks: ${audit.coverage.semanticSkipped.map((s) => `${s.file} (${s.reason})`).join(", ")}.`);
  if (audit.coverage.failures.length) L.push(`Failures: ${audit.coverage.failures.map((x) => `${x.step} ${x.path}: ${x.error}`).join("; ")}.`);
  L.push("", "Semantic lookups:", "");
  for (const [k, n] of Object.entries(audit.coverage.lookups).sort()) L.push(`- ${k}: ${n}`);
  L.push("", "What this audit does not do:", "");
  for (const n of audit.coverage.notDone) L.push(`- ${n}`);
  L.push("");
  return L.join("\n");
}

/** Groups items by file, in file order. */
function groupByFile<T extends { file: string }>(xs: T[]): [string, T[]][] {
  const m = new Map<string, T[]>();
  for (const x of xs) m.set(x.file, [...(m.get(x.file) ?? []), x]);
  return [...m.entries()];
}

/** A CycloneDX 1.6 cryptography bill of materials: one component per distinct algorithm, with every place it is used. */
function renderCbom(audit: Audit, asOf: string | null) {
  const live = audit.findings.filter((f) => f.verdict !== "rejected");
  const groups = new Map<string, Finding[]>();
  for (const f of live) {
    const key = `${f.asset.family}|${f.asset.algorithm ?? "unknown"}|${f.asset.key_bits ?? ""}|${f.asset.function}`;
    groups.set(key, [...(groups.get(key) ?? []), f]);
  }
  const primitive: Record<AssetFunction, string> = { signature: "signature", key_exchange: "key-agree", public_key_encryption: "pke", other: "other" };
  const components = [...groups.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([key, fs]) => {
    const a = fs[0].asset;
    return {
      type: "cryptographic-asset",
      "bom-ref": `crypto/${slug(key)}`,
      name: `${a.algorithm ?? `${a.family} (algorithm not fixed in code)`}${a.key_bits ? ` ${a.key_bits}` : ""}`,
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: primitive[a.function],
          ...(a.curve ? { curve: a.curve } : {}),
          ...(a.key_bits ? { parameterSetIdentifier: String(a.key_bits) } : {}),
          cryptoFunctions: [...new Set(fs.map((x) => CBOM_FUNCTION[x.operation] ?? "other"))].sort(),
          nistQuantumSecurityLevel: 0,
        },
      },
      evidence: { occurrences: fs.map((x) => ({ location: x.file, line: x.line, additionalContext: `${x.api} (${x.verdict})` })) },
      properties: [
        { name: "pqc-audit:family", value: a.family },
        { name: "pqc-audit:quantum_status", value: a.quantum_status },
        { name: "pqc-audit:verdicts", value: [...new Set(fs.map((x) => x.verdict))].sort().join(",") },
        { name: "pqc-audit:evidence_level", value: "code" },
      ],
    };
  });
  const body = JSON.stringify(components);
  const h = digest(`${audit.scope.unit}|${body}`);
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`,
    version: 1,
    metadata: {
      ...(asOf ? { timestamp: `${asOf}T00:00:00Z` } : {}),
      tools: { components: [{ type: "application", name: "pqc-audit (Codemod 2.0 workflow)", description: "based on Factory-AI/migrate-post-quantum @ 6f636d23 (MIT)" }] },
      component: { type: "application", name: audit.scope.name, "bom-ref": audit.scope.unit },
    },
    components,
  };
}

/** CycloneDX crypto functions by operation. */
const CBOM_FUNCTION: Record<string, string> = {
  sign: "sign", "jwt-sign": "sign", verify: "verify", "jwt-verify": "verify", keygen: "keygen", "key-agreement": "keyderive", encrypt: "encapsulate", decrypt: "decapsulate",
  "key-import": "other", "key-export": "other", "cert-parse": "verify", "cert-create": "sign", "cert-verify": "verify", jwks: "verify", "tls-config": "other", "ssh-auth": "sign", "host-key": "sign",
};

/**
 * Findings and a coverage ledger in the schema of Factory-AI/migrate-post-quantum @ 6f636d23
 * (`findings-schema.json`, `validate-findings.cjs`, `validate-coverage-ledger.cjs`).
 */
function renderFactory(audit: Audit) {
  const scope = { kind: "repository", name: audit.scope.name, unit: audit.scope.unit };
  const FOUND_BY = "codemod-pqc-audit";
  const placeOf = (f: { file: string; line: number }) => `${f.file}:${f.line}`;
  const reported = new Set(audit.findings.filter((f) => f.verdict !== "rejected").map(placeOf));
  const isPart = (f: Finding) => f.verdict !== "rejected" && !!f.part_of && placeOf(f.part_of) !== placeOf(f) && reported.has(placeOf(f.part_of));
  const records: any[] = audit.findings.filter((f) => !isPart(f)).map((f) => {
    const evidence = [
      { kind: "source", ref: f.file, line: f.line, description: `${f.api} (${f.operation}); callee \`${f.callee}\` resolved with definition(): ${f.how.slice(0, 3).map((h) => `${h.what} at ${h.file}:${h.line}`).join(" → ") || "direct"}` },
      ...f.how.slice(3).filter((h) => h.file && h.line >= 1).slice(0, 6).map((h) => ({ kind: "source", ref: h.file, line: h.line, description: h.what || "follow-up" })),
    ];
    if (f.verdict === "rejected") return { fingerprint: f.id, verdict: "rejected", title: `Not cryptography: ${f.callee} at ${f.file}:${f.line}`, scope, evidence, reason: f.reason!, found_by: FOUND_BY };
    const known = f.asset.family !== "unknown";
    const asset = {
      family: f.asset.family,
      algorithm: f.asset.algorithm ?? (known ? `${f.asset.family} (not fixed in code)` : "unknown: decided outside the code"),
      ...(f.asset.curve ? { parameters: f.asset.curve } : {}),
      ...(known ? { key_bits: f.asset.key_bits } : {}),
      function: f.asset.function,
      ...(f.asset.protocol ? { protocol: f.asset.protocol } : {}),
      quantum_status: f.asset.quantum_status,
    };
    const title = `${f.asset.algorithm ?? `${f.api} with an algorithm not fixed in code`} (${f.operation}) at ${f.file}:${f.line}`;
    if (f.verdict === "confirmed") {
      const r: any = f.review ?? {};
      return {
        fingerprint: f.id, verdict: "confirmed", title: r.title ?? title, scope, asset: { ...asset, ...(r.asset ?? {}) }, evidence, evidence_level: "code",
        ...(r.description ? { description: r.description } : {}), ...(r.on_by_default !== undefined ? { on_by_default: r.on_by_default } : {}),
        blast_radius: r.blast_radius, exposure: r.exposure, control: r.control, severity: r.severity, migration: r.migration, remediation_status: "open", confidence: r.confidence ?? "high", found_by: FOUND_BY,
        ...(r.verified_by ? { verified_by: r.verified_by } : {}),
      };
    }
    return {
      fingerprint: f.id, verdict: "needs_validation", title, scope, asset, evidence, evidence_level: "code", blockers: f.blockers, found_by: FOUND_BY,
      validation_plan: f.kms
        ? ["Read the KMS key's public metadata (key type, size, rotation) from the KMS or its provisioning code; never export key material", "Then rate severity, exposure and blast radius"]
        : f.code_fixes.algorithm && f.code_fixes.key_bits
          ? ["Rate severity, exposure and blast radius with ALGORITHMS.md bands and add a review entry for this file and line"]
          : known
            ? ["Find the key size from public key metadata or provisioning configuration (never the private key) and re-run", "Then rate severity, exposure and blast radius"]
            : ["Find where the key or algorithm is provisioned (configuration, secret store metadata) and record its public algorithm metadata only; never open key material", "Or pin the algorithm in code and re-run the workflow"],
    };
  });
  for (const f of audit.findings.filter(isPart)) {
    const owner = records.find((r: any) => r.evidence[0].ref === f.part_of!.file && r.evidence[0].line === f.part_of!.line);
    owner?.evidence.push({ kind: "source", ref: f.file, line: f.line, description: `${f.api} (${f.operation}) on the object made here` });
  }
  const unresolved = [
    ...audit.coverage.languages.filter((l) => l.coverage === "not covered").map((l) => `language not covered: ${l.language}: ${l.files} file(s), ${l.candidates} line candidate(s)`),
    ...audit.coverage.languages.filter((l) => l.coverage === "text match").map((l) => `language with text matches only (not verified): ${l.language}: ${l.files} file(s), ${l.textMatches} text match(es)`),
    ...groupByFile(audit.textMatches).map(([file, items]) => `text match, not verified, in ${file}: ${items.map((t: any) => t.line).join(", ")}`),
    ...groupByFile(audit.lookalikes).map(([file, items]) => `lookalike call(s) not resolved in ${file}: ${items.map((x: any) => x.line).join(", ")}`),
    ...groupByFile(audit.markers).map(([file, items]) => `algorithm identifier(s) outside a classified call in ${file}: ${items.map((x: any) => `${x.line} (${x.value})`).join(", ")}`),
    ...audit.keyAndSecretFiles.map((k: any) => `${k.file}: ${k.kind}, not opened`),
    ...audit.coverage.failures.map((x) => `scan failed (${x.step}) for ${x.path}: ${x.error}`),
    ...Object.entries(audit.coverage.files.notRead).map(([r, n]) => `${n} file(s) not read: ${r}`),
  ];
  const ledger = [
    {
      coverage_id: audit.scope.unit, kind: "repository", area: "product", name: audit.scope.name, status: unresolved.length ? "partial" : "covered", agent_id: FOUND_BY,
      starting_points: ["line scan: upstream crypto-patterns.json", "semantic: TypeScript, TSX, JavaScript, Python (definition/references)", "text match: Rust, Go, Java, config, command lines"],
      companions: [],
      reviewed: [...new Set([...audit.candidates.map((c) => c.file), ...audit.findings.map((x) => x.file)])].sort(),
      checks: [
        { method: "scanner", description: `upstream line patterns over ${audit.coverage.files.read} file(s)`, result: `${audit.candidates.length} candidate location(s)` },
        { method: "source", description: "Codemod 2.0 definition() lookups (TS/JS/Python)", result: Object.entries(audit.coverage.lookups).map(([k, n]) => `${n} ${k}`).join("; ") || "none" },
      ],
      result_fingerprints: records.map((r: any) => r.fingerprint),
      unresolved,
    },
    ...[
      ["system/build-and-release", "system", "build_and_release", "Build and release"],
      ["system/cloud-infrastructure", "system", "cloud_infrastructure", "Cloud infrastructure"],
      ["system/corporate-systems", "system", "corporate_systems", "Corporate systems"],
      ["vendor/all", "vendor", "vendors", "Vendors"],
    ].map(([coverage_id, kind, area, name]) => ({ coverage_id, kind, area, name, status: "out_of_scope", agent_id: null, starting_points: [], companions: [], reviewed: [], checks: [], result_fingerprints: [], unresolved: ["Out of scope: this workflow audits repository code only (no live systems, infrastructure or vendors)"] })),
  ].sort((a, b) => (a.coverage_id < b.coverage_id ? -1 : 1));
  return { findings: records.sort((a: any, b: any) => (a.fingerprint < b.fingerprint ? -1 : 1)), ledger, attribution: "Schema of Factory-AI/migrate-post-quantum @ 6f636d23bbcb2585ba2bcef72fcd117725a4a403, MIT License, Copyright (c) Factory AI" };
}

/* ================================================================================================ */
/* report.html: one self-contained page (no external assets), light and dark                        */
/* ================================================================================================ */

/** Escape text for HTML content and attribute values. */
function esc(v: unknown): string {
  return String(v ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

const HTML_STYLE = `
:root{color-scheme:light dark;--bg:#fff;--fg:#0a0a0a;--muted:#6b6b6b;--line:#e6e6e6;--card:#fafafa;--hover:#f4f4f4;--accent:#0a0a0a;--chip:#f0f0f0;
--nv:#8a5a00;--nv-bg:#fff4d6;--ok:#b42318;--ok-bg:#fee4e2;--rj:#555;--rj-bg:#ededed}
@media (prefers-color-scheme:dark){:root{--bg:#0a0a0a;--fg:#f2f2f2;--muted:#9a9a9a;--line:#262626;--card:#121212;--hover:#171717;--accent:#d6ff62;--chip:#1c1c1c;
--nv:#ffd27a;--nv-bg:#3a2a05;--ok:#ffb4ab;--ok-bg:#4a1410;--rj:#bbb;--rj-bg:#262626}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:1120px;margin:0 auto;padding:40px 24px 64px}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.brand{display:flex;align-items:center;gap:10px;color:var(--muted);font-size:13px;letter-spacing:.02em}
.dot{width:10px;height:10px;border-radius:50%;background:var(--accent)}
h1{font-size:28px;line-height:1.2;margin:10px 0 4px;letter-spacing:-.02em}
.sub{color:var(--muted);margin:0 0 28px;max-width:760px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:12px}
.card{border:1px solid var(--line);background:var(--card);border-radius:12px;padding:14px 16px}
.card .n{font-size:26px;font-weight:600;letter-spacing:-.02em}
.card .l{color:var(--muted);font-size:12.5px}
.fams{display:flex;flex-wrap:wrap;gap:8px;margin:4px 0 32px;color:var(--muted);font-size:13px;align-items:center}
.chip{background:var(--chip);border:1px solid var(--line);border-radius:999px;padding:2px 10px;color:var(--fg)}
.bar{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:12px}
input,select{font:inherit;color:var(--fg);background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:8px 10px}
input{flex:1;min-width:220px}
input:focus,select:focus{outline:2px solid var(--accent);outline-offset:-1px}
table{width:100%;border-collapse:collapse;border:1px solid var(--line);border-radius:12px;overflow:hidden}
th{text-align:left;font-weight:500;color:var(--muted);font-size:12.5px;background:var(--card);border-bottom:1px solid var(--line);padding:10px 12px}
td{padding:10px 12px;border-top:1px solid var(--line);vertical-align:top}
tr.row{cursor:pointer}
tr.row:hover td{background:var(--hover)}
tr.row td:first-child{white-space:nowrap}
.tw{display:inline-block;width:14px;color:var(--muted);transition:transform .1s}
tr.row[aria-expanded=true] .tw{transform:rotate(90deg)}
tr.more td{border-top:0;background:var(--card);padding:6px 12px 16px 38px}
tr.more h3{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:10px 0 4px;font-weight:500}
ol,ul{margin:0;padding-left:20px}
li{margin:2px 0}
.v{display:inline-block;border-radius:999px;padding:1px 9px;font-size:12px;font-weight:500;white-space:nowrap}
.v-needs_validation{color:var(--nv);background:var(--nv-bg)}
.v-confirmed{color:var(--ok);background:var(--ok-bg)}
.v-rejected{color:var(--rj);background:var(--rj-bg)}
.muted{color:var(--muted)}
.empty{border:1px dashed var(--line);border-radius:12px;padding:24px;color:var(--muted);text-align:center}
footer{margin-top:28px;color:var(--muted);font-size:12.5px}
footer a{color:inherit}
`;

const HTML_SCRIPT = `
(function(){
  var q=document.getElementById("q"),v=document.getElementById("v"),n=document.getElementById("shown");
  var rows=[].slice.call(document.querySelectorAll("tr.row"));
  function apply(){
    var t=q.value.trim().toLowerCase(),w=v.value,c=0;
    rows.forEach(function(r){
      var ok=(!w||r.getAttribute("data-verdict")===w)&&(!t||r.getAttribute("data-text").indexOf(t)!==-1);
      r.hidden=!ok;var m=r.nextElementSibling;m.hidden=!ok||r.getAttribute("aria-expanded")!=="true";if(ok)c++;
    });
    n.textContent=c+" of "+rows.length;
  }
  function toggle(r){var o=r.getAttribute("aria-expanded")==="true";r.setAttribute("aria-expanded",o?"false":"true");r.nextElementSibling.hidden=o;}
  rows.forEach(function(r){
    r.addEventListener("click",function(){toggle(r);});
    r.addEventListener("keydown",function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();toggle(r);}});
  });
  q.addEventListener("input",apply);v.addEventListener("change",apply);apply();
})();
`;

/** The HTML report: counts, then the findings, filterable by text and verdict, each with its hop chain and blockers. */
function renderHtml(full: any): string {
  const s = full.summary;
  const findings: any[] = full.findings ?? [];
  const verdictLabel: Record<string, string> = { confirmed: "confirmed", needs_validation: "needs validation", rejected: "rejected" };
  const at = (h: any) => `${h.file}:${h.line}`;
  const card = (n: unknown, label: string) => `<div class="card"><div class="n">${esc(n)}</div><div class="l">${esc(label)}</div></div>`;
  const families = Object.entries(s.byFamily ?? {});
  const rows = findings.map((f) => {
    const a = f.asset ?? {};
    const where = `${f.file}:${f.line}`;
    const lib = f.api ?? f.library ?? f.callee ?? "";
    const bits = a.key_bits ?? null;
    const how: any[] = f.how ?? [];
    const blockers: string[] = f.blockers ?? [];
    const text = [where, lib, f.callee, a.family, a.algorithm, a.curve, bits, verdictLabel[f.verdict] ?? f.verdict].filter((x) => x !== null && x !== undefined).join(" ").toLowerCase();
    const more = [
      `<h3>How it was resolved</h3>`,
      how.length ? `<ol>${how.map((h) => `<li><code>${esc(at(h))}</code> <span class="muted">·</span> <code>${esc(h.what)}</code></li>`).join("")}</ol>` : `<p class="muted">No hops recorded.</p>`,
      `<h3>Blockers</h3>`,
      blockers.length ? `<ul>${blockers.map((b) => `<li>${esc(b)}</li>`).join("")}</ul>` : `<p class="muted">None: the code fixes what this finding needs.</p>`,
      f.reach && f.reach.count ? `<h3>Reach</h3><p><code>${esc(f.reach.function)}</code> is used ${esc(f.reach.count)} time(s)${f.reach.sites?.length ? `: ${f.reach.sites.map((x: any) => `<code>${esc(at(x))}</code>`).join(", ")}` : ""}</p>` : "",
    ].join("");
    return [
      `<tr class="row" tabindex="0" aria-expanded="false" data-verdict="${esc(f.verdict)}" data-text="${esc(text)}">`,
      `<td><span class="tw">›</span><code>${esc(where)}</code></td>`,
      `<td><code>${esc(lib)}</code></td>`,
      `<td>${esc(a.algorithm ?? "—")}${a.family && a.family !== "unknown" ? ` <span class="muted">(${esc(a.family)})</span>` : ""}</td>`,
      `<td>${bits === null ? `<span class="muted">not fixed</span>` : esc(bits)}</td>`,
      `<td><span class="v v-${esc(f.verdict)}">${esc(verdictLabel[f.verdict] ?? f.verdict)}</span></td>`,
      `</tr>`,
      `<tr class="more" hidden><td colspan="5">${more}</td></tr>`,
    ].join("");
  });
  const L: string[] = [];
  L.push(`<!doctype html>`, `<html lang="en">`, `<head>`, `<meta charset="utf-8">`, `<meta name="viewport" content="width=device-width, initial-scale=1">`);
  L.push(`<title>PQC audit: ${esc(full.scope?.name)}</title>`, `<style>${HTML_STYLE}</style>`, `</head>`, `<body>`, `<main>`);
  L.push(`<div class="brand"><span class="dot"></span><span>@codemod/pqc-audit</span></div>`);
  L.push(`<h1>Public-key crypto audit: ${esc(full.scope?.name)}</h1>`);
  L.push(`<p class="sub">Where this repository uses RSA, ECDSA, EdDSA, ECDH, DH or DSA, the algorithms a large quantum computer breaks, and how much of each use the code itself decides. Code only: nothing was observed on a running system and no key material was read. This is not a certification.</p>`);
  L.push(`<div class="cards">`, card(s.findings.needs_validation, "needs validation"), card(s.findings.confirmed, "confirmed"), card(s.findings.rejected, "rejected (not crypto)"), card(s.codeDetermined, "code fixes algorithm and key size"), card(s.textMatches, "text matches, not verified"), `</div>`);
  L.push(`<div class="fams"><span>By family</span>${families.length ? families.map(([k, n]) => `<span class="chip">${esc(k)} ${esc(n)}</span>`).join("") : `<span>none</span>`}</div>`);
  if (!findings.length) {
    L.push(`<div class="empty">No public-key use was found by the semantic checks. Read the text matches and coverage in <a href="REPORT.md">REPORT.md</a> before concluding anything.</div>`);
  } else {
    L.push(`<div class="bar"><input id="q" type="search" placeholder="Filter by file, library, algorithm…" aria-label="Filter findings"><select id="v" aria-label="Verdict"><option value="">All verdicts</option>${["needs_validation", "confirmed", "rejected"].map((v) => `<option value="${v}">${verdictLabel[v]}</option>`).join("")}</select><span class="muted" id="shown" style="align-self:center"></span></div>`);
    L.push(`<table>`, `<thead><tr><th>Where</th><th>Library / API</th><th>Algorithm</th><th>Key size</th><th>Verdict</th></tr></thead>`, `<tbody>`, ...rows, `</tbody>`, `</table>`);
  }
  L.push(`<footer>Click a row for how the call was resolved and what blocks a confirmed verdict. Text matches, lookalikes, dependencies and coverage are in <a href="REPORT.md">REPORT.md</a>; everything is in <a href="findings.json">findings.json</a> and <a href="cbom.json">cbom.json</a>. Made by <code>@codemod/pqc-audit</code>, based on Factory-AI/migrate-post-quantum @ 6f636d23 (MIT).</footer>`);
  L.push(`</main>`, findings.length ? `<script>${HTML_SCRIPT}</script>` : "", `</body>`, `</html>`, "");
  return L.join("\n");
}
