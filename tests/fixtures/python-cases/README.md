# python-cases

Written for this workflow (not blind). Each line the expectations in `tests/expect.json` name is a
case: aliased imports, a re-export through a repository module, constants defined in another module,
a local `sign()` that is not crypto, a key object passed in as a parameter, KMS, and symmetric JWT.
No key material: keys are generated or come from parameters.
