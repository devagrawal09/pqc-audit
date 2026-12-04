# Notice

## Cloudflare security-audit-skill

The design of this skill is derived from [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) (commit `c1c8a8c`). The following ideas and structure come from that project and were adapted to cryptographic inventory and migration:

- the phased workflow with a parent agent, delegated agents and file ownership rules;
- the coverage ledger and its validator;
- the findings contract with `confirmed`, `needs_validation` and `rejected` verdicts, stable fingerprints and a zero-dependency validator;
- independent verification by agents that did not write the record;
- operating modes, run profiles, additive prior runs and the anti-pattern list;
- domain companion files with a common shape.

The text and code in this repository were written for this project. Where wording or code follows the original closely, it is used under the original's license, reproduced here as that license requires:

```text
MIT License

Copyright (c) 2025-2026 Cloudflare, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

This project is not affiliated with or endorsed by Cloudflare.

## Factory's internal security-priorities skill

Four parts of this skill are adapted from Factory's internal security-priorities skill, and reuse some of its wording:

- the five-area map of an organization (product, build and release, cloud infrastructure, corporate systems, vendors), with the read-back of scope and access before work starts;
- blast radius: asking of each key what falls next and what stays isolated, and looking for master keys that open several systems;
- labelling each finding as verified live, verified in code only, or stated in a document, and never claiming something about a live system that was not observed live;
- the plain-English memo and the short chat summary, with their final check.

## Copyright

Except for the Cloudflare notice reproduced above, this repository is Copyright (c) 2026 The San Francisco AI Factory Inc., released under the MIT License in [LICENSE](LICENSE).

## Standards and formats

The CBOM output follows the CycloneDX 1.6 specification, published by OWASP. Algorithm names and parameters refer to NIST and IETF publications listed in [`skills/migrate-post-quantum/ALGORITHMS.md`](skills/migrate-post-quantum/ALGORITHMS.md#primary-sources).
