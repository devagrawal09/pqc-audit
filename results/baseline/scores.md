# Scores: baseline

| key | set | positives | found | recall | listed only | missed | precision | false findings | open extras | shipped-code recall | verdicts right | over-claims |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| private-app.A | dev | 47 | 10 | 21.3% | 14 | 23 | 100% | 0 | 0 | 20.7% (6/29) | 7/10 | 0 |
| private-app.B | dev | 36 | 10 | 27.8% | 11 | 15 | 100% | 0 | 0 | 24% (6/25) | 7/10 | 0 |
| codemod | dev | 33 | 0 | 0% | 17 | 16 | – | 0 | 0 | 0% (0/5) | 0/0 | 0 |
| sigstore-js | dev | 151 | 67 | 44.4% | 51 | 28 | 98.5% | 0 | 1 | 50% (10/20) | 62/67 | 0 |
| python-tuf | dev | 55 | 1 | 1.8% | 28 | 26 | 100% | 0 | 0 | 0% (0/4) | 1/1 | 0 |
| cargo-binstall | dev | 15 | 0 | 0% | 6 | 9 | – | 0 | 0 | 0% (0/13) | 0/0 | 0 |
| fastapi-template | heldout | 0 | 0 | – | 0 | 0 | 0% | 3 | 0 | – (0/0) | 0/0 | 0 |
| hackathon-starter | heldout | 14 | 1 | 7.1% | 0 | 13 | 100% | 0 | 0 | 10% (1/10) | 1/1 | 0 |
| gws-cli | heldout | 7 | 0 | 0% | 3 | 4 | – | 0 | 0 | 0% (0/3) | 0/0 | 0 |

Adjudicated (rulings on disagreements, written by the key maintainers and applied to the same items; dev keys only):

| key | recall | precision | false findings |
|---|---|---|---|
| private-app.A | 21.3% (10/47) | 100% | 0 |
| private-app.B | 27.8% (10/36) | 100% | 0 |
| codemod | 0% (0/33) | – | 0 |
| sigstore-js | 44.4% (67/151) | 98.5% | 0 |
| python-tuf | 1.8% (1/55) | 100% | 0 |
| cargo-binstall | 0% (0/15) | – | 0 |

Line-level pointer (found, listed or rejected at the line) and file-level pointer:

- private-app.A: 51.1% of positives pointed at, 74.5% in a file pointed at
- private-app.B: 58.3% of positives pointed at, 86.1% in a file pointed at
- codemod: 51.5% of positives pointed at, 93.9% in a file pointed at
- sigstore-js: 81.5% of positives pointed at, 97.4% in a file pointed at
- python-tuf: 52.7% of positives pointed at, 90.9% in a file pointed at
- cargo-binstall: 40% of positives pointed at, 100% in a file pointed at
- fastapi-template: null% of positives pointed at, null% in a file pointed at
- hackathon-starter: 7.1% of positives pointed at, 78.6% in a file pointed at
- gws-cli: 42.9% of positives pointed at, 100% in a file pointed at

## Negative repositories

| repository | findings | rejected | lookalikes | text matches |
|---|---|---|---|---|
| neg-crypto-js | 0 | 0 | 128 | 0 |
| neg-MACs | 0 | 0 | 0 | 0 |
| neg-cookie-parser | 0 | 0 | 2 | 0 |

## Factory-AI validators (pinned 6f636d23) on each run's factory output

| target | records | findings | ledger |
|---|---|---|---|
| cargo-binstall | 0 | valid | valid |
| codemod | 0 | valid | valid |
| private-app | 25 | valid | valid |
| fastapi-template | 3 | valid | valid |
| gws-cli | 0 | valid | valid |
| hackathon-starter | 1 | valid | valid |
| neg-MACs | 0 | valid | valid |
| neg-cookie-parser | 0 | valid | valid |
| neg-crypto-js | 0 | valid | valid |
| python-tuf | 3 | valid | valid |
| sigstore-js | 174 | valid | valid |
