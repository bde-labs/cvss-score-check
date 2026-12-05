# cvss-score-check

Offline CVSS v3.1 vector parser and Base/Temporal score and severity band verifier.

[![Checks](https://github.com/bde-labs/cvss-score-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/cvss-score-check/actions/workflows/checks.yml) ![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.12+, zero dependencies):

```sh
# Run without installing on a vector list file
uvx --from git+https://github.com/bde-labs/cvss-score-check cvss-score-check vectors.txt

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/cvss-score-check
cvss-score-check --json vectors.txt

# Or clone the repository and run on the bundled synthetic samples
git clone https://github.com/bde-labs/cvss-score-check.git && cd cvss-score-check
python3 -B -m cvss_score_check samples/valid.txt
```

Example output from `samples/valid.txt` (exits 0):

```text
samples/valid.txt:2 severity-band info: computed Base score 9.8 -> Critical
samples/valid.txt:3 severity-band info: computed Base score 10.0 -> Critical
samples/valid.txt:4 severity-band info: computed Base score 0.0 -> None
samples/valid.txt:5 severity-band info: computed Base score 3.8 -> Low
samples/valid.txt:6 severity-band info: computed Base score 9.8 -> Critical
samples/valid.txt:7 severity-band info: computed Base score 9.8 -> Critical
samples/valid.txt:8 severity-band info: computed Base score 1.6 -> Low
samples/valid.txt:9 severity-band info: computed Base score 3.9 -> Low
samples/valid.txt:10 severity-band info: computed Base score 4.0 -> Medium
samples/valid.txt:11 severity-band info: computed Base score 6.9 -> Medium
samples/valid.txt:12 severity-band info: computed Base score 7.0 -> High
samples/valid.txt:13 severity-band info: computed Base score 8.9 -> High
samples/valid.txt:14 severity-band info: computed Base score 9.0 -> Critical
samples/valid.txt:15 severity-band info: computed Temporal score 9.2 (Base 10.0) -> Critical
samples/valid.txt:16 severity-band info: computed Temporal score 4.6 (Base 5.0) -> Medium
samples/valid.txt:17 severity-band info: computed Temporal score 2.3 (Base 2.5) -> Low
samples/valid.txt:18 severity-band info: computed Temporal score 8.7 (Base 9.8) -> High
samples/valid.txt:19 severity-band info: computed Temporal score 8.3 (Base 9.8) -> High
samples/valid.txt:20 severity-band info: computed Temporal score 2.6 (Base 3.1) -> Low
samples/valid.txt:21 vector-syntax info: Environmental score not computed
samples/valid.txt:21 severity-band info: computed Base score 9.8 -> Critical
samples/valid.txt summary: vectors=20 errors=0 bands None=1 Low=5 Medium=3 High=4 Critical=7
```

## Overview

An offline engineering demo for synthetic CVSS v3.1 vector lines. It checks vector syntax, Base and Temporal scores, and optional qualitative severity bands. These bands are optional in the CVSS v3.1 specification. Environmental metrics are validated but Environmental scores are not computed. CVSS v4.0 scores are not computed.

This is not a vulnerability assessment or a replacement for FIRST's calculator.

Run from this directory with Python 3.12 or later:

```sh
python3 -B -m cvss_score_check samples/valid.txt
python3 -B -m cvss_score_check --json samples/examples.txt
bash check
```

Each line contains a vector, optionally followed by a stated score and severity band. Blank lines and lines starting with `#` are ignored. Exit status is 0 for no errors, 1 for findings, and 2 for invalid input or file errors. Use `--` before filenames that start with a dash.

## Contributing

Bug reports and feature requests are welcome in [Issues](https://github.com/bde-labs/cvss-score-check/issues). Questions and general discussion belong in [Discussions](https://github.com/bde-labs/cvss-score-check/discussions).
