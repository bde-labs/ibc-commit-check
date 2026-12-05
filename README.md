# ibc-commit-check

Check made-up IBC commitment packets for timeout, sequence, and acknowledgement rules.

[![Checks](https://github.com/bde-labs/ibc-commit-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/ibc-commit-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing. Pass a file on your machine.
uvx --from git+https://github.com/bde-labs/ibc-commit-check ibc-commit-check path/to/input.json

# Or install as a CLI command, then pass a local file
pipx install git+https://github.com/bde-labs/ibc-commit-check
ibc-commit-check path/to/input.json

# Or clone the repository and run on a bundled sample
git clone https://github.com/bde-labs/ibc-commit-check.git && cd ibc-commit-check
python3 -B -m ibc_commit_check samples/valid.json
```

`uvx` and `pipx` do not ship the bundled samples. Pass a file that already exists on your machine. After you clone the repository, `samples/valid.json` prints no lines and exits 0. `samples/bad.json` exits 1.

An engineering demo on made-up data. This is not a security audit, not a relayer, and has no network access. It is not financial advice and does not recommend any chain or token.

## Use

```
python3 -B -m ibc_commit_check [--json] FILE...
bash check
```

The exit code is 0 for no errors, 1 for findings with errors, and 2 for invalid input.

The v2 packet and acknowledgement formulas can be checked against published vectors from `lfdt-ibc/ibc-go` (Apache-2.0), commit `873b622380fbbce76ac407c6e0299fcbec557045`, `modules/core/04-channel/v2/types/commitment_test.go`. Local sample vectors are unofficial and derived.

## Contributing

Bug reports and sanitized fixtures are welcome. Open an [issue](https://github.com/bde-labs/ibc-commit-check/issues) or start a [discussion](https://github.com/bde-labs/ibc-commit-check/discussions). Run `bash check` from the repository root to verify all tests offline.
