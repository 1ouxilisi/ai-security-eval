# AI Security Eval

A reproducible evaluation toolkit for AI security testing, red-team regression, and evidence-based reporting.

> Status: repository skeleton. The complete implementation, tests, and release artifacts are being synchronized from the local working tree.

## Current release target

- Version: `v0.56.0`
- Focus: signed and time-bounded revocation lists, fail-closed verification, and reproducible evaluation reports.

## Planned structure

```text
src/                  # implementation
 tests/                # automated tests
 docs/                 # architecture and usage documentation
 examples/             # reproducible demos
 reports/              # generated evaluation evidence
 scripts/              # local automation and release helpers
```

## Verification

The local working tree is expected to provide the authoritative test, build, container, and demo commands. Those commands will be documented here after the source tree is pushed.

## Security notes

- Do not commit API keys, tokens, private keys, credentials, or raw sensitive evaluation data.
- Signed revocation data must fail closed when the signature, validity window, key, or revocation state cannot be verified.
- Evaluation reports should distinguish model timeout, infrastructure failure, and a genuine security failure.

## License

MIT License. See `LICENSE`.
