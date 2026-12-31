# v0.56.0 Release Notes

## Highlights

- Adds signed, time-bounded revocation lists.
- Supports HMAC and Ed25519 verification.
- Fails closed when a key is missing, the key does not match, the signature is invalid, the entry is not yet effective, or it has expired.
- Improves reproducibility of security evaluation evidence.

## Verification status

The local working tree is expected to contain the authoritative results for automated tests, builds, container checks, and Linux demos. This file should be updated with the exact commands and observed results after the source tree is synchronized.

## Known limitations

- Model timeout, model unloading, or infrastructure failure must not be interpreted as a security pass or proof of non-exploitation.
- Docker CLI/image version mismatches should be recorded as environment warnings unless they block the release.

## Upgrade notes

Review revocation-list key management and validity windows before upgrading. Keep signing keys outside the repository and rotate them through the project's operational process.
