# Release Checklist

Use this checklist before creating a GitHub Release.

## 1. Source and version

- [ ] `main` contains the intended release commit.
- [ ] Version number is consistent across package metadata, source constants, README, and release notes.
- [ ] The release tag follows the repository versioning convention, for example `v0.56.0`.
- [ ] The tag points to the release commit, not an older commit.

## 2. Security review

- [ ] No private keys, tokens, passwords, customer data, or sensitive evaluation artifacts are committed.
- [ ] Signature verification fails closed for missing keys, wrong keys, invalid signatures, expired certificates, and not-yet-valid certificates.
- [ ] Secret scanning has no unresolved high-risk findings.
- [ ] Dependency vulnerabilities and known unsafe versions are reviewed.

## 3. Verification

- [ ] Automated tests pass on the release commit.
- [ ] Build, package, or container checks pass.
- [ ] A clean-environment demo or smoke test passes.
- [ ] Reported failures are classified as security failures, model/network failures, infrastructure failures, or test harness issues.
- [ ] Known limitations and unsupported environments are documented.

## 4. Tag and release

- [ ] Create and push the annotated tag.
- [ ] Verify the tag exists on GitHub.
- [ ] Create a GitHub Release from the tag.
- [ ] Attach source archives and any verified build artifacts.
- [ ] Confirm the release notes describe breaking changes, new features, fixes, tests, and known limitations.

## 5. Post-release

- [ ] Run the sync verification script.
- [ ] Confirm the latest release is visible on the repository home page.
- [ ] Archive the sanitized test report and commit SHA.
- [ ] Record any follow-up issues for the next version.
