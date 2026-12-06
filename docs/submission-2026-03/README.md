# March 2026 submission documents

This folder replaces the three copies of the March 27, 2026 submission that used to live in `01_Cover_And_Packet/`, `02_Source_Code_Headless_Core/` and `submission_dist/darkspace_core_stage/`. All three copies were identical.

## Documents that changed after submission

These are the versions as submitted. The current versions are at the repo root.

- [`EXECUTIVE_SUMMARY.md`](EXECUTIVE_SUMMARY.md)
- [`README_as_submitted.md`](README_as_submitted.md) (the submitted `README.md`)
- [`REVIEWER_QUICKSTART.md`](REVIEWER_QUICKSTART.md)
- [`CONTRIBUTING.md`](CONTRIBUTING.md)
- [`SECURITY.md`](SECURITY.md)

## Documents unchanged since submission

These are identical to the root copies, so they are not duplicated here:

- [`FINAL_SUBMISSION_PACKET.md`](../../FINAL_SUBMISSION_PACKET.md)
- [`SUBMISSION_LETTER.md`](../../SUBMISSION_LETTER.md)
- [`SUBMISSION_CHECKLIST.md`](../../SUBMISSION_CHECKLIST.md)
- [`GO_NOGO_PACK.md`](../../GO_NOGO_PACK.md)
- [`STIG_VERIFICATION_CHECKLIST.md`](../../STIG_VERIFICATION_CHECKLIST.md)
- [`classified_hardening_profile.md`](../../classified_hardening_profile.md)
- [`MATURITY.md`](../../MATURITY.md), [`PACKAGING_NOTE.md`](../../PACKAGING_NOTE.md), [`CHANGELOG_CONFIG.md`](../../CHANGELOG_CONFIG.md)
- Scan and SBOM reports: [`bandit-report.json`](../../bandit-report.json), [`semgrep-report.json`](../../semgrep-report.json), [`sbom.cdx.json`](../../sbom.cdx.json), [`sbom.spdx.json`](../../sbom.spdx.json)

## Source as submitted

The submitted source snapshot is in git history. View it with:

```text
git show c7c3865:02_Source_Code_Headless_Core/<file>
```

To rebuild submission bundles from the current tree, run `build_submission_bundles.ps1` (output goes to the git-ignored `submission_dist/`).
