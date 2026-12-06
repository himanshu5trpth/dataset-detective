---
name: datadiff
description: "Dataset Detective (/datadiff) — Hardboiled forensic dataset auditor exposing sneaky edits between dataset versions. Compares CSV, TSV, JSONL, and optional Parquet tables by primary or composite key, separates pure row reordering (REORDERED_ONLY) from real cell mutations, builds label-flip transition matrices, catches silent sentinel injections ('', NA, null, -999, NaN), measures PSI, exact two-sample KS D, Jensen-Shannon divergence, unit-scale shifts, and subgroup drops, and enforces lockable manifests and CI gates with sensitive values redacted by default. Use whenever the user invokes /datadiff, compares dataset_v1.csv vs dataset_v1_fixed.csv, checks dataset drift, audits label flips, or verifies dataset manifests."
metadata:
  version: 0.1.0
  alias: datadiff
  repository: https://github.com/himanshu5trpth/dataset-detective
---

# Dataset Detective (`/datadiff`)

*Someone swore nothing changed in `dataset_v1_fixed.csv`. Let us put the file under the lamp.*

Dataset Detective (`datadiff`) runs a deterministic, zero-dependency forensic autopsy comparing a `before` dataset against an `after` dataset (or verifying a single dataset against a locked `.datadiff.manifest.json`).

## Short Command and Host Syntax

- **Terminal CLI**: `datadiff --help` (or `python <skill-dir>/scripts/datadiff.py --help`)
- **Antigravity**: `/datadiff`
- **Claude**: `/dataset-detective:datadiff`
- **ChatGPT / Codex**: Mention `Dataset Detective` or `$datadiff` with the `before` and `after` dataset paths

## Forensic Investigation Workflow

### 1. Fingerprint and Validate Primary Keys
Hash the raw file and normalized schema, then verify that `--key` columns exist, contain zero null/sentinel values (`NULL_KEY`), and have zero duplicates (`DUPLICATE_KEY`):

```sh
python <skill-dir>/scripts/datadiff.py fingerprint <dataset> --key sample_id --manifest-out .datadiff.manifest.json
```

### 2. Align Rows and Separate Reordering from Tampering
Compare `before` and `after` by single or composite key (for example `--key site,sample_id`), with numeric tolerance `--atol` / `--rtol`:

```sh
python <skill-dir>/scripts/datadiff.py compare before.csv after.csv --key sample_id --label-col label --group-col site --verbose
```

- If hashes differ solely due to row or column shuffling with zero mutations and zero drops, `datadiff` reports `REORDERED_ONLY` (`PASS`).
- Sensitive cell diffs and keys stay redacted by default (`--redact` ON). Pass `--no-redact` only when authorized to inspect raw cell values.

### 3. Audit Label Flips, Sentinels, Drift, and Subgroups
Review the structured sections:
- **Label-Flip Matrix**: exact `before -> after` transitions and class-prior shifts on `--label-col`.
- **Missingness & Sentinel Spikes**: silent injections of `""`, `NA`, `null`, `-999`, and `NaN`.
- **Distribution Drift**: quantile-binned PSI, exact two-sample KS `D`, Jensen-Shannon divergence (categoricals), mean/median/IQR/min/max shifts, and multiplicative unit-scale hints (`~10x`, `~100x`, `~18x`).
- **Subgroup Representation**: per-group drops and share deltas on `--group-col`.

Frame every finding as an empirical observation and testable hypothesis. Never claim dataset drift alone caused a specific model performance change without controlled re-evaluation.

### 4. Enforce CI Gates and Export Autopsy Manifests
Gate pipelines using `--max-psi`, `--max-label-flips`, `--max-row-drop-pct`, or `verify-manifest`, and export an offline dark-mode HTML **Dataset Autopsy & Change Manifest**:

```sh
python <skill-dir>/scripts/datadiff.py compare before.csv after.csv --key sample_id --label-col label --max-psi 0.25 --max-label-flips 0 --max-row-drop-pct 5.0 --format html --output autopsy.html
```

## Bundled References

- `references/drift-metrics.md` — Exact PSI, two-sample KS `D`, JSD, and unit-scale detection definitions.
- `references/ci-thresholds.md` — Status taxonomy (`PASS`, `FAIL`, `WARNING`, `NOT_RUN`, `UNKNOWN`) and CI gate rules.
- `references/worked-example.md` — Worked `silent-v2` and `identical_reordered` session outputs.
- `assets/datadiff.config.example.json` — Sample `--config` file.
