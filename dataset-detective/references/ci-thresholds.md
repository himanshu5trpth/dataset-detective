# CI Thresholds, Status Taxonomy & Manifest Locking

## Status Taxonomy

Every report, check, and gate uses one of five canonical statuses:

| Status | Meaning | Typical Exit Code |
| --- | --- | ---: |
| `PASS` | Identical, `REORDERED_ONLY`, or all checks and configured gates satisfied | `0` |
| `WARNING` | Advisory shifts detected (mutations, label flips, or drift) when no armed CI gate failed | `0` |
| `FAIL` | Key integrity error (`DUPLICATE_KEY`, `NULL_KEY`, `KEY_COLUMN_MISSING`), manifest mismatch, or armed CI threshold breached | `1` |
| `NOT_RUN` | Optional check or gate was not configured (for example `--label-col` or `--max-psi` omitted) | `0` |
| `UNKNOWN` | Requested `--label-col` or `--group-col` is absent from one or both files | `1` |

## CI Gate Flags

| Flag | Evaluates | Example CI Setting |
| --- | --- | --- |
| `--max-psi FLOAT` | Maximum numeric or categorical PSI across shared non-key columns | `--max-psi 0.25` |
| `--max-label-flips INT` | Count of matched-key rows where `--label-col` changed (requires `--label-col`) | `--max-label-flips 0` |
| `--max-row-drop-pct FLOAT` | Percentage of `before` keys missing from `after` | `--max-row-drop-pct 5.0` |

## Lockable Dataset Manifests

Freeze an approved release snapshot with:

```sh
datadiff fingerprint data/train_v1.csv --key sample_id --label-col label --group-col site --manifest-out .datadiff.manifest.json
```

Verify downstream environments or CI builds against that manifest:

```sh
datadiff verify-manifest data/train_v1.csv .datadiff.manifest.json
```

Verification fails with exit code `1` if `raw_sha256`, `schema_sha256`, `row_count`, or primary key uniqueness diverges.

## Default Redaction Policy

- `--redact` is **ON by default** so PII, patient identifiers, or raw feature values from sample diffs never leak into CI logs or shared HTML reports.
- Pass `--no-redact` explicitly when running locally on non-sensitive fixtures and you need exact `before -> after` cell values.
