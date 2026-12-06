# Worked Example: `silent-v2` vs `identical_reordered`

## Case A: `silent-v2` (Sneaky `dataset_v1_fixed.csv` Edits)

Run the bundled demo:

```sh
datadiff demo --verbose
```

Or run the equivalent explicit command with CI gates armed:

```sh
datadiff compare examples/silent-v2/cohort_before.csv examples/silent-v2/cohort_after.csv \
  --key sample_id --label-col label --group-col site \
  --max-psi 0.25 --max-label-flips 0 --max-row-drop-pct 5.0
```

Expected forensic findings:
1. **Row drops & subgroup skew**: 120 rows -> 110 rows (`10` removed = `8.33%` drop, all from `RuralHub`, cutting `RuralHub` share from `33.3%` to `27.3%`). Triggers `--max-row-drop-pct 5.0` -> `FAIL`.
2. **Label flips**: `20` out of `110` matched rows (`18.18%`) transitioned labels (`negative -> positive`, `positive -> negative`, `borderline -> negative`). Triggers `--max-label-flips 0` -> `FAIL`.
3. **Unit-scale shift**: `biomarker_glucose` shifted from `mg/dL` (`median 109.9`) to `mmol/L` (`median 6.099`) with `PSI = 8.2831`, `KS D = 1.0000`, and unit-scale hint `~18x scale shift (e.g., mg/dL -> mmol/L)`. Triggers `--max-psi 0.25` -> `FAIL`.
4. **Silent sentinel injections**: `creatinine` jumped from `0%` to `10.91%` missing via `""`, `-999`, `NA`, `NaN`, `null`; `smoking_status` jumped from `0%` to `7.27%` missing.
5. **Default redaction**: Sample cell diffs print hashed keys (`[KEY:sha=...]`) and redacted values (`[REDACTED:num:...]`) unless `--no-redact` is explicitly requested.

## Case B: `identical_reordered` (Clean Control Alibi)

```sh
datadiff compare examples/identical_reordered/cohort_before.csv examples/identical_reordered/cohort_after.csv \
  --key sample_id --label-col label --group-col site \
  --max-psi 0.25 --max-label-flips 0 --max-row-drop-pct 0.0
```

Expected output:
- `raw_sha256` differs because rows were shuffled, but `schema_sha256` matches.
- Alignment status is `REORDERED_ONLY` (`38` reordered rows, `0` added, `0` removed, `0` mutated cells).
- `flip_count = 0`, `max_psi = 0.0000`, `max_ks_d = 0.0000`, overall status `PASS`, exit code `0`.
