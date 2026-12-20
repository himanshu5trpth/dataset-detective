<div align="center">

<img src="assets/logo.png" alt="Dataset Detective logo" width="220" />

# Dataset Detective

*Someone swore nothing changed in `dataset_v1_fixed.csv`. The fingerprints say otherwise.*

[![MIT license](https://img.shields.io/badge/license-MIT-287c65)](LICENSE) [![Version 0.1.0](https://img.shields.io/badge/version-0.1.0-4268b2)](#status) [![Platforms](https://img.shields.io/badge/platforms-ChatGPT%20%7C%20Codex%20%7C%20Claude%20%7C%20Antigravity-6957a0)](#platform-packages) [![CI workflow](https://img.shields.io/badge/CI-unittest-3b82f6)](.github/workflows/ci.yml)

</div>

Dataset Detective (`datadiff` in the terminal, `/datadiff` in slash-command hosts) compares two versions of a tabular dataset (`CSV`, `TSV`, `JSONL`, or optional Parquet, Excel, Feather, and Arrow IPC) by primary or composite key. It separates harmless row shuffling (`REORDERED_ONLY`) from genuine row drops, cell edits, label flips, silent sentinel injections (`""`, `NA`, `null`, `-999`, `NaN`), unit-scale shifts, and subgroup representation drops, while keeping sensitive cell values redacted by default.

## Why it matters and who benefits

A raw SHA-256 hash fails on any row reorder, so teams either skip data checks or miss quiet edits inside `dataset_v1_fixed.csv`. A single ETL commit can divide glucose values by `18`, swap 20 labels, replace missing measurements with `-999`, or drop 10 rows from one clinic without changing the column names.

- **Developers and MLOps engineers** catch duplicate or null primary keys (`DUPLICATE_KEY`, `NULL_KEY`), enforce `--max-psi`, `--max-label-flips`, and `--max-row-drop-pct` CI gates, and lock approved releases with `.datadiff.manifest.json`.
- **Researchers and clinical data teams** inspect full label-flip transition matrices, exact two-sample Kolmogorov-Smirnov statistics (`KS D`), Population Stability Index (`PSI`), Jensen-Shannon divergence (`JSD`), and subgroup share shifts without uploading sensitive patient cells.
- **Students and data analysts** verify whether two exports contain identical records in a different sort order (`REORDERED_ONLY`) or suffered silent unit conversions (`~18x`, `~10x`, `~100x`) before running experiments.
- **General users** open a single-file offline dark-mode HTML **Dataset Autopsy & Change Manifest** showing every delta and testable hypothesis in plain language.

## How it works

![Quick overview of the Dataset Detective forensic workflow](assets/overview.png)

## See it run

![Dataset Detective terminal walkthrough and HTML autopsy preview](assets/demo.gif)

[Read the full recorded command transcript](assets/demo-transcript.txt)

## Platform packages

| Platform | Skill location | Invocation |
| --- | --- | --- |
| Claude | `skills/datadiff/SKILL.md` with `.claude-plugin/plugin.json` | `/dataset-detective:datadiff` |
| Antigravity | `skills/datadiff/SKILL.md` with `.agents/plugins/marketplace.json` | `/datadiff` |
| ChatGPT / Codex | `skills/dataset-detective/SKILL.md` with `plugin.json` | Mention `Dataset Detective` or `$datadiff` with file paths |
| GitHub / CLI | `dataset-detective/SKILL.md` with runtime, launchers, and tests | Run `datadiff --help` or `python dataset-detective/scripts/datadiff.py --help` |

The core runtime requires Python 3.10 or newer and zero third-party packages. Optional readers and cross-checks activate when their respective libraries are installed.

## Install from GitHub or direct download

One repository supports **Claude**, **Antigravity**, **ChatGPT / Codex**, and local CLI installs without restructuring folders.

```shell
# Claude (run inside Claude Code)
/plugin marketplace add himanshu5trpth/dataset-detective
/plugin install dataset-detective@dataset-detective-marketplace

# Antigravity (Windows PowerShell)
git clone https://github.com/himanshu5trpth/dataset-detective.git "$HOME\.gemini\config\plugins\dataset-detective"

# Antigravity (macOS / Linux)
git clone https://github.com/himanshu5trpth/dataset-detective.git ~/.gemini/config/plugins/dataset-detective

# ChatGPT / Codex (Windows PowerShell)
git clone https://github.com/himanshu5trpth/dataset-detective.git "$HOME\.codex\skills\dataset-detective"

# Local CLI install via pip
git clone https://github.com/himanshu5trpth/dataset-detective.git
cd dataset-detective
python -m pip install .
datadiff --help

# Direct ZIP download
curl -L -o dataset-detective.zip https://github.com/himanshu5trpth/dataset-detective/archive/refs/heads/main.zip
```

After extracting the ZIP archive, run `python dataset-detective/scripts/datadiff.py --help`, or add the folder to `PATH` to call `datadiff.cmd` on Windows and `sh ./datadiff` on macOS or Linux.

## Quick start

Run the bundled `silent-v2` fixture and the `identical_reordered` clean control fixture with zero setup:

```shell
datadiff --version
datadiff doctor
datadiff demo --verbose
datadiff compare examples/identical_reordered/cohort_before.csv examples/identical_reordered/cohort_after.csv --key sample_id --label-col label --group-col site
datadiff compare examples/silent-v2/cohort_before.csv examples/silent-v2/cohort_after.csv --key sample_id --label-col label --group-col site --max-psi 0.25 --max-label-flips 0 --max-row-drop-pct 5.0 --format html --output autopsy.html
datadiff fingerprint examples/silent-v2/cohort_before.csv --key sample_id --manifest-out .datadiff.manifest.json
datadiff verify-manifest examples/silent-v2/cohort_before.csv .datadiff.manifest.json
```

## Optional file formats

- **Excel (`.xlsx`)** — install with `python -m pip install openpyxl`. The first worksheet supplies the table, with unique, non-empty column names in the first row. Rows with no readable cell values are skipped. Formula cells contribute the value cached by Excel, or a missing value if there is no cache. The reader leaves recalculation to Excel.
- **Feather (`.feather`) and Arrow IPC (`.arrow`)** — install with `python -m pip install pyarrow`. Feather is read as a table. Arrow IPC accepts both file and stream encodings. Use flat tables with unique, non-empty column names.
- **Parquet (`.parquet`)** — the existing optional `pyarrow` and `pandas` paths remain available. The `pandas` and `datacompy` cross-check also remains optional.

The readers preserve native cell values and use the same comparison rules as other formats. Store leading-zero IDs as text. If exports use distinct date spellings or encode a null as an empty CSV field, the existing comparison rules may report a difference.

## Detailed workflow

![Full component architecture of Dataset Detective](assets/architecture.png)

1. **Load, fingerprint, and validate keys (`io_fingerprint.py`).** Reads CSV, TSV, and JSONL with the standard library or loads an optional format with the corresponding reader, computes raw file SHA-256 and normalized schema SHA-256 digests, infers column types, and rejects missing, null (`NULL_KEY`), or duplicate (`DUPLICATE_KEY`) keys before alignment.
2. **Align rows by primary or composite key (`key_aligner.py`).** Joins `before` and `after` on `--key` under `--atol` and `--rtol` numeric tolerances. Pure row or column permutations with zero cell changes and zero drops receive `REORDERED_ONLY` (`PASS`). Sensitive sample cell diffs and key values stay hashed (`[REDACTED:...]`) by default unless you pass `--no-redact`.
3. **Audit label flips, missingness, and drift (`label_auditor.py`, `drift_metrics.py`).** Builds the full `before -> after` label-flip transition matrix and class-prior deltas on `--label-col`, counts newly injected sentinels (`""`, `NA`, `null`, `-999`, `NaN`), computes quantile `PSI`, exact two-sample `KS D`, categorical Jensen-Shannon divergence (`JSD`), mean/median/IQR/min/max shifts, multiplicative unit-scale hints (`~10x`, `~100x`, `~18x`), and subgroup shifts on `--group-col`. Every finding states empirical changes and testable hypotheses without asserting causal model-performance claims.
4. **Enforce manifests, CI gates, and export reports (`manifest.py`, `reporters.py`).** Evaluates `--max-psi`, `--max-label-flips`, and `--max-row-drop-pct` gates using canonical statuses (`PASS`, `FAIL`, `WARNING`, `NOT_RUN`, `UNKNOWN`), verifies locked `.datadiff.manifest.json` files, and renders terminal text, JSON, Markdown, or a single-file offline dark-mode HTML **Dataset Autopsy & Change Manifest**.

## Commands and options

| Command | Purpose |
| --- | --- |
| `datadiff compare BEFORE AFTER` | Forensically compare two datasets and evaluate optional CI gates |
| `datadiff fingerprint DATASET` | Compute raw/schema SHA-256, validate keys, and optionally write `--manifest-out` |
| `datadiff verify-manifest DATASET MANIFEST` | Verify raw hash, schema hash, row count, and keys against a locked manifest |
| `datadiff demo` | Run an offline autopsy on the bundled `examples/silent-v2` fixture |
| `datadiff install-host HOST --workspace DIR` | Install the portable skill into `claude`, `antigravity`, `codex`, or `cursor` |
| `datadiff doctor` | Check Python runtime, bundled fixtures, and optional adapters |

Supported flags:

- `--key COL[,COL2]`: Single or composite primary key column(s) (repeatable or comma-separated).
- `--label-col COL`: Target column for the label-flip transition matrix and class-prior deltas.
- `--group-col COL`: Subgroup column for representation-shift auditing.
- `--atol FLOAT` and `--rtol FLOAT`: Numeric comparison tolerances (defaults: `1e-9` and `1e-6`).
- `--max-psi FLOAT`, `--max-label-flips INT`, `--max-row-drop-pct FLOAT`: CI failure thresholds (exit code `1` when exceeded).
- `--redact` / `--no-redact`: Mask cell and key samples by default (`--redact` ON); `--no-redact` opts in to raw values.
- `--config FILE`: Load defaults from a JSON configuration file.
- `--output FILE` (`-o`) and `--format {terminal,json,markdown,html,junit}` (`-f`): Choose report destination and format.
- Use `datadiff compare before.csv after.csv --max-psi 0.25 --format junit --output gates.xml` for CI. The XML contains gate outcomes and aggregate failure details only, even with `--no-redact`. Unrun or unknown gates are marked skipped. Exit codes are unchanged.
- `--verbose` (`-v`), `--quiet` (`-q`), `--dry-run`, `--help` (`-h`), `--version`.

## Testing

Run the standard-library test suite from the repository root:

```shell
python -m unittest discover -s tests -v
```

## Status

Version 0.1.0 is verified with `unittest` in the `smk` Conda environment on Python 3.11 with zero third-party runtime dependencies, and ships with a Python 3.10, 3.11, and 3.12 GitHub Actions workflow in `.github/workflows/ci.yml`.

## License

MIT License. Copyright (c) 2026 Himanshu Tripathi. See [LICENSE](LICENSE).
