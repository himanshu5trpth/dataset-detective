"""Lockable dataset manifest generation, verification, CI gating, and descriptive hypotheses."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .drift_metrics import analyze_drift, analyze_subgroup_shift
from .io_fingerprint import load_and_fingerprint, optional_datacompy_summary
from .key_aligner import align_datasets
from .label_auditor import audit_labels, audit_missingness
from .models import (
    PROJECT_NAME,
    VERSION,
    AutopsyReport,
    GateCheck,
)


def build_manifest(
    dataset_path: str | Path,
    *,
    key_cols: list[str] | None = None,
    label_col: str | None = None,
    group_col: str | None = None,
    redact: bool = True,
) -> dict[str, Any]:
    """Build a lockable `.datadiff.manifest.json` payload for a single dataset."""
    fp, rows = load_and_fingerprint(dataset_path, key_cols=key_cols, redact=redact)
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "tool": PROJECT_NAME,
        "version": VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "fingerprint": fp.to_dict(),
        "label_col": label_col,
        "group_col": group_col,
    }
    if label_col and label_col in fp.columns:
        lbl_rep = audit_labels(fp.columns, rows, fp.columns, rows, [], label_col)
        payload["class_priors"] = lbl_rep.class_priors_before
    if group_col and group_col in fp.columns:
        sub = analyze_subgroup_shift(fp.columns, rows, fp.columns, rows, group_col)
        payload["subgroup_counts"] = {g["group"]: g["before_count"] for g in sub.groups}
    return payload


def verify_against_manifest(
    dataset_path: str | Path,
    manifest_path: str | Path,
    *,
    key_cols: list[str] | None = None,
    redact: bool = True,
) -> dict[str, Any]:
    """Verify a dataset file against a locked `.datadiff.manifest.json`."""
    mp = Path(manifest_path)
    if not mp.is_file():
        raise FileNotFoundError(f"Manifest file not found: {mp}")
    manifest = json.loads(mp.read_text(encoding="utf-8"))
    expected = manifest.get("fingerprint", {})
    effective_keys = key_cols or expected.get("key_columns") or []
    fp, _ = load_and_fingerprint(dataset_path, key_cols=effective_keys, redact=redact)

    checks: list[dict[str, Any]] = []
    raw_match = fp.raw_sha256 == expected.get("raw_sha256")
    schema_match = fp.schema_sha256 == expected.get("schema_sha256")
    row_match = fp.row_count == expected.get("row_count")
    keys_ok = len(fp.key_issues) == 0

    checks.append(
        {
            "check": "raw_sha256",
            "status": "PASS" if raw_match else "FAIL",
            "expected": expected.get("raw_sha256"),
            "observed": fp.raw_sha256,
        }
    )
    checks.append(
        {
            "check": "schema_sha256",
            "status": "PASS" if schema_match else "FAIL",
            "expected": expected.get("schema_sha256"),
            "observed": fp.schema_sha256,
        }
    )
    checks.append(
        {
            "check": "row_count",
            "status": "PASS" if row_match else "FAIL",
            "expected": expected.get("row_count"),
            "observed": fp.row_count,
        }
    )
    checks.append(
        {
            "check": "key_integrity",
            "status": "PASS" if keys_ok else "FAIL",
            "expected": 0,
            "observed": len(fp.key_issues),
        }
    )

    overall = "PASS" if all(c["status"] == "PASS" for c in checks) else "FAIL"
    note = (
        "Exact match against locked manifest. Nobody touched the evidence locker."
        if overall == "PASS"
        else "Tamper alert: dataset diverges from locked manifest."
    )
    return {
        "tool": PROJECT_NAME,
        "version": VERSION,
        "status": overall,
        "note": note,
        "dataset": str(dataset_path),
        "manifest": str(manifest_path),
        "checks": checks,
        "fingerprint": fp.to_dict(),
    }


def _build_hypotheses(report_parts: dict[str, Any]) -> list[str]:
    """Generate strictly descriptive findings & testable hypotheses (never causal model claims)."""
    hypotheses: list[str] = []
    align = report_parts["alignment"]
    lbl = report_parts["label_audit"]
    num_drifts = report_parts["numeric_drifts"]
    miss = report_parts["missingness_deltas"]
    sub = report_parts["subgroup_shift"]

    if align.is_reordered_only:
        hypotheses.append(
            f"Observed pure row/column reordering ({align.reordered_rows_count} row position change(s), "
            "0 cell mutations, 0 drops). Hypothesis to test: confirm downstream sort-sensitive pipelines "
            "or row-index joins are keyed explicitly rather than relying on CSV row order."
        )
        return hypotheses

    if lbl.status != "NOT_RUN" and lbl.flip_count > 0:
        hypotheses.append(
            f"Observed {lbl.flip_count} label transition(s) ({lbl.flip_rate * 100:.2f}% of matched rows) "
            f"in '{lbl.label_col}'. Hypothesis to test: audit annotation guideline updates, re-labeling "
            "commits, or class-mapping scripts before comparing downstream evaluation metrics."
        )

    for nd in num_drifts:
        if nd.unit_scale_hint:
            hypotheses.append(
                f"Observed a scale divergence on numeric column '{nd.column}' (KS D={nd.ks_d:.3f}, "
                f"PSI={nd.psi:.3f}, {nd.unit_scale_hint}). Hypothesis to test: verify whether an ETL unit "
                "conversion occurred between versions and normalize units before training or inference."
            )
        elif nd.psi >= 0.25 or nd.ks_d >= 0.25:
            hypotheses.append(
                f"Observed distributional shift on '{nd.column}' (PSI={nd.psi:.3f}, KS D={nd.ks_d:.3f}). "
                "Hypothesis to test: check upstream feature extraction, clipping, or cohort filtering changes."
            )

    spiked = [m for m in miss if m.delta_pct >= 2.0 or m.new_sentinels]
    if spiked:
        cols_desc = ", ".join(f"{m.column} ({m.before_pct:.1f}%->{m.after_pct:.1f}%)" for m in spiked[:4])
        hypotheses.append(
            f"Observed missingness/sentinel shifts in {cols_desc}. Hypothesis to test: inspect upstream "
            "null serialization ('', NA, null, -999, NaN) to ensure imputation handles new sentinel tokens."
        )

    if sub.status in {"WARNING", "FAIL"} and sub.group_col:
        dropped_groups = [g for g in sub.groups if g["dropped_count"] > 0]
        if dropped_groups:
            desc = ", ".join(f"{g['group']} (-{g['dropped_count']})" for g in dropped_groups[:4])
            hypotheses.append(
                f"Observed subgroup count reductions in '{sub.group_col}': {desc}. "
                "Hypothesis to test: verify whether sampling filters or site ingestion outages excluded these records."
            )

    if align.added_columns or align.removed_columns:
        hypotheses.append(
            f"Observed schema column delta (added={align.added_columns}, removed={align.removed_columns}). "
            "Hypothesis to test: validate feature pipeline contracts against the new column set."
        )

    if not hypotheses:
        hypotheses.append(
            "Observed no structural, label, or distributional changes exceeding reporting thresholds."
        )
    return hypotheses


def run_autopsy(
    before_path: str | Path,
    after_path: str | Path,
    *,
    key_cols: list[str] | None = None,
    label_col: str | None = None,
    group_col: str | None = None,
    atol: float = 1e-9,
    rtol: float = 1e-6,
    max_psi_gate: float | None = None,
    max_label_flips_gate: int | None = None,
    max_row_drop_pct_gate: float | None = None,
    redact: bool = True,
    dry_run: bool = False,
) -> AutopsyReport:
    """Execute the full forensic comparison pipeline and return an AutopsyReport."""
    keys = list(key_cols or [])
    before_fp, before_rows = load_and_fingerprint(before_path, key_cols=keys, redact=redact)
    after_fp, after_rows = load_and_fingerprint(after_path, key_cols=keys, redact=redact)

    alignment, matched_pairs = align_datasets(
        before_fp,
        before_rows,
        after_fp,
        after_rows,
        key_cols=keys,
        atol=atol,
        rtol=rtol,
        redact=redact,
    )

    if alignment.status == "KEY_ERROR":
        label_audit = LabelAuditReport_for_error(label_col)
        missingness: list[Any] = []
        numeric_drifts: list[Any] = []
        cat_drifts: list[Any] = []
        subgroup = analyze_subgroup_shift(before_fp.columns, before_rows, after_fp.columns, after_rows, group_col)
        max_psi = 0.0
        max_ks_d = 0.0
        gate_checks = [
            GateCheck(
                name="key_integrity",
                status="FAIL",
                observed=len(before_fp.key_issues) + len(after_fp.key_issues),
                threshold=0,
                detail="Key validation failed (duplicate, null, or missing key column).",
            )
        ]
        overall_status = "FAIL"
        verdict_title = "Key Integrity Compromised — Alibi Rejected"
        detective_note = "Duplicate or null primary keys blew up row alignment before we even opened the trunk."
        hypotheses = [
            "Key integrity check failed on one or both datasets. Hypothesis to test: deduplicate or repair "
            "null/sentinel key rows before trusting any downstream join or diff."
        ]
        exit_code = 1
        cross_check = {"available": False}
    else:
        label_audit = audit_labels(
            before_fp.columns,
            before_rows,
            after_fp.columns,
            after_rows,
            matched_pairs,
            label_col,
        )
        missingness = audit_missingness(before_fp.columns, before_rows, after_fp.columns, after_rows)
        structural = {c for c in (label_col, group_col) if c}
        numeric_drifts, cat_drifts = analyze_drift(
            before_fp.columns,
            before_fp.inferred_types,
            before_rows,
            after_fp.columns,
            after_fp.inferred_types,
            after_rows,
            key_cols=keys,
            max_psi_threshold=max_psi_gate,
            redact=redact,
            structural_cols=structural,
        )
        subgroup = analyze_subgroup_shift(
            before_fp.columns,
            before_rows,
            after_fp.columns,
            after_rows,
            group_col,
        )
        all_psis = [n.psi for n in numeric_drifts] + [c.psi for c in cat_drifts]
        max_psi = round(max(all_psis), 6) if all_psis else 0.0
        max_ks_d = round(max((n.ks_d for n in numeric_drifts), default=0.0), 6)

        gate_checks = [
            GateCheck(
                name="key_integrity",
                status="PASS",
                observed=0,
                threshold=0,
                detail="Primary/composite keys are unique and non-null in both files.",
            )
        ]

        # Evaluate configured CI thresholds
        if max_psi_gate is not None:
            passed = max_psi <= max_psi_gate
            gate_checks.append(
                GateCheck(
                    name="max_psi",
                    status="PASS" if passed else "FAIL",
                    observed=max_psi,
                    threshold=max_psi_gate,
                    detail=f"Max observed PSI={max_psi:.4f} vs gate <= {max_psi_gate:.4f}.",
                )
            )
        else:
            gate_checks.append(
                GateCheck(
                    name="max_psi",
                    status="NOT_RUN",
                    observed=max_psi,
                    threshold=None,
                    detail="No --max-psi CI threshold configured.",
                )
            )

        if max_label_flips_gate is not None:
            if label_audit.status == "NOT_RUN":
                gate_checks.append(
                    GateCheck(
                        name="max_label_flips",
                        status="NOT_RUN",
                        observed=None,
                        threshold=max_label_flips_gate,
                        detail="Pass --label-col to enforce --max-label-flips.",
                    )
                )
            elif label_audit.status == "UNKNOWN":
                gate_checks.append(
                    GateCheck(
                        name="max_label_flips",
                        status="UNKNOWN",
                        observed=None,
                        threshold=max_label_flips_gate,
                        detail=f"Label column '{label_col}' not found in both datasets.",
                    )
                )
            else:
                passed = label_audit.flip_count <= max_label_flips_gate
                gate_checks.append(
                    GateCheck(
                        name="max_label_flips",
                        status="PASS" if passed else "FAIL",
                        observed=label_audit.flip_count,
                        threshold=max_label_flips_gate,
                        detail=f"Observed {label_audit.flip_count} label flip(s) vs gate <= {max_label_flips_gate}.",
                    )
                )
        else:
            gate_checks.append(
                GateCheck(
                    name="max_label_flips",
                    status="NOT_RUN",
                    observed=label_audit.flip_count if label_audit.status not in {"NOT_RUN", "UNKNOWN"} else None,
                    threshold=None,
                    detail="No --max-label-flips CI threshold configured.",
                )
            )

        if max_row_drop_pct_gate is not None:
            passed = alignment.row_drop_pct <= max_row_drop_pct_gate
            gate_checks.append(
                GateCheck(
                    name="max_row_drop_pct",
                    status="PASS" if passed else "FAIL",
                    observed=alignment.row_drop_pct,
                    threshold=max_row_drop_pct_gate,
                    detail=f"Observed {alignment.row_drop_pct:.2f}% row drop vs gate <= {max_row_drop_pct_gate:.2f}%.",
                )
            )
        else:
            gate_checks.append(
                GateCheck(
                    name="max_row_drop_pct",
                    status="NOT_RUN",
                    observed=alignment.row_drop_pct,
                    threshold=None,
                    detail="No --max-row-drop-pct CI threshold configured.",
                )
            )

        any_gate_failed = any(g.status == "FAIL" for g in gate_checks)
        any_gate_unknown = any(g.status == "UNKNOWN" for g in gate_checks)
        has_major_tampering = (
            label_audit.flip_count > 0
            or any(n.unit_scale_hint is not None for n in numeric_drifts)
            or max_psi >= 0.25
            or alignment.removed_rows > 0
            or bool(alignment.removed_columns)
        )

        if any_gate_failed:
            overall_status = "FAIL"
            exit_code = 1
            verdict_title = "Tampering Confirmed — CI Gate Tripped"
            detective_note = "Someone swore nothing changed in dataset_v1_fixed.csv. The fingerprints say otherwise."
        elif any_gate_unknown or label_audit.status == "UNKNOWN" or subgroup.status == "UNKNOWN":
            overall_status = "UNKNOWN"
            exit_code = 1
            verdict_title = "Evidence Incomplete — Requested Column Missing"
            detective_note = "Cannot clear a suspect column that does not exist in both exhibits."
        elif alignment.status in {"IDENTICAL", "REORDERED_ONLY"} and not has_major_tampering:
            overall_status = "PASS"
            exit_code = 0
            if alignment.is_reordered_only:
                verdict_title = "REORDERED_ONLY — Clean Alibi"
                detective_note = (
                    "File hashes differ because the rows were shuffled, not doctored. "
                    "Zero label flips, zero drops, zero drift."
                )
            else:
                verdict_title = "IDENTICAL — Clean Bill of Health"
                detective_note = "Every row, cell, and label matches the original file down to the decimal."
        elif has_major_tampering or alignment.mutated_cells_count > 0 or alignment.added_rows > 0:
            overall_status = "WARNING"
            exit_code = 0
            verdict_title = "Sneaky Edits Detected (Advisory)"
            detective_note = (
                "No CI gate failed (or none armed), yet silent edits, label flips, or scale shifts "
                "showed up under the blacklight."
            )
        else:
            overall_status = "PASS"
            exit_code = 0
            verdict_title = "PASS — Within Tolerance"
            detective_note = "All forensic checks passed within tolerance."

        hypotheses = _build_hypotheses(
            {
                "alignment": alignment,
                "label_audit": label_audit,
                "numeric_drifts": numeric_drifts,
                "missingness_deltas": missingness,
                "subgroup_shift": subgroup,
            }
        )
        cross_check = optional_datacompy_summary(before_rows, after_rows, keys)

    backend = (
        before_fp.backend
        if before_fp.backend == after_fp.backend
        else f"{before_fp.backend}+{after_fp.backend}"
    )

    return AutopsyReport(
        tool=PROJECT_NAME,
        version=VERSION,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        before_path=str(before_path),
        after_path=str(after_path),
        status=overall_status,
        verdict_title=verdict_title,
        detective_note=detective_note,
        redacted=redact,
        dry_run=dry_run,
        backend=backend,
        before_fingerprint=before_fp,
        after_fingerprint=after_fp,
        alignment=alignment,
        label_audit=label_audit,
        missingness_deltas=missingness,
        numeric_drifts=numeric_drifts,
        categorical_drifts=cat_drifts,
        subgroup_shift=subgroup,
        gate_checks=gate_checks,
        hypotheses=hypotheses,
        max_psi=max_psi,
        max_ks_d=max_ks_d,
        exit_code=exit_code,
        optional_cross_check=cross_check,
    )


def LabelAuditReport_for_error(label_col: str | None):
    from .models import LabelAuditReport

    return LabelAuditReport(status="NOT_RUN", label_col=label_col)
