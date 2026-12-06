"""Key alignment engine separating row reordering from real additions, drops, and cell edits."""

from __future__ import annotations

from typing import Any

from .models import (
    AlignmentReport,
    DatasetFingerprint,
    is_missing_or_sentinel,
    redact_key,
    redact_value,
    try_float,
)


def cells_equal(a: Any, b: Any, *, atol: float = 1e-9, rtol: float = 1e-6) -> bool:
    """Compare two cell values using exact match for strings/sentinels and atol/rtol for numbers."""
    ma, sa = is_missing_or_sentinel(a)
    mb, sb = is_missing_or_sentinel(b)
    if ma and mb:
        # Both missing/sentinel: treat different sentinel spellings (e.g., "" vs "-999") as a change
        return (sa or "").lower() == (sb or "").lower()
    if ma != mb:
        return False

    fa = try_float(a)
    fb = try_float(b)
    if fa is not None and fb is not None:
        return abs(fa - fb) <= atol + rtol * max(abs(fa), abs(fb))

    return str(a).strip() == str(b).strip()


def _build_key_index(
    rows: list[dict[str, Any]],
    key_cols: list[str],
) -> dict[tuple[str, ...], tuple[int, dict[str, Any]]]:
    index: dict[tuple[str, ...], tuple[int, dict[str, Any]]] = {}
    for pos, row in enumerate(rows):
        if key_cols:
            kt = tuple(str(row.get(c, "")).strip() for c in key_cols)
        else:
            kt = (str(pos),)
        if kt not in index:
            index[kt] = (pos, row)
    return index


def align_datasets(
    before_fp: DatasetFingerprint,
    before_rows: list[dict[str, Any]],
    after_fp: DatasetFingerprint,
    after_rows: list[dict[str, Any]],
    *,
    key_cols: list[str],
    atol: float = 1e-9,
    rtol: float = 1e-6,
    redact: bool = True,
    max_sample_diffs: int = 25,
) -> tuple[AlignmentReport, list[tuple[tuple[str, ...], dict[str, Any], dict[str, Any]]]]:
    """Align before/after rows by key and return (AlignmentReport, matched_row_pairs)."""
    if before_fp.key_issues or after_fp.key_issues:
        report = AlignmentReport(
            status="KEY_ERROR",
            key_columns=list(key_cols),
            total_before=before_fp.row_count,
            total_after=after_fp.row_count,
            matched_rows=0,
            reordered_rows_count=0,
            is_reordered_only=False,
            added_rows=0,
            removed_rows=0,
            row_drop_pct=0.0,
            atol=atol,
            rtol=rtol,
        )
        return report, []

    before_cols = before_fp.columns
    after_cols = after_fp.columns
    before_set = set(before_cols)
    after_set = set(after_cols)
    added_cols = [c for c in after_cols if c not in before_set]
    removed_cols = [c for c in before_cols if c not in after_set]
    shared_cols = [c for c in before_cols if c in after_set]
    reordered_cols = (not added_cols and not removed_cols and before_cols != after_cols)

    idx_before = _build_key_index(before_rows, key_cols)
    idx_after = _build_key_index(after_rows, key_cols)

    matched_pairs: list[tuple[tuple[str, ...], dict[str, Any], dict[str, Any]]] = []
    removed_keys: list[tuple[str, ...]] = []
    added_keys: list[tuple[str, ...]] = []
    reordered_rows = 0

    for kt, (b_pos, b_row) in idx_before.items():
        if kt in idx_after:
            a_pos, a_row = idx_after[kt]
            matched_pairs.append((kt, b_row, a_row))
            if a_pos != b_pos:
                reordered_rows += 1
        else:
            removed_keys.append(kt)

    for kt in idx_after:
        if kt not in idx_before:
            added_keys.append(kt)

    non_key_shared = [c for c in shared_cols if c not in set(key_cols)]
    mutated_rows = 0
    mutated_cells = 0
    sample_diffs: list[dict[str, Any]] = []

    for kt, b_row, a_row in matched_pairs:
        row_mutated = False
        for col in non_key_shared:
            bv = b_row.get(col)
            av = a_row.get(col)
            if not cells_equal(bv, av, atol=atol, rtol=rtol):
                row_mutated = True
                mutated_cells += 1
                if len(sample_diffs) < max_sample_diffs:
                    sample_diffs.append(
                        {
                            "key": redact_key(kt, redact=redact),
                            "column": col,
                            "before": redact_value(bv, redact=redact),
                            "after": redact_value(av, redact=redact),
                        }
                    )
        if row_mutated:
            mutated_rows += 1

    total_before = len(idx_before)
    drop_pct = round((len(removed_keys) / total_before * 100.0), 4) if total_before > 0 else 0.0

    no_schema_diff = not added_cols and not removed_cols
    no_row_diff = len(added_keys) == 0 and len(removed_keys) == 0 and mutated_cells == 0

    if no_schema_diff and no_row_diff and (reordered_rows > 0 or reordered_cols):
        status = "REORDERED_ONLY"
        is_reordered_only = True
    elif no_schema_diff and no_row_diff:
        status = "IDENTICAL"
        is_reordered_only = False
    else:
        status = "MUTATED"
        is_reordered_only = False

    report = AlignmentReport(
        status=status,
        key_columns=list(key_cols),
        total_before=before_fp.row_count,
        total_after=after_fp.row_count,
        matched_rows=len(matched_pairs),
        reordered_rows_count=reordered_rows,
        is_reordered_only=is_reordered_only,
        added_rows=len(added_keys),
        removed_rows=len(removed_keys),
        row_drop_pct=drop_pct,
        added_columns=added_cols,
        removed_columns=removed_cols,
        reordered_columns=reordered_cols,
        mutated_rows_count=mutated_rows,
        mutated_cells_count=mutated_cells,
        atol=atol,
        rtol=rtol,
        sample_diffs=sample_diffs,
        removed_key_samples=[redact_key(k, redact=redact) for k in removed_keys[:10]],
        added_key_samples=[redact_key(k, redact=redact) for k in added_keys[:10]],
    )
    return report, matched_pairs
