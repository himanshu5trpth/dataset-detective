"""Label transition matrix auditor and silent missingness / sentinel injection detector."""

from __future__ import annotations

from typing import Any

from .models import (
    LabelAuditReport,
    MissingnessColumnDelta,
    is_missing_or_sentinel,
)


def _norm_label(value: Any) -> str:
    missing, _ = is_missing_or_sentinel(value)
    if missing:
        return "<MISSING>"
    return str(value).strip()


def _class_priors(rows: list[dict[str, Any]], label_col: str) -> dict[str, dict[str, Any]]:
    counts: dict[str, int] = {}
    for r in rows:
        lbl = _norm_label(r.get(label_col))
        counts[lbl] = counts.get(lbl, 0) + 1
    total = len(rows)
    priors: dict[str, dict[str, Any]] = {}
    for cls in sorted(counts):
        cnt = counts[cls]
        pct = round((cnt / total * 100.0), 3) if total > 0 else 0.0
        priors[cls] = {"count": cnt, "pct": pct}
    return priors


def audit_labels(
    before_cols: list[str],
    before_rows: list[dict[str, Any]],
    after_cols: list[str],
    after_rows: list[dict[str, Any]],
    matched_pairs: list[tuple[tuple[str, ...], dict[str, Any], dict[str, Any]]],
    label_col: str | None,
) -> LabelAuditReport:
    """Build full label-flip transition matrix and class-prior deltas on `--label-col`."""
    if not label_col:
        return LabelAuditReport(status="NOT_RUN", label_col=None)

    if label_col not in before_cols or label_col not in after_cols:
        return LabelAuditReport(status="UNKNOWN", label_col=label_col)

    matrix: dict[str, dict[str, int]] = {}
    flips = 0
    for _, b_row, a_row in matched_pairs:
        bl = _norm_label(b_row.get(label_col))
        al = _norm_label(a_row.get(label_col))
        if bl not in matrix:
            matrix[bl] = {}
        matrix[bl][al] = matrix[bl].get(al, 0) + 1
        if bl != al:
            flips += 1

    total_matched = len(matched_pairs)
    flip_rate = round((flips / total_matched), 6) if total_matched > 0 else 0.0

    priors_b = _class_priors(before_rows, label_col)
    priors_a = _class_priors(after_rows, label_col)
    all_classes = sorted(set(priors_b) | set(priors_a))
    prior_deltas: dict[str, float] = {}
    for cls in all_classes:
        pb = priors_b.get(cls, {}).get("pct", 0.0)
        pa = priors_a.get(cls, {}).get("pct", 0.0)
        prior_deltas[cls] = round(pa - pb, 3)

    if flips > 0:
        status = "FAIL"
    elif any(abs(d) > 5.0 for d in prior_deltas.values()):
        status = "WARNING"
    else:
        status = "PASS"

    return LabelAuditReport(
        status=status,
        label_col=label_col,
        total_matched=total_matched,
        flip_count=flips,
        flip_rate=flip_rate,
        transition_matrix={k: dict(sorted(v.items())) for k, v in sorted(matrix.items())},
        class_priors_before=priors_b,
        class_priors_after=priors_a,
        class_prior_deltas=prior_deltas,
    )


def _column_sentinels(rows: list[dict[str, Any]], col: str) -> tuple[int, dict[str, int]]:
    total_missing = 0
    breakdown: dict[str, int] = {}
    for r in rows:
        missing, sentinel = is_missing_or_sentinel(r.get(col))
        if missing:
            total_missing += 1
            key = sentinel or "<missing>"
            breakdown[key] = breakdown.get(key, 0) + 1
    return total_missing, dict(sorted(breakdown.items()))


def audit_missingness(
    before_cols: list[str],
    before_rows: list[dict[str, Any]],
    after_cols: list[str],
    after_rows: list[dict[str, Any]],
) -> list[MissingnessColumnDelta]:
    """Track missingness deltas and silent sentinel injections across shared columns."""
    shared = [c for c in before_cols if c in set(after_cols)]
    n_b = len(before_rows)
    n_a = len(after_rows)
    deltas: list[MissingnessColumnDelta] = []

    for col in shared:
        mb, sb = _column_sentinels(before_rows, col)
        ma, sa = _column_sentinels(after_rows, col)
        pb = round((mb / n_b * 100.0), 3) if n_b > 0 else 0.0
        pa = round((ma / n_a * 100.0), 3) if n_a > 0 else 0.0
        new_sentinels = [k for k, v in sa.items() if v > sb.get(k, 0)]
        deltas.append(
            MissingnessColumnDelta(
                column=col,
                before_missing=mb,
                after_missing=ma,
                before_pct=pb,
                after_pct=pa,
                delta_pct=round(pa - pb, 3),
                sentinel_breakdown_before=sb,
                sentinel_breakdown_after=sa,
                new_sentinels=sorted(new_sentinels),
            )
        )
    return deltas
