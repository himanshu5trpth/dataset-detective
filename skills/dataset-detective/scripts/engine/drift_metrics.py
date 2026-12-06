"""Distribution drift metrics (PSI, exact 2-sample KS D, JS divergence, unit hints, subgroups)."""

from __future__ import annotations

import math
from typing import Any

from .models import (
    CategoricalDrift,
    NumericDrift,
    SubgroupShift,
    is_missing_or_sentinel,
    redact_value,
    try_float,
)


def _quantile(sorted_vals: list[float], q: float) -> float:
    n = len(sorted_vals)
    if n == 0:
        return 0.0
    if n == 1:
        return sorted_vals[0]
    pos = q * (n - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return sorted_vals[lo]
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def _summary_stats(vals: list[float]) -> dict[str, float | None]:
    if not vals:
        return {"mean": None, "median": None, "iqr": None, "min": None, "max": None}
    s = sorted(vals)
    mean = sum(s) / len(s)
    med = _quantile(s, 0.5)
    q25 = _quantile(s, 0.25)
    q75 = _quantile(s, 0.75)
    return {
        "mean": round(mean, 6),
        "median": round(med, 6),
        "iqr": round(q75 - q25, 6),
        "min": round(s[0], 6),
        "max": round(s[-1], 6),
    }


def compute_psi_numeric(before_vals: list[float], after_vals: list[float], bins: int = 10) -> float:
    """Compute Population Stability Index using before-cohort quantile bin edges."""
    if not before_vals or not after_vals:
        return 0.0

    sb = sorted(before_vals)
    raw_edges = [_quantile(sb, i / bins) for i in range(bins + 1)]
    # Interior split points
    splits: list[float] = []
    for edge in raw_edges[1:-1]:
        if not splits or edge > splits[-1]:
            splits.append(edge)

    if not splits:
        # Constant before column: compare exact match vs non-match
        c = sb[0]
        nb = len(before_vals)
        na = len(after_vals)
        cb_eq = sum(1 for x in before_vals if x == c)
        ca_eq = sum(1 for x in after_vals if x == c)
        b_counts = [cb_eq, nb - cb_eq]
        a_counts = [ca_eq, na - ca_eq]
    else:
        k = len(splits) + 1
        b_counts = [0] * k
        a_counts = [0] * k
        for x in before_vals:
            placed = False
            for idx, sp in enumerate(splits):
                if x <= sp:
                    b_counts[idx] += 1
                    placed = True
                    break
            if not placed:
                b_counts[-1] += 1
        for x in after_vals:
            placed = False
            for idx, sp in enumerate(splits):
                if x <= sp:
                    a_counts[idx] += 1
                    placed = True
                    break
            if not placed:
                a_counts[-1] += 1

    nb = len(before_vals)
    na = len(after_vals)
    psi = 0.0
    for cb, ca in zip(b_counts, a_counts):
        p = max(cb / nb, 1e-4)
        q = max(ca / na, 1e-4)
        psi += (q - p) * math.log(q / p)
    return round(max(0.0, psi), 6)


def compute_ks_2samp(before_vals: list[float], after_vals: list[float]) -> tuple[float, float]:
    """Compute exact two-sample Kolmogorov-Smirnov statistic D and asymptotic p-value."""
    n1 = len(before_vals)
    n2 = len(after_vals)
    if n1 == 0 or n2 == 0:
        return 0.0, 1.0

    s1 = sorted(before_vals)
    s2 = sorted(after_vals)
    i = 0
    j = 0
    max_d = 0.0

    while i < n1 and j < n2:
        v1 = s1[i]
        v2 = s2[j]
        if v1 <= v2:
            cur = v1
            while i < n1 and s1[i] == cur:
                i += 1
        if v2 <= v1:
            cur = v2
            while j < n2 and s2[j] == cur:
                j += 1
        d = abs((i / n1) - (j / n2))
        if d > max_d:
            max_d = d

    # Finish remaining tail (both CDFs converge to 1.0, check any remaining steps)
    while i < n1:
        cur = s1[i]
        while i < n1 and s1[i] == cur:
            i += 1
        d = abs((i / n1) - (j / n2))
        if d > max_d:
            max_d = d
    while j < n2:
        cur = s2[j]
        while j < n2 and s2[j] == cur:
            j += 1
        d = abs((i / n1) - (j / n2))
        if d > max_d:
            max_d = d

    en = math.sqrt((n1 * n2) / (n1 + n2))
    lam = (en + 0.12 + 0.11 / en) * max_d
    if lam <= 0.0:
        pval = 1.0
    else:
        acc = 0.0
        for k in range(1, 101):
            term = ((-1) ** (k - 1)) * math.exp(-2.0 * (k * k) * (lam * lam))
            acc += term
            if abs(term) < 1e-12:
                break
        pval = max(0.0, min(1.0, 2.0 * acc))

    return round(max_d, 6), round(pval, 6)


_UNIT_CANDIDATES: list[tuple[float, str]] = [
    (10.0, "~10x scale shift (10x larger)"),
    (100.0, "~100x scale shift (100x larger)"),
    (1000.0, "~1000x scale shift (1000x larger)"),
    (18.0182, "~18x scale shift (e.g., mmol/L -> mg/dL)"),
    (2.54, "~2.54x scale shift (e.g., inches -> cm)"),
    (2.20462, "~2.2x scale shift (e.g., kg -> lb)"),
    (0.1, "~10x scale shift (10x smaller / 0.1x)"),
    (0.01, "~100x scale shift (100x smaller / 0.01x)"),
    (0.001, "~1000x scale shift (1000x smaller / 0.001x)"),
    (1.0 / 18.0182, "~18x scale shift (e.g., mg/dL -> mmol/L)"),
    (1.0 / 2.54, "~2.54x scale shift (e.g., cm -> inches)"),
    (1.0 / 2.20462, "~2.2x scale shift (e.g., lb -> kg)"),
]


def detect_unit_scale_hint(
    before_vals: list[float],
    after_vals: list[float],
    ks_d: float,
) -> str | None:
    """Detect whether a multiplicative unit conversion explains high KS divergence."""
    if not before_vals or not after_vals or ks_d < 0.35:
        return None
    best_label: str | None = None
    best_ks = ks_d
    for factor, label in _UNIT_CANDIDATES:
        scaled = [x * factor for x in before_vals]
        ks_scaled, _ = compute_ks_2samp(scaled, after_vals)
        if ks_scaled <= 0.15 and ks_scaled < best_ks * 0.35:
            best_ks = ks_scaled
            best_label = label
    return best_label


def compute_categorical_drift(
    col: str,
    before_cats: list[str],
    after_cats: list[str],
    *,
    redact: bool = True,
) -> CategoricalDrift:
    """Compute Jensen-Shannon divergence (base 2) and PSI for a categorical column."""
    nb = len(before_cats)
    na = len(after_cats)
    if nb == 0 or na == 0:
        return CategoricalDrift(column=col, n_before=nb, n_after=na, js_divergence=0.0, psi=0.0)

    cb: dict[str, int] = {}
    ca: dict[str, int] = {}
    for v in before_cats:
        cb[v] = cb.get(v, 0) + 1
    for v in after_cats:
        ca[v] = ca.get(v, 0) + 1

    cats = sorted(set(cb) | set(ca))
    jsd = 0.0
    psi = 0.0
    deltas: list[dict[str, Any]] = []

    for cat in cats:
        p = cb.get(cat, 0) / nb
        q = ca.get(cat, 0) / na
        m = 0.5 * (p + q)
        if p > 0.0 and m > 0.0:
            jsd += 0.5 * p * math.log2(p / m)
        if q > 0.0 and m > 0.0:
            jsd += 0.5 * q * math.log2(q / m)

        p_s = max(p, 1e-4)
        q_s = max(q, 1e-4)
        psi += (q_s - p_s) * math.log(q_s / p_s)
        deltas.append(
            {
                "category": redact_value(cat, redact=redact),
                "before_pct": round(p * 100.0, 2),
                "after_pct": round(q * 100.0, 2),
                "delta_pct": round((q - p) * 100.0, 2),
            }
        )

    deltas.sort(key=lambda d: abs(d["delta_pct"]), reverse=True)
    jsd = round(max(0.0, min(1.0, jsd)), 6)
    psi = round(max(0.0, psi), 6)
    status = "FAIL" if psi >= 0.25 or jsd >= 0.1 else ("WARNING" if psi >= 0.1 or jsd >= 0.03 else "PASS")
    return CategoricalDrift(
        column=col,
        n_before=nb,
        n_after=na,
        js_divergence=jsd,
        psi=psi,
        top_deltas=deltas[:8],
        status=status,
    )


def analyze_drift(
    before_cols: list[str],
    before_types: dict[str, str],
    before_rows: list[dict[str, Any]],
    after_cols: list[str],
    after_types: dict[str, str],
    after_rows: list[dict[str, Any]],
    *,
    key_cols: list[str],
    max_psi_threshold: float | None = None,
    redact: bool = True,
    structural_cols: set[str] | None = None,
) -> tuple[list[NumericDrift], list[CategoricalDrift]]:
    """Compute numeric and categorical drift across shared non-key columns."""
    shared = [c for c in before_cols if c in set(after_cols) and c not in set(key_cols)]
    numeric_drifts: list[NumericDrift] = []
    cat_drifts: list[CategoricalDrift] = []
    psi_warn = 0.1
    psi_fail = max_psi_threshold if max_psi_threshold is not None else 0.25

    for col in shared:
        tb = before_types.get(col, "categorical")
        ta = after_types.get(col, "categorical")
        if tb == "numeric" and ta == "numeric":
            b_nums = [v for r in before_rows if (v := try_float(r.get(col))) is not None]
            a_nums = [v for r in after_rows if (v := try_float(r.get(col))) is not None]
            psi = compute_psi_numeric(b_nums, a_nums)
            ks_d, ks_p = compute_ks_2samp(b_nums, a_nums)
            sb = _summary_stats(b_nums)
            sa = _summary_stats(a_nums)
            hint = detect_unit_scale_hint(b_nums, a_nums, ks_d)
            if psi > psi_fail or hint is not None:
                st = "FAIL"
            elif psi >= psi_warn or ks_d >= 0.15:
                st = "WARNING"
            else:
                st = "PASS"
            numeric_drifts.append(
                NumericDrift(
                    column=col,
                    n_before=len(b_nums),
                    n_after=len(a_nums),
                    psi=psi,
                    ks_d=ks_d,
                    ks_pvalue_approx=ks_p,
                    mean_before=sb["mean"],
                    mean_after=sa["mean"],
                    median_before=sb["median"],
                    median_after=sa["median"],
                    iqr_before=sb["iqr"],
                    iqr_after=sa["iqr"],
                    min_before=sb["min"],
                    min_after=sa["min"],
                    max_before=sb["max"],
                    max_after=sa["max"],
                    unit_scale_hint=hint,
                    status=st,
                )
            )
        else:
            b_cats = [
                str(r.get(col)).strip()
                for r in before_rows
                if not is_missing_or_sentinel(r.get(col))[0]
            ]
            a_cats = [
                str(r.get(col)).strip()
                for r in after_rows
                if not is_missing_or_sentinel(r.get(col))[0]
            ]
            cat_redact = redact and col not in (structural_cols or set())
            cat_drifts.append(compute_categorical_drift(col, b_cats, a_cats, redact=cat_redact))

    return numeric_drifts, cat_drifts


def analyze_subgroup_shift(
    before_cols: list[str],
    before_rows: list[dict[str, Any]],
    after_cols: list[str],
    after_rows: list[dict[str, Any]],
    group_col: str | None,
) -> SubgroupShift:
    """Compute subgroup representation shifts across `--group-col`."""
    if not group_col:
        return SubgroupShift(status="NOT_RUN", group_col=None)
    if group_col not in before_cols or group_col not in after_cols:
        return SubgroupShift(status="UNKNOWN", group_col=group_col)

    def _counts(rows: list[dict[str, Any]]) -> dict[str, int]:
        out: dict[str, int] = {}
        for r in rows:
            missing, _ = is_missing_or_sentinel(r.get(group_col))
            g = "<MISSING>" if missing else str(r.get(group_col)).strip()
            out[g] = out.get(g, 0) + 1
        return out

    cb = _counts(before_rows)
    ca = _counts(after_rows)
    nb = len(before_rows)
    na = len(after_rows)
    groups: list[dict[str, Any]] = []
    max_abs = 0.0

    for g in sorted(set(cb) | set(ca)):
        b_cnt = cb.get(g, 0)
        a_cnt = ca.get(g, 0)
        b_pct = round((b_cnt / nb * 100.0), 3) if nb > 0 else 0.0
        a_pct = round((a_cnt / na * 100.0), 3) if na > 0 else 0.0
        delta_pct = round(a_pct - b_pct, 3)
        max_abs = max(max_abs, abs(delta_pct))
        groups.append(
            {
                "group": g,
                "before_count": b_cnt,
                "after_count": a_cnt,
                "dropped_count": max(0, b_cnt - a_cnt),
                "added_count": max(0, a_cnt - b_cnt),
                "before_pct": b_pct,
                "after_pct": a_pct,
                "delta_pct": delta_pct,
            }
        )

    status = "WARNING" if max_abs >= 2.0 or any(g["dropped_count"] > 0 for g in groups) else "PASS"
    return SubgroupShift(
        status=status,
        group_col=group_col,
        groups=groups,
        max_abs_delta_pct=round(max_abs, 3),
    )
