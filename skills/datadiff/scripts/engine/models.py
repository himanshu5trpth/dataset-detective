"""Data models, status taxonomy, redaction helpers, and forensic voice lines."""

from __future__ import annotations

import hashlib
import math
from dataclasses import asdict, dataclass, field
from typing import Any

PROJECT_NAME = "Dataset Detective"
ALIAS = "datadiff"
VERSION = "0.1.0"

STATUS_VALUES = ("PASS", "FAIL", "WARNING", "NOT_RUN", "UNKNOWN")

SENTINEL_STRINGS = frozenset(
    {"", "na", "n/a", "null", "none", "nan", "-999", "-999.0", "-9999", "-9999.0"}
)
SENTINEL_NUMBERS = frozenset({-999.0, -9999.0})


def is_missing_or_sentinel(value: Any) -> tuple[bool, str | None]:
    """Return (True, sentinel_label) when value is empty, null, NaN, or sentinel."""
    if value is None:
        return True, "null"
    if isinstance(value, bool):
        return False, None
    if isinstance(value, (int, float)):
        fval = float(value)
        if math.isnan(fval):
            return True, "NaN"
        if fval in SENTINEL_NUMBERS:
            return True, str(int(fval))
        return False, None
    text = str(value).strip()
    if text == "":
        return True, '""'
    low = text.lower()
    if low in SENTINEL_STRINGS:
        return True, text
    return False, None


def try_float(value: Any) -> float | None:
    """Parse value as a finite float when it is not missing or a sentinel."""
    missing, _ = is_missing_or_sentinel(value)
    if missing or isinstance(value, bool):
        return None
    try:
        num = float(str(value).strip())
    except (ValueError, TypeError):
        return None
    if not math.isfinite(num):
        return None
    return num


def redact_value(value: Any, *, redact: bool = True) -> str:
    """Mask sensitive cell values by default while preserving structural clues."""
    missing, sentinel = is_missing_or_sentinel(value)
    if not redact:
        return "<EMPTY>" if value == "" else str(value)
    if missing:
        return f"<MISSING:{sentinel}>"
    raw = str(value)
    digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:8]
    kind = "num" if try_float(value) is not None else "str"
    return f"[REDACTED:{kind}:len={len(raw)}:sha={digest}]"


def redact_key(key_tuple: tuple[str, ...], *, redact: bool = True) -> str:
    """Format a single or composite key, hashing its contents when redacted."""
    joined = "|".join(key_tuple)
    if not redact:
        return joined
    digest = hashlib.sha256(joined.encode("utf-8", errors="replace")).hexdigest()[:10]
    return f"[KEY:sha={digest}]"


@dataclass
class KeyIssue:
    code: str  # DUPLICATE_KEY | NULL_KEY | KEY_COLUMN_MISSING
    count: int
    message: str
    samples: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DatasetFingerprint:
    path: str
    format: str
    raw_sha256: str
    schema_sha256: str
    row_count: int
    column_count: int
    columns: list[str]
    inferred_types: dict[str, str]
    key_columns: list[str] = field(default_factory=list)
    key_issues: list[KeyIssue] = field(default_factory=list)
    backend: str = "stdlib"
    status: str = "PASS"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["key_issues"] = [ki.to_dict() for ki in self.key_issues]
        return d


@dataclass
class AlignmentReport:
    status: str  # REORDERED_ONLY | MUTATED | IDENTICAL | KEY_ERROR | NOT_RUN
    key_columns: list[str]
    total_before: int
    total_after: int
    matched_rows: int
    reordered_rows_count: int
    is_reordered_only: bool
    added_rows: int
    removed_rows: int
    row_drop_pct: float
    added_columns: list[str] = field(default_factory=list)
    removed_columns: list[str] = field(default_factory=list)
    reordered_columns: bool = False
    mutated_rows_count: int = 0
    mutated_cells_count: int = 0
    atol: float = 1e-9
    rtol: float = 1e-6
    sample_diffs: list[dict[str, Any]] = field(default_factory=list)
    removed_key_samples: list[str] = field(default_factory=list)
    added_key_samples: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class LabelAuditReport:
    status: str  # PASS | FAIL | WARNING | NOT_RUN | UNKNOWN
    label_col: str | None
    total_matched: int = 0
    flip_count: int = 0
    flip_rate: float = 0.0
    transition_matrix: dict[str, dict[str, int]] = field(default_factory=dict)
    class_priors_before: dict[str, dict[str, Any]] = field(default_factory=dict)
    class_priors_after: dict[str, dict[str, Any]] = field(default_factory=dict)
    class_prior_deltas: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class MissingnessColumnDelta:
    column: str
    before_missing: int
    after_missing: int
    before_pct: float
    after_pct: float
    delta_pct: float
    sentinel_breakdown_before: dict[str, int] = field(default_factory=dict)
    sentinel_breakdown_after: dict[str, int] = field(default_factory=dict)
    new_sentinels: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class NumericDrift:
    column: str
    n_before: int
    n_after: int
    psi: float
    ks_d: float
    ks_pvalue_approx: float
    mean_before: float | None
    mean_after: float | None
    median_before: float | None
    median_after: float | None
    iqr_before: float | None
    iqr_after: float | None
    min_before: float | None
    min_after: float | None
    max_before: float | None
    max_after: float | None
    unit_scale_hint: str | None = None
    status: str = "PASS"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CategoricalDrift:
    column: str
    n_before: int
    n_after: int
    js_divergence: float
    psi: float
    top_deltas: list[dict[str, Any]] = field(default_factory=list)
    status: str = "PASS"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SubgroupShift:
    status: str  # PASS | WARNING | FAIL | NOT_RUN
    group_col: str | None
    groups: list[dict[str, Any]] = field(default_factory=list)
    max_abs_delta_pct: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GateCheck:
    name: str
    status: str  # PASS | FAIL | WARNING | NOT_RUN | UNKNOWN
    observed: Any
    threshold: Any
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AutopsyReport:
    tool: str
    version: str
    generated_at: str
    before_path: str
    after_path: str
    status: str  # PASS | FAIL | WARNING | NOT_RUN | UNKNOWN
    verdict_title: str
    detective_note: str
    redacted: bool
    dry_run: bool
    backend: str
    before_fingerprint: DatasetFingerprint
    after_fingerprint: DatasetFingerprint
    alignment: AlignmentReport
    label_audit: LabelAuditReport
    missingness_deltas: list[MissingnessColumnDelta]
    numeric_drifts: list[NumericDrift]
    categorical_drifts: list[CategoricalDrift]
    subgroup_shift: SubgroupShift
    gate_checks: list[GateCheck]
    hypotheses: list[str]
    max_psi: float = 0.0
    max_ks_d: float = 0.0
    exit_code: int = 0
    optional_cross_check: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "version": self.version,
            "generated_at": self.generated_at,
            "before_path": self.before_path,
            "after_path": self.after_path,
            "status": self.status,
            "verdict_title": self.verdict_title,
            "detective_note": self.detective_note,
            "redacted": self.redacted,
            "dry_run": self.dry_run,
            "backend": self.backend,
            "max_psi": self.max_psi,
            "max_ks_d": self.max_ks_d,
            "exit_code": self.exit_code,
            "before_fingerprint": self.before_fingerprint.to_dict(),
            "after_fingerprint": self.after_fingerprint.to_dict(),
            "alignment": self.alignment.to_dict(),
            "label_audit": self.label_audit.to_dict(),
            "missingness_deltas": [m.to_dict() for m in self.missingness_deltas],
            "numeric_drifts": [n.to_dict() for n in self.numeric_drifts],
            "categorical_drifts": [c.to_dict() for c in self.categorical_drifts],
            "subgroup_shift": self.subgroup_shift.to_dict(),
            "gate_checks": [g.to_dict() for g in self.gate_checks],
            "hypotheses": list(self.hypotheses),
            "optional_cross_check": self.optional_cross_check,
        }
