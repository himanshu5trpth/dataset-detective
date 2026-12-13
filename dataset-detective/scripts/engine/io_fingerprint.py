"""Dataset loading, optional format readers, hashing, and key validation."""

from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
from contextlib import closing
from pathlib import Path
from typing import Any

from .models import (
    DatasetFingerprint,
    KeyIssue,
    is_missing_or_sentinel,
    redact_key,
    try_float,
)


def detect_optional_backends() -> dict[str, bool]:
    """Check whether optional reader and comparison libraries are importable."""
    out: dict[str, bool] = {}
    for mod in ("pandas", "pyarrow", "datacompy", "openpyxl"):
        try:
            out[mod] = importlib.util.find_spec(mod) is not None
        except Exception:
            out[mod] = False
    return out


def parse_key_columns(key_arg: str | list[str] | None) -> list[str]:
    """Normalize `--key` argument(s) into an ordered list of column names."""
    if not key_arg:
        return []
    raw_items = [key_arg] if isinstance(key_arg, str) else list(key_arg)
    cols: list[str] = []
    for item in raw_items:
        for part in str(item).split(","):
            name = part.strip()
            if name and name not in cols:
                cols.append(name)
    return cols


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of raw file bytes."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _detect_format(path: Path) -> str:
    ext = path.suffix.lower()
    if ext == ".csv":
        return "csv"
    if ext == ".tsv":
        return "tsv"
    if ext in {".jsonl", ".ndjson"}:
        return "jsonl"
    if ext in {".parquet", ".xlsx", ".feather", ".arrow"}:
        return ext[1:]
    raise ValueError(
        f"Unsupported file format '{ext}' for '{path}'. "
        "Supported formats: .csv, .tsv, .jsonl, .parquet, .xlsx, .feather, .arrow."
    )


def _load_delimited(path: Path, delimiter: str) -> tuple[list[str], list[dict[str, Any]]]:
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f, delimiter=delimiter)
        if reader.fieldnames is None:
            return [], []
        columns = [str(c) for c in reader.fieldnames]
        rows: list[dict[str, Any]] = []
        for raw in reader:
            row = {col: ("" if raw.get(col) is None else raw.get(col)) for col in columns}
            rows.append(row)
        return columns, rows


def _load_jsonl(path: Path) -> tuple[list[str], list[dict[str, Any]]]:
    columns: list[str] = []
    seen: set[str] = set()
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8-sig") as f:
        for line_no, raw_line in enumerate(f, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            if not isinstance(obj, dict):
                raise ValueError(f"JSONL line {line_no} in '{path}' is not a JSON object.")
            for k in obj.keys():
                ks = str(k)
                if ks not in seen:
                    seen.add(ks)
                    columns.append(ks)
            rows.append({str(k): v for k, v in obj.items()})
    normalized = [{col: row.get(col, None) for col in columns} for row in rows]
    return columns, normalized


def _load_parquet(path: Path) -> tuple[list[str], list[dict[str, Any]], str]:
    backends = detect_optional_backends()
    if backends.get("pyarrow"):
        import pyarrow.parquet as pq  # type: ignore

        table = pq.read_table(path)
        columns = list(table.column_names)
        rows = table.to_pylist()
        return columns, rows, "pyarrow"
    if backends.get("pandas"):
        import pandas as pd  # type: ignore

        df = pd.read_parquet(path)
        columns = [str(c) for c in df.columns]
        rows = df.to_dict(orient="records")
        return columns, rows, "pandas"
    raise RuntimeError(
        f"Cannot read Parquet file '{path}' because neither 'pyarrow' nor 'pandas' is installed. "
        "Install one of them or export to CSV/TSV/JSONL."
    )


def _validate_column_names(columns: list[str], path: Path) -> None:
    if any(not name.strip() for name in columns):
        raise ValueError(f"Dataset '{path}' contains an empty column header.")
    if len(set(columns)) != len(columns):
        raise ValueError(f"Dataset '{path}' contains duplicate column headers.")


def _load_xlsx(path: Path) -> tuple[list[str], list[dict[str, Any]]]:
    try:
        from openpyxl import load_workbook
    except ImportError as exc:
        raise RuntimeError(
            f"Cannot read Excel file '{path}' without openpyxl. Install it with 'pip install openpyxl' "
            "or export to CSV/TSV/JSONL."
        ) from exc

    # Own the file handle even if an exception keeps the row iterator alive.
    with (
        path.open("rb") as source,
        closing(load_workbook(source, read_only=True, data_only=True, keep_links=False)) as workbook,
    ):
        if not workbook.worksheets:
            raise ValueError(f"Excel file '{path}' has no worksheet.")
        sheet = workbook.worksheets[0]
        sheet.reset_dimensions()
        values = sheet.iter_rows(values_only=True)
        header = list(next(values, ()))
        # Ignore trailing cells with formatting but without a header value.
        while header and header[-1] is None:
            header.pop()
        columns = [str(value) if value is not None else "" for value in header]
        _validate_column_names(columns, path)

        rows = []
        for row_no, row in enumerate(values, start=2):
            if all(value is None for value in row):
                continue
            if any(value is not None for value in row[len(columns):]):
                raise ValueError(f"Excel file '{path}' has data without a column header on row {row_no}.")
            rows.append({col: row[i] if i < len(row) else None for i, col in enumerate(columns)})
        return columns, rows


def _load_arrow(path: Path, fmt: str) -> tuple[list[str], list[dict[str, Any]]]:
    try:
        import pyarrow as pa
    except ImportError as exc:
        raise RuntimeError(
            f"Cannot read {fmt} file '{path}' without pyarrow. Install it with 'pip install pyarrow' "
            "or export to CSV/TSV/JSONL."
        ) from exc

    if fmt == "feather":
        from pyarrow import feather

        table = feather.read_table(path)
    else:
        with path.open("rb") as source:
            try:
                reader = pa.ipc.open_file(source)
            except pa.ArrowInvalid:
                source.seek(0)
                reader = pa.ipc.open_stream(source)
            table = reader.read_all()
    columns = list(table.column_names)
    _validate_column_names(columns, path)
    return columns, table.to_pylist()


def infer_column_types(columns: list[str], rows: list[dict[str, Any]]) -> dict[str, str]:
    """Infer column types (numeric, boolean, categorical, empty) deterministically."""
    inferred: dict[str, str] = {}
    for col in columns:
        non_missing: list[Any] = []
        for row in rows:
            val = row.get(col)
            missing, _ = is_missing_or_sentinel(val)
            if not missing:
                non_missing.append(val)
        if not non_missing:
            inferred[col] = "empty"
            continue
        if all(isinstance(v, bool) or str(v).strip().lower() in {"true", "false"} for v in non_missing):
            inferred[col] = "boolean"
            continue
        if all(try_float(v) is not None for v in non_missing):
            inferred[col] = "numeric"
            continue
        inferred[col] = "categorical"
    return inferred


def compute_schema_sha256(columns: list[str], inferred_types: dict[str, str]) -> str:
    """Hash normalized schema (sorted column name + inferred type pairs)."""
    canonical = [{"name": col, "type": inferred_types.get(col, "unknown")} for col in sorted(columns)]
    payload = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def validate_keys(
    rows: list[dict[str, Any]],
    columns: list[str],
    key_cols: list[str],
    *,
    redact: bool = True,
) -> list[KeyIssue]:
    """Validate key column presence, null/sentinel keys, and uniqueness."""
    if not key_cols:
        return []
    issues: list[KeyIssue] = []
    missing_cols = [c for c in key_cols if c not in columns]
    if missing_cols:
        issues.append(
            KeyIssue(
                code="KEY_COLUMN_MISSING",
                count=len(missing_cols),
                message=f"Key column(s) missing from dataset: {', '.join(missing_cols)}.",
                samples=missing_cols[:5],
            )
        )
        return issues

    null_rows: list[str] = []
    null_count = 0
    seen_counts: dict[tuple[str, ...], int] = {}

    for idx, row in enumerate(rows):
        parts: list[str] = []
        has_null = False
        for col in key_cols:
            val = row.get(col)
            missing, sentinel = is_missing_or_sentinel(val)
            if missing:
                has_null = True
                parts.append(f"<MISSING:{sentinel}>")
            else:
                parts.append(str(val).strip())
        if has_null:
            null_count += 1
            if len(null_rows) < 5:
                null_rows.append(f"row[{idx}]")
            continue
        kt = tuple(parts)
        seen_counts[kt] = seen_counts.get(kt, 0) + 1

    if null_count > 0:
        issues.append(
            KeyIssue(
                code="NULL_KEY",
                count=null_count,
                message=f"Detected {null_count} row(s) with null or sentinel value in key ({', '.join(key_cols)}).",
                samples=null_rows,
            )
        )

    dups = [(kt, cnt) for kt, cnt in seen_counts.items() if cnt > 1]
    if dups:
        total_dup_rows = sum(cnt - 1 for _, cnt in dups)
        samples = [f"{redact_key(kt, redact=redact)} (x{cnt})" for kt, cnt in dups[:5]]
        issues.append(
            KeyIssue(
                code="DUPLICATE_KEY",
                count=total_dup_rows,
                message=(
                    f"Detected {len(dups)} duplicate key group(s) ({total_dup_rows} extra row(s)) "
                    f"on key ({', '.join(key_cols)})."
                ),
                samples=samples,
            )
        )

    return issues


def load_and_fingerprint(
    path_like: str | Path,
    *,
    key_cols: list[str] | None = None,
    redact: bool = True,
) -> tuple[DatasetFingerprint, list[dict[str, Any]]]:
    """Load a dataset and return its DatasetFingerprint and normalized rows."""
    path = Path(path_like)
    if not path.is_file():
        raise FileNotFoundError(f"Dataset file not found: {path}")

    fmt = _detect_format(path)
    backend = "stdlib"
    if fmt == "csv":
        columns, rows = _load_delimited(path, ",")
    elif fmt == "tsv":
        columns, rows = _load_delimited(path, "\t")
    elif fmt == "jsonl":
        columns, rows = _load_jsonl(path)
    elif fmt == "xlsx":
        columns, rows = _load_xlsx(path)
        backend = "openpyxl"
    elif fmt in {"feather", "arrow"}:
        columns, rows = _load_arrow(path, fmt)
        backend = "pyarrow"
    else:
        columns, rows, backend = _load_parquet(path)

    inferred = infer_column_types(columns, rows)
    raw_sha = sha256_file(path)
    schema_sha = compute_schema_sha256(columns, inferred)
    keys = list(key_cols or [])
    key_issues = validate_keys(rows, columns, keys, redact=redact)
    status = "FAIL" if key_issues else "PASS"

    fp = DatasetFingerprint(
        path=str(path),
        format=fmt,
        raw_sha256=raw_sha,
        schema_sha256=schema_sha,
        row_count=len(rows),
        column_count=len(columns),
        columns=columns,
        inferred_types=inferred,
        key_columns=keys,
        key_issues=key_issues,
        backend=backend,
        status=status,
    )
    return fp, rows


def optional_datacompy_summary(
    before_rows: list[dict[str, Any]],
    after_rows: list[dict[str, Any]],
    key_cols: list[str],
) -> dict[str, Any]:
    """Run an optional datacompy cross-check when pandas and datacompy are both installed."""
    backends = detect_optional_backends()
    if not (backends.get("pandas") and backends.get("datacompy") and key_cols):
        return {"available": False}
    try:
        import datacompy  # type: ignore
        import pandas as pd  # type: ignore

        df1 = pd.DataFrame(before_rows)
        df2 = pd.DataFrame(after_rows)
        cmp = datacompy.Compare(df1, df2, join_columns=key_cols)
        return {
            "available": True,
            "matches": bool(cmp.matches()),
            "intersect_rows": int(len(cmp.intersect_rows)),
            "df1_unq_rows": int(len(cmp.df1_unq_rows)),
            "df2_unq_rows": int(len(cmp.df2_unq_rows)),
        }
    except Exception as exc:
        return {"available": True, "error": str(exc)}
