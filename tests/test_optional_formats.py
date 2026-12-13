"""Coverage for optional formats through the same loader and CLI as CSV."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from test_datadiff import CLI_PATH, _write_csv
from engine.io_fingerprint import load_and_fingerprint

HAS_OPENPYXL = importlib.util.find_spec("openpyxl") is not None
HAS_PYARROW = importlib.util.find_spec("pyarrow") is not None
COLUMNS = ["order_id", "quantity", "amount", "fulfilled", "posted_at", "note"]
ROWS = [
    ["0007", 2, 12.50, True, datetime(2026, 1, 2, 9, 30), "reserved"],
    ["0010", 3, 9.75, False, datetime(2026, 1, 3, 14, 0), "review"],
]


def write_xlsx(path: Path, rows: list[list[object]]) -> None:
    from openpyxl import Workbook

    workbook = Workbook()
    try:
        first = workbook.active
        first.append(COLUMNS)
        for row in rows:
            first.append(row)
        other = workbook.create_sheet("Ignored")
        other.append(COLUMNS)
        other.append(["9999", 1, 1.0, True, rows[0][4], "other sheet"])
        workbook.active = 1
        workbook.save(path)
    finally:
        workbook.close()


def write_arrow(path: Path, rows: list[list[object]], *, stream: bool = False) -> None:
    import pyarrow as pa
    import pyarrow.feather as feather

    table = pa.Table.from_pylist([dict(zip(COLUMNS, row)) for row in rows])
    if path.suffix == ".feather":
        feather.write_feather(table, path)
    else:
        writer = pa.ipc.new_stream if stream else pa.ipc.new_file
        with path.open("wb") as sink, writer(sink, table.schema) as output:
            output.write_table(table)


class OptionalFormatTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.csv = self.scratch / "orders.csv"
        _write_csv(self.csv, COLUMNS, ROWS)

    def compare(self, target: Path) -> dict:
        result = subprocess.run(
            [
                sys.executable, str(CLI_PATH), "compare", str(self.csv), str(target),
                "--key", "order_id", "--no-redact", "--format", "json",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def assert_identical_format(self, path: Path, fmt: str, backend: str) -> None:
        report = self.compare(path)
        self.assertEqual(report["after_fingerprint"]["format"], fmt)
        self.assertEqual(report["after_fingerprint"]["backend"], backend)
        self.assertEqual(report["after_fingerprint"]["schema_sha256"], report["before_fingerprint"]["schema_sha256"])
        alignment = report["alignment"]
        self.assertEqual(alignment["status"], "IDENTICAL")
        self.assertEqual(alignment["matched_rows"], 2)
        self.assertEqual(alignment["mutated_cells_count"], 0)

    @unittest.skipUnless(HAS_OPENPYXL, "requires optional openpyxl")
    def test_xlsx_uses_first_worksheet_and_matches_csv(self) -> None:
        path = self.scratch / "orders.xlsx"
        write_xlsx(path, ROWS)
        self.assert_identical_format(path, "xlsx", "openpyxl")

    @unittest.skipUnless(HAS_OPENPYXL, "requires optional openpyxl")
    def test_xlsx_reads_values_and_ignores_formatted_trailing_cells(self) -> None:
        from openpyxl import Workbook

        path = self.scratch / "styled.xlsx"
        workbook = Workbook()
        try:
            sheet = workbook.active
            sheet.append(["order_id", "note"])
            sheet.append(["0007", None])
            sheet.append(["0010", "=1+1"])
            sheet.append([None, None])
            sheet["D6"].number_format = "0.00"
            workbook.save(path)
        finally:
            workbook.close()
        fp, rows = load_and_fingerprint(path, key_cols=["order_id"])
        self.assertEqual(fp.columns, ["order_id", "note"])
        self.assertEqual(rows, [{"order_id": "0007", "note": None}, {"order_id": "0010", "note": None}])

    @unittest.skipUnless(HAS_OPENPYXL, "requires optional openpyxl")
    def test_xlsx_rejects_ambiguous_headers(self) -> None:
        from openpyxl import Workbook

        for headers, row, message in (
            (["order_id", "order_id"], ["0007", "0010"], "duplicate column"),
            (["order_id", None, "note"], ["0007", "hidden", "some note"], "empty column"),
            (["order_id"], ["0007", "unlabelled"], "data without a column header"),
        ):
            with self.subTest(headers=headers, row=row):
                path = self.scratch / "ambiguous.xlsx"
                workbook = Workbook()
                try:
                    workbook.active.append(headers)
                    workbook.active.append(row)
                    workbook.save(path)
                finally:
                    workbook.close()
                with self.assertRaisesRegex(ValueError, message):
                    load_and_fingerprint(path)

    @unittest.skipUnless(HAS_OPENPYXL, "requires optional openpyxl")
    def test_xlsx_file_is_released_when_header_error_is_retained(self) -> None:
        from openpyxl import Workbook

        path = self.scratch / "duplicate-headers.xlsx"
        workbook = Workbook()
        try:
            workbook.active.append(["order_id", "order_id"])
            workbook.active.append(["0007", "0010"])
            workbook.save(path)
        finally:
            workbook.close()

        try:
            load_and_fingerprint(path)
        except ValueError as exc:
            error = exc
        else:
            self.fail("expected a duplicate column error")

        try:
            self.assertIn("duplicate column", str(error))
            self.assertIsNotNone(error.__traceback__)
            renamed = path.rename(self.scratch / "correctable.xlsx")
            self.assertTrue(renamed.is_file())
        finally:
            del error

    @unittest.skipUnless(HAS_PYARROW, "requires optional pyarrow")
    def test_feather_and_both_arrow_ipc_encodings_match_csv(self) -> None:
        for extension, stream in (("feather", False), ("arrow", False), ("arrow", True)):
            with self.subTest(extension=extension, stream=stream):
                path = self.scratch / f"orders.{extension}"
                write_arrow(path, ROWS, stream=stream)
                self.assert_identical_format(path, extension, "pyarrow")

    @unittest.skipUnless(HAS_PYARROW, "requires optional pyarrow")
    def test_arrow_reports_exactly_one_cell_change(self) -> None:
        path = self.scratch / "changed.arrow"
        updated_rows = [row[:] for row in ROWS]
        updated_rows[1][2] = 11.25
        write_arrow(path, updated_rows)
        alignment = self.compare(path)["alignment"]
        self.assertEqual(alignment["status"], "MUTATED")
        self.assertEqual(alignment["matched_rows"], 2)
        self.assertEqual(alignment["mutated_rows_count"], 1)
        self.assertEqual(alignment["mutated_cells_count"], 1)
        self.assertEqual(
            alignment["sample_diffs"],
            [{"key": "0010", "column": "amount", "before": "9.75", "after": "11.25"}],
        )

    def test_optional_dependency_install_hints(self) -> None:
        for extension, dependency in (("xlsx", "openpyxl"), ("feather", "pyarrow"), ("arrow", "pyarrow")):
            with self.subTest(extension=extension), patch.dict(sys.modules, {dependency: None}):
                path = self.scratch / f"orders.{extension}"
                path.touch()
                with self.assertRaisesRegex(RuntimeError, rf"pip install {dependency}"):
                    load_and_fingerprint(path)
