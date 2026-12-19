"""Comprehensive stdlib unittest suite for Dataset Detective (`datadiff`)."""

from __future__ import annotations

import csv
import json
import subprocess
import sys
import tempfile
import unittest
from xml.etree import ElementTree
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
ROOT_DIR = TESTS_DIR.parent

# Support running from either raw working dir (src/datadiff.py) or synced gh/ (dataset-detective/scripts/datadiff.py)
CLI_CANDIDATES = [
    ROOT_DIR / "src" / "datadiff.py",
    ROOT_DIR / "dataset-detective" / "scripts" / "datadiff.py",
    ROOT_DIR / "skills" / "datadiff" / "scripts" / "datadiff.py",
]
CLI_PATH = next((p for p in CLI_CANDIDATES if p.is_file()), CLI_CANDIDATES[0])
sys.path.insert(0, str(CLI_PATH.parent))

import datadiff  # type: ignore
from engine.manifest import build_manifest, run_autopsy, verify_against_manifest  # type: ignore
from engine.models import STATUS_VALUES  # type: ignore


def _write_csv(path: Path, headers: list[str], rows: list[list[object]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(headers)
        w.writerows(rows)


class DatasetDetectiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.silent_dir = ROOT_DIR / "examples" / "silent-v2"
        self.ctrl_dir = ROOT_DIR / "examples" / "identical_reordered"

    def test_identical_reordered_control_zero_drift(self) -> None:
        report = run_autopsy(
            self.ctrl_dir / "cohort_before.csv",
            self.ctrl_dir / "cohort_after.csv",
            key_cols=["sample_id"],
            label_col="label",
            group_col="site",
            max_psi_gate=0.1,
            max_label_flips_gate=0,
            max_row_drop_pct_gate=0.0,
        )
        self.assertEqual(report.status, "PASS")
        self.assertEqual(report.alignment.status, "REORDERED_ONLY")
        self.assertTrue(report.alignment.is_reordered_only)
        self.assertGreater(report.alignment.reordered_rows_count, 0)
        self.assertEqual(report.alignment.added_rows, 0)
        self.assertEqual(report.alignment.removed_rows, 0)
        self.assertEqual(report.alignment.mutated_cells_count, 0)
        self.assertEqual(report.label_audit.flip_count, 0)
        self.assertEqual(report.max_psi, 0.0)
        self.assertEqual(report.max_ks_d, 0.0)
        self.assertEqual(report.exit_code, 0)

    def test_silent_v2_planted_flips_drops_unit_shift_and_sentinels(self) -> None:
        report = run_autopsy(
            self.silent_dir / "cohort_before.csv",
            self.silent_dir / "cohort_after.csv",
            key_cols=["sample_id"],
            label_col="label",
            group_col="site",
        )
        self.assertEqual(report.status, "WARNING")
        self.assertEqual(report.alignment.total_before, 120)
        self.assertEqual(report.alignment.total_after, 110)
        self.assertEqual(report.alignment.removed_rows, 10)
        self.assertEqual(report.label_audit.flip_count, 20)
        self.assertTrue(report.redacted)

        glucose = next(n for n in report.numeric_drifts if n.column == "biomarker_glucose")
        self.assertGreater(glucose.psi, 1.0)
        self.assertGreater(glucose.ks_d, 0.95)
        self.assertIsNotNone(glucose.unit_scale_hint)
        self.assertIn("18x", glucose.unit_scale_hint or "")

        creat_miss = next(m for m in report.missingness_deltas if m.column == "creatinine")
        self.assertEqual(creat_miss.before_missing, 0)
        self.assertEqual(creat_miss.after_missing, 12)
        for token in ('""', "NA", "null", "-999", "NaN"):
            self.assertIn(token, creat_miss.new_sentinels)

        rural = next(g for g in report.subgroup_shift.groups if g["group"] == "RuralHub")
        self.assertEqual(rural["dropped_count"], 10)

        # Ensure hypotheses stay strictly descriptive (never claim drift caused model performance shifts)
        joined_hyp = " ".join(report.hypotheses).lower()
        self.assertNotIn("caused model", joined_hyp)
        self.assertIn("hypothesis to test", joined_hyp)

    def test_junit_reports_gate_failures_without_cell_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            before, after = Path(tmp) / "before.csv", Path(tmp) / "after.csv"
            _write_csv(before, ["id", "label"], [["private-id", "private-before"]])
            _write_csv(after, ["id", "label"], [["private-id", "private-after"]])
            result = subprocess.run(
                [sys.executable, str(CLI_PATH), "compare", str(before), str(after), "--key", "id",
                 "--label-col", "label", "--max-label-flips", "0", "--format", "junit", "--no-redact"],
                capture_output=True, text=True,
            )
        self.assertEqual(result.returncode, 1, result.stderr)
        suite = ElementTree.fromstring(result.stdout)
        self.assertEqual(suite.tag, "testsuite")
        self.assertEqual((suite.get("tests"), suite.get("failures"), suite.get("skipped")), ("4", "1", "2"))
        cases = {case.get("name"): case for case in suite.findall("testcase")}
        self.assertEqual(set(cases), {"key_integrity", "max_psi", "max_label_flips", "max_row_drop_pct"})
        self.assertEqual(list(cases["key_integrity"]), [])
        self.assertIn("Observed 1 label flip(s) vs gate <= 0.", cases["max_label_flips"].findtext("failure", ""))
        self.assertIsNotNone(cases["max_psi"].find("skipped"))
        self.assertNotIn("private-", result.stdout)
        self.assertNotIn(str(before), result.stdout)

    def test_ci_gates_fail_on_silent_v2(self) -> None:
        report = run_autopsy(
            self.silent_dir / "cohort_before.csv",
            self.silent_dir / "cohort_after.csv",
            key_cols=["sample_id"],
            label_col="label",
            group_col="site",
            max_psi_gate=0.25,
            max_label_flips_gate=0,
            max_row_drop_pct_gate=5.0,
        )
        self.assertEqual(report.status, "FAIL")
        self.assertEqual(report.exit_code, 1)
        gates = {g.name: g.status for g in report.gate_checks}
        self.assertEqual(gates["max_psi"], "FAIL")
        self.assertEqual(gates["max_label_flips"], "FAIL")
        self.assertEqual(gates["max_row_drop_pct"], "FAIL")

    def test_duplicate_and_null_keys_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            b = td / "before.csv"
            a_dup = td / "after_dup.csv"
            a_null = td / "after_null.csv"
            _write_csv(b, ["id", "x", "y"], [["1", 10, 0], ["2", 20, 1]])
            _write_csv(a_dup, ["id", "x", "y"], [["1", 10, 0], ["1", 20, 1]])
            _write_csv(a_null, ["id", "x", "y"], [["", 10, 0], ["2", 20, 1]])

            rep_dup = run_autopsy(b, a_dup, key_cols=["id"])
            self.assertEqual(rep_dup.status, "FAIL")
            self.assertEqual(rep_dup.alignment.status, "KEY_ERROR")
            self.assertEqual(rep_dup.after_fingerprint.key_issues[0].code, "DUPLICATE_KEY")

            rep_null = run_autopsy(b, a_null, key_cols=["id"])
            self.assertEqual(rep_null.status, "FAIL")
            self.assertEqual(rep_null.after_fingerprint.key_issues[0].code, "NULL_KEY")

    def test_missing_label_column_returns_unknown(self) -> None:
        report = run_autopsy(
            self.ctrl_dir / "cohort_before.csv",
            self.ctrl_dir / "cohort_after.csv",
            key_cols=["sample_id"],
            label_col="nonexistent_target",
        )
        self.assertEqual(report.label_audit.status, "UNKNOWN")
        self.assertEqual(report.status, "UNKNOWN")
        self.assertEqual(report.exit_code, 1)
        self.assertIn(report.status, STATUS_VALUES)

    def test_composite_key_atol_rtol_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            b = td / "b.tsv"
            a = td / "a.tsv"
            b.write_text("site\tid\tval\tsecret\nA\t1\t10.0000\tAlice\nA\t2\t20.0\tBob\n", encoding="utf-8")
            a.write_text("site\tid\tval\tsecret\nA\t1\t10.0005\tAlice\nA\t2\t20.0\tBobby\n", encoding="utf-8")

            # Tight tolerance catches numeric diff; redacted hides "Bobby"
            rep_redacted = run_autopsy(b, a, key_cols=["site", "id"], atol=1e-9, rtol=1e-6, redact=True)
            self.assertEqual(rep_redacted.alignment.mutated_cells_count, 2)
            serialized = json.dumps(rep_redacted.to_dict())
            self.assertNotIn("Bobby", serialized)
            self.assertIn("[REDACTED:", serialized)

            # Loose tolerance ignores 0.0005 diff; --no-redact reveals Bobby
            rep_loose = run_autopsy(b, a, key_cols=["site", "id"], atol=1e-3, rtol=1e-3, redact=False)
            self.assertEqual(rep_loose.alignment.mutated_cells_count, 1)
            self.assertIn("Bobby", json.dumps(rep_loose.to_dict()))

    def test_jsonl_and_manifest_lock_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            j1 = td / "data.jsonl"
            j2 = td / "data_tampered.jsonl"
            man = td / ".datadiff.manifest.json"
            j1.write_text('{"id": "1", "score": 0.9, "label": "yes"}\n{"id": "2", "score": 0.2, "label": "no"}\n', encoding="utf-8")
            j2.write_text('{"id": "1", "score": 0.9, "label": "no"}\n{"id": "2", "score": 0.2, "label": "no"}\n', encoding="utf-8")

            payload = build_manifest(j1, key_cols=["id"], label_col="label")
            man.write_text(json.dumps(payload), encoding="utf-8")

            ok = verify_against_manifest(j1, man)
            self.assertEqual(ok["status"], "PASS")
            bad = verify_against_manifest(j2, man)
            self.assertEqual(bad["status"], "FAIL")

    def test_cli_flags_formats_config_dry_run_and_install_host(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            cfg = td / "cfg.json"
            cfg.write_text(json.dumps({"key": "sample_id", "label_col": "label", "max_label_flips": 0}), encoding="utf-8")
            html_out = td / "autopsy.html"

            # --dry-run must not write html_out
            rc_dry = datadiff.main(
                [
                    "demo",
                    "--dry-run",
                    "--format",
                    "html",
                    "--output",
                    str(html_out),
                ]
            )
            self.assertEqual(rc_dry, 0)
            self.assertFalse(html_out.exists())

            # Real HTML write + config gate fail
            rc_html = datadiff.main(
                [
                    "demo",
                    "--config",
                    str(cfg),
                    "--format",
                    "html",
                    "--output",
                    str(html_out),
                ]
            )
            self.assertEqual(rc_html, 1)
            self.assertTrue(html_out.is_file())
            html_text = html_out.read_text(encoding="utf-8")
            self.assertIn("Dataset Autopsy &amp; Change Manifest", html_text)
            self.assertIn("Label-Flip Transition Matrix", html_text)

            # Subprocess CLI smoke checks: --version, doctor, markdown, json, quiet, install-host --dry-run
            p_ver = subprocess.run([sys.executable, str(CLI_PATH), "--version"], capture_output=True, text=True, check=True)
            self.assertIn("Dataset Detective (datadiff)", p_ver.stdout)

            p_doc = subprocess.run([sys.executable, str(CLI_PATH), "doctor", "--format", "json"], capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(p_doc.stdout)["alias"], "datadiff")

            rc_inst = datadiff.main(["install-host", "antigravity", "--workspace", str(td), "--dry-run"])
            self.assertEqual(rc_inst, 0)


if __name__ == "__main__":
    unittest.main()
