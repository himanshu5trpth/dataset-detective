#!/usr/bin/env python3
"""Dataset Detective (`datadiff`) — Hardboiled forensic dataset auditor CLI."""

from __future__ import annotations

import argparse
import json
import platform
import shutil
import sys
from pathlib import Path
from typing import Any

# Ensure sibling `engine` package is importable whether invoked directly or via launcher
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from engine.io_fingerprint import (
    detect_optional_backends,
    load_and_fingerprint,
    parse_key_columns,
)
from engine.manifest import build_manifest, run_autopsy, verify_against_manifest
from engine.models import ALIAS, PROJECT_NAME, VERSION
from engine.reporters import (
    render_fingerprint,
    render_html,
    render_json,
    render_junit,
    render_manifest_verify,
    render_markdown,
    render_terminal,
)


def _find_demo_dir(subpath: str = "silent-v2") -> Path | None:
    candidates = [
        SCRIPT_DIR.parent.parent / "examples" / subpath,
        SCRIPT_DIR.parent / "examples" / subpath,
        SCRIPT_DIR.parent.parent.parent / "examples" / subpath,
    ]
    for cand in candidates:
        if cand.is_dir():
            return cand
    return None


def _find_skill_dir() -> Path | None:
    candidates = [
        SCRIPT_DIR.parent,
        SCRIPT_DIR.parent.parent / "skills" / "datadiff",
        SCRIPT_DIR.parent.parent / "dataset-detective",
    ]
    for cand in candidates:
        if (cand / "SKILL.md").is_file():
            return cand
    return None


def _load_config(config_path: str | None) -> dict[str, Any]:
    if not config_path:
        return {}
    p = Path(config_path)
    if not p.is_file():
        raise FileNotFoundError(f"Config file not found: {p}")
    return json.loads(p.read_text(encoding="utf-8"))


def _write_or_print(text: str, output_path: str | None, *, dry_run: bool = False) -> None:
    if output_path:
        if dry_run:
            sys.stdout.write(f"[dry-run] Would write {len(text)} byte(s) to {output_path}\n")
            return
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        sys.stdout.write(f"Wrote report to {out}\n")
    else:
        sys.stdout.write(text)


def _format_autopsy(report, fmt: str, *, verbose: bool = False, quiet: bool = False) -> str:
    fmt = fmt.lower()
    if fmt == "json":
        return render_json(report)
    if fmt == "junit":
        return render_junit(report)
    if fmt == "markdown":
        return render_markdown(report)
    if fmt == "html":
        return render_html(report)
    return render_terminal(report, verbose=verbose, quiet=quiet)


def _add_common_flags(p: argparse.ArgumentParser, *, is_subparser: bool = False) -> None:
    sup = argparse.SUPPRESS
    p.add_argument(
        "--key",
        action="append",
        dest="key",
        default=sup if is_subparser else None,
        help="Primary or composite key column(s), e.g. --key sample_id or --key site,sample_id.",
    )
    p.add_argument(
        "--label-col",
        default=sup if is_subparser else None,
        help="Label/target column for flip matrix and class-prior deltas.",
    )
    p.add_argument(
        "--group-col",
        default=sup if is_subparser else None,
        help="Subgroup/cohort column for representation shift audit.",
    )
    p.add_argument(
        "--atol",
        type=float,
        default=sup if is_subparser else 1e-9,
        help="Absolute tolerance for numeric cell comparison (default: 1e-9).",
    )
    p.add_argument(
        "--rtol",
        type=float,
        default=sup if is_subparser else 1e-6,
        help="Relative tolerance for numeric cell comparison (default: 1e-6).",
    )
    p.add_argument(
        "--max-psi",
        type=float,
        default=sup if is_subparser else None,
        help="Fail CI gate if maximum PSI exceeds this value.",
    )
    p.add_argument(
        "--max-label-flips",
        type=int,
        default=sup if is_subparser else None,
        help="Fail CI gate if matched label flips exceed this count.",
    )
    p.add_argument(
        "--max-row-drop-pct",
        type=float,
        default=sup if is_subparser else None,
        help="Fail CI gate if dropped row percentage exceeds this threshold.",
    )
    p.add_argument(
        "--redact",
        dest="redact",
        action="store_true",
        default=sup if is_subparser else True,
        help="Redact sensitive cell values in output (ON by default).",
    )
    p.add_argument(
        "--no-redact",
        dest="redact",
        action="store_false",
        default=sup,
        help="Opt in to showing unredacted raw cell values in sample diffs.",
    )
    p.add_argument(
        "--config",
        metavar="FILE",
        default=sup if is_subparser else None,
        help="JSON configuration file providing defaults for keys, columns, and thresholds.",
    )
    p.add_argument(
        "--output",
        "-o",
        metavar="FILE",
        default=sup if is_subparser else None,
        help="Write output to FILE instead of stdout.",
    )
    p.add_argument(
        "--format",
        "-f",
        choices=["terminal", "json", "markdown", "html", "junit"],
        default=sup if is_subparser else "terminal",
        help="Report output format (default: terminal).",
    )
    p.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        default=sup if is_subparser else False,
        help="Show extra IQR, min/max, and diagnostic details.",
    )
    p.add_argument(
        "--quiet",
        "-q",
        action="store_true",
        default=sup if is_subparser else False,
        help="Print a single-line forensic summary.",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        default=sup if is_subparser else False,
        help="Preview actions or file writes without modifying disk.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=ALIAS,
        description=(
            f"{PROJECT_NAME} v{VERSION} — Hardboiled forensic dataset auditor. "
            "Exposes sneaky edits, label flips, unit shifts, sentinel injections, and silent row drops."
        ),
    )
    parser.add_argument("--version", action="version", version=f"{PROJECT_NAME} ({ALIAS}) {VERSION}")
    _add_common_flags(parser, is_subparser=False)

    sub_common = argparse.ArgumentParser(add_help=False)
    _add_common_flags(sub_common, is_subparser=True)

    sub = parser.add_subparsers(dest="command", required=True)

    p_cmp = sub.add_parser("compare", parents=[sub_common], help="Forensically compare BEFORE and AFTER datasets.")
    p_cmp.add_argument("before", help="Path to original dataset (CSV, TSV, JSONL, or Parquet).")
    p_cmp.add_argument("after", help="Path to suspect/updated dataset.")

    p_fp = sub.add_parser("fingerprint", parents=[sub_common], help="Fingerprint a dataset and optionally write a lockable manifest.")
    p_fp.add_argument("dataset", help="Path to dataset file.")
    p_fp.add_argument("--manifest-out", metavar="FILE", default=None, help="Write lockable .datadiff.manifest.json to FILE.")

    p_ver = sub.add_parser("verify-manifest", parents=[sub_common], help="Verify a dataset against a locked .datadiff.manifest.json.")
    p_ver.add_argument("dataset", help="Path to dataset file.")
    p_ver.add_argument("manifest", help="Path to .datadiff.manifest.json file.")

    sub.add_parser("demo", parents=[sub_common], help="Run an offline forensic autopsy on the bundled silent-v2 fixture.")

    p_inst = sub.add_parser("install-host", parents=[sub_common], help="Install portable datadiff skill into a host workspace.")
    p_inst.add_argument("host", choices=["claude", "antigravity", "codex", "cursor"], help="Target host platform.")
    p_inst.add_argument("--workspace", default=".", help="Target workspace directory (default: .).")

    sub.add_parser("doctor", parents=[sub_common], help="Check Python runtime, demo fixtures, and optional adapters.")

    return parser


def _resolve_install_dest(host: str, workspace: Path) -> Path:
    mapping = {
        "claude": workspace / ".claude" / "skills" / ALIAS,
        "antigravity": workspace / ".agents" / "skills" / ALIAS,
        "codex": workspace / ".agents" / "skills" / ALIAS,
        "cursor": workspace / ".cursor" / "skills" / ALIAS,
    }
    return mapping[host]


def _install_host(host: str, workspace: str, *, dry_run: bool = False) -> int:
    skill_src = _find_skill_dir()
    if not skill_src:
        sys.stderr.write("Could not locate bundled skill directory containing SKILL.md.\n")
        return 2
    dest = _resolve_install_dest(host, Path(workspace).resolve())
    if dry_run:
        sys.stdout.write(f"[dry-run] Would copy skill from '{skill_src}' to '{dest}'\n")
        return 0
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(
        skill_src,
        dest,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
    )
    sys.stdout.write(f"Installed {PROJECT_NAME} ({ALIAS}) skill for '{host}' at {dest}\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        cfg = _load_config(args.config)
    except (FileNotFoundError, json.JSONDecodeError) as err:
        sys.stderr.write(f"Configuration error: {err}\n")
        return 2

    key_cols = parse_key_columns(args.key) or parse_key_columns(cfg.get("key"))
    label_col = args.label_col if args.label_col is not None else cfg.get("label_col")
    group_col = args.group_col if args.group_col is not None else cfg.get("group_col")
    atol = args.atol if args.atol != 1e-9 or "atol" not in cfg else float(cfg["atol"])
    rtol = args.rtol if args.rtol != 1e-6 or "rtol" not in cfg else float(cfg["rtol"])
    max_psi = args.max_psi if args.max_psi is not None else cfg.get("max_psi")
    max_flips = args.max_label_flips if args.max_label_flips is not None else cfg.get("max_label_flips")
    max_drop = args.max_row_drop_pct if args.max_row_drop_pct is not None else cfg.get("max_row_drop_pct")
    redact = bool(args.redact)
    fmt = args.format or cfg.get("format", "terminal")
    output = args.output or cfg.get("output")
    if fmt.lower() == "junit" and args.command not in {"compare", "demo"}:
        parser.error("--format junit is only available for compare and demo")

    if args.command == "doctor":
        backends = detect_optional_backends()
        silent_dir = _find_demo_dir("silent-v2")
        ctrl_dir = _find_demo_dir("identical_reordered")
        info = {
            "tool": PROJECT_NAME,
            "alias": ALIAS,
            "version": VERSION,
            "python": platform.python_version(),
            "platform": platform.platform(),
            "stdlib_core": "PASS (zero-dependency CSV/TSV/JSONL/PSI/KS/JSD ready)",
            "optional_backends": backends,
            "demo_silent_v2": str(silent_dir) if silent_dir else "NOT_FOUND",
            "demo_identical_reordered": str(ctrl_dir) if ctrl_dir else "NOT_FOUND",
        }
        if fmt == "json":
            _write_or_print(json.dumps(info, indent=2) + "\n", output, dry_run=args.dry_run)
        else:
            lines = [f"{PROJECT_NAME} ({ALIAS}) v{VERSION} doctor:"]
            for k, v in info.items():
                lines.append(f"  {k}: {v}")
            _write_or_print("\n".join(lines) + "\n", output, dry_run=args.dry_run)
        return 0

    if args.command == "install-host":
        return _install_host(args.host, args.workspace, dry_run=args.dry_run)

    if args.command == "fingerprint":
        try:
            fp, _ = load_and_fingerprint(args.dataset, key_cols=key_cols, redact=redact)
        except Exception as err:
            sys.stderr.write(f"Fingerprint error: {err}\n")
            return 2
        if args.manifest_out:
            manifest = build_manifest(
                args.dataset,
                key_cols=key_cols,
                label_col=label_col,
                group_col=group_col,
                redact=redact,
            )
            _write_or_print(json.dumps(manifest, indent=2) + "\n", args.manifest_out, dry_run=args.dry_run)
        else:
            _write_or_print(render_fingerprint(fp, fmt=fmt, verbose=args.verbose, quiet=args.quiet), output, dry_run=args.dry_run)
        return 1 if fp.key_issues else 0

    if args.command == "verify-manifest":
        try:
            res = verify_against_manifest(args.dataset, args.manifest, key_cols=key_cols, redact=redact)
        except Exception as err:
            sys.stderr.write(f"Manifest verification error: {err}\n")
            return 2
        _write_or_print(render_manifest_verify(res, fmt=fmt, quiet=args.quiet), output, dry_run=args.dry_run)
        return 0 if res["status"] == "PASS" else 1

    if args.command == "demo":
        demo_dir = _find_demo_dir("silent-v2")
        if not demo_dir:
            sys.stderr.write("Demo fixture 'examples/silent-v2' not found.\n")
            return 2
        before = demo_dir / "cohort_before.csv"
        after = demo_dir / "cohort_after.csv"
        if args.dry_run and not output:
            sys.stdout.write(f"[dry-run] Would run demo autopsy on '{before}' vs '{after}' (format={fmt})\n")
            return 0
        report = run_autopsy(
            before,
            after,
            key_cols=key_cols or ["sample_id"],
            label_col=label_col or "label",
            group_col=group_col or "site",
            atol=atol,
            rtol=rtol,
            max_psi_gate=max_psi,
            max_label_flips_gate=max_flips,
            max_row_drop_pct_gate=max_drop,
            redact=redact,
            dry_run=args.dry_run,
        )
        _write_or_print(_format_autopsy(report, fmt, verbose=args.verbose, quiet=args.quiet), output, dry_run=args.dry_run)
        return report.exit_code

    if args.command == "compare":
        if args.dry_run and not output:
            sys.stdout.write(
                f"[dry-run] Would compare '{args.before}' vs '{args.after}' "
                f"(key={key_cols or '<row-index>'}, label={label_col}, group={group_col}, format={fmt})\n"
            )
            return 0
        try:
            report = run_autopsy(
                args.before,
                args.after,
                key_cols=key_cols,
                label_col=label_col,
                group_col=group_col,
                atol=atol,
                rtol=rtol,
                max_psi_gate=max_psi,
                max_label_flips_gate=max_flips,
                max_row_drop_pct_gate=max_drop,
                redact=redact,
                dry_run=args.dry_run,
            )
        except Exception as err:
            sys.stderr.write(f"Compare error: {err}\n")
            return 2
        _write_or_print(_format_autopsy(report, fmt, verbose=args.verbose, quiet=args.quiet), output, dry_run=args.dry_run)
        return report.exit_code

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
