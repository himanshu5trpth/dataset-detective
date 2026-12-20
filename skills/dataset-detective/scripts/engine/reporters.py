"""Formatters for Dataset Detective: terminal forensic report, JSON, Markdown, and offline HTML Dataset Autopsy."""

from __future__ import annotations

import html
import json
from typing import Any
from xml.etree import ElementTree as ET

from .models import PROJECT_NAME, VERSION, AutopsyReport, DatasetFingerprint


def _fmt_num(val: float | None) -> str:
    if val is None:
        return "-"
    return f"{val:.4g}"


def render_terminal(report: AutopsyReport, *, verbose: bool = False, quiet: bool = False) -> str:
    if quiet:
        return (
            f"[{report.status}] {report.verdict_title} | "
            f"rows={report.alignment.total_before}->{report.alignment.total_after} "
            f"flips={report.label_audit.flip_count} max_psi={report.max_psi:.4f} max_ks={report.max_ks_d:.4f}\n"
        )

    lines = [
        f"=== {PROJECT_NAME} v{VERSION} — Dataset Autopsy & Change Manifest ===",
        f"Before:  {report.before_path}",
        f"After:   {report.after_path}",
        f"Verdict: [{report.status}] {report.verdict_title}",
        f"Note:    {report.detective_note}",
        f"Mode:    redact={'ON' if report.redacted else 'OFF'} | backend={report.backend}",
        "",
        "Fingerprints & Schema:",
        f"  Before: {report.before_fingerprint.row_count} rows x {report.before_fingerprint.column_count} cols "
        f"| raw={report.before_fingerprint.raw_sha256[:12]} schema={report.before_fingerprint.schema_sha256[:12]}",
        f"  After:  {report.after_fingerprint.row_count} rows x {report.after_fingerprint.column_count} cols "
        f"| raw={report.after_fingerprint.raw_sha256[:12]} schema={report.after_fingerprint.schema_sha256[:12]}",
    ]

    if report.before_fingerprint.key_issues or report.after_fingerprint.key_issues:
        lines.append("")
        lines.append("Key Integrity Errors:")
        for side, fp in (("before", report.before_fingerprint), ("after", report.after_fingerprint)):
            for ki in fp.key_issues:
                lines.append(f"  - [{side}] {ki.code}: {ki.message}")
                if ki.samples:
                    lines.append(f"    Samples: {', '.join(ki.samples)}")
        return "\n".join(lines) + "\n"

    al = report.alignment
    lines.extend(
        [
            "",
            "Key Alignment:",
            f"  Status: {al.status} | key={','.join(al.key_columns) or '<row-index>'} "
            f"| matched={al.matched_rows} | added={al.added_rows} | removed={al.removed_rows} ({al.row_drop_pct:.2f}%)",
            f"  Reordered rows: {al.reordered_rows_count} | Mutated rows: {al.mutated_rows_count} "
            f"| Mutated cells: {al.mutated_cells_count} (atol={al.atol}, rtol={al.rtol})",
        ]
    )
    if al.added_columns or al.removed_columns:
        lines.append(f"  Schema delta: added_cols={al.added_columns} removed_cols={al.removed_columns}")

    la = report.label_audit
    lines.append("")
    if la.status == "NOT_RUN":
        lines.append("Label Audit: [NOT_RUN] (pass --label-col to inspect label flips)")
    elif la.status == "UNKNOWN":
        lines.append(f"Label Audit: [UNKNOWN] column '{la.label_col}' missing from one or both datasets")
    else:
        lines.append(
            f"Label Audit ({la.label_col}): [{la.status}] {la.flip_count} flip(s) out of {la.total_matched} "
            f"matched rows ({la.flip_rate * 100:.2f}%)"
        )
        for src, targets in la.transition_matrix.items():
            non_diag = [f"{dst}={cnt}" for dst, cnt in targets.items() if dst != src]
            diag = targets.get(src, 0)
            detail = f"kept={diag}" + (f", flipped -> {', '.join(non_diag)}" if non_diag else "")
            lines.append(f"  {src}: {detail}")
        if la.class_prior_deltas:
            delta_str = ", ".join(f"{k}: {v:+.2f}pp" for k, v in la.class_prior_deltas.items())
            lines.append(f"  Class prior deltas: {delta_str}")

    if report.numeric_drifts:
        lines.append("")
        lines.append("Numeric Drift (PSI & exact 2-sample KS D):")
        for nd in report.numeric_drifts:
            hint = f" | HINT: {nd.unit_scale_hint}" if nd.unit_scale_hint else ""
            lines.append(
                f"  [{nd.status}] {nd.column}: PSI={nd.psi:.4f}, KS_D={nd.ks_d:.4f}, "
                f"median {_fmt_num(nd.median_before)}->{_fmt_num(nd.median_after)}, "
                f"mean {_fmt_num(nd.mean_before)}->{_fmt_num(nd.mean_after)}{hint}"
            )
            if verbose:
                lines.append(
                    f"         IQR {_fmt_num(nd.iqr_before)}->{_fmt_num(nd.iqr_after)}, "
                    f"range [{_fmt_num(nd.min_before)}, {_fmt_num(nd.max_before)}] -> "
                    f"[{_fmt_num(nd.min_after)}, {_fmt_num(nd.max_after)}]"
                )

    if report.categorical_drifts:
        lines.append("")
        lines.append("Categorical Drift (Jensen-Shannon & PSI):")
        for cd in report.categorical_drifts:
            lines.append(f"  [{cd.status}] {cd.column}: JSD={cd.js_divergence:.4f}, PSI={cd.psi:.4f}")

    spiked = [m for m in report.missingness_deltas if m.delta_pct != 0 or m.new_sentinels]
    lines.append("")
    if spiked:
        lines.append("Missingness & Sentinel Injections:")
        for m in spiked:
            news = f" | new sentinels: {', '.join(m.new_sentinels)}" if m.new_sentinels else ""
            lines.append(
                f"  {m.column}: {m.before_missing} ({m.before_pct:.2f}%) -> "
                f"{m.after_missing} ({m.after_pct:.2f}%) [{m.delta_pct:+.2f}pp]{news}"
            )
    else:
        lines.append("Missingness & Sentinel Injections: 0 delta across shared columns.")

    sub = report.subgroup_shift
    if sub.status != "NOT_RUN":
        lines.append("")
        lines.append(f"Subgroup Representation ({sub.group_col}): [{sub.status}] max_delta={sub.max_abs_delta_pct:.2f}pp")
        for g in sub.groups:
            lines.append(
                f"  {g['group']}: {g['before_count']} ({g['before_pct']:.1f}%) -> "
                f"{g['after_count']} ({g['after_pct']:.1f}%) [{g['delta_pct']:+.2f}pp, dropped={g['dropped_count']}]"
            )

    if al.sample_diffs:
        lines.append("")
        label = "Redacted Sample Cell Diffs" if report.redacted else "Sample Cell Diffs (UNREDACTED)"
        lines.append(f"{label} (showing {min(len(al.sample_diffs), 8)} of {al.mutated_cells_count} mutated cells):")
        for sd in al.sample_diffs[:8]:
            lines.append(f"  {sd['key']} .{sd['column']}: {sd['before']} -> {sd['after']}")

    lines.append("")
    lines.append("CI Gates:")
    for gc in report.gate_checks:
        lines.append(f"  [{gc.status}] {gc.name}: {gc.detail}")

    lines.append("")
    lines.append("Descriptive Findings & Testable Hypotheses:")
    for h in report.hypotheses:
        lines.append(f"  - {h}")

    return "\n".join(lines) + "\n"


def render_json(report: AutopsyReport) -> str:
    return json.dumps(report.to_dict(), indent=2) + "\n"


def render_junit(report: AutopsyReport) -> str:
    checks = report.gate_checks
    suite = ET.Element(
        "testsuite",
        name="datadiff",
        tests=str(len(checks)),
        failures=str(sum(check.status == "FAIL" for check in checks)),
        errors="0",
        skipped=str(sum(check.status not in {"PASS", "FAIL"} for check in checks)),
    )
    for check in checks:
        case = ET.SubElement(suite, "testcase", classname="datadiff.gates", name=check.name)
        if check.status == "FAIL":
            ET.SubElement(case, "failure", message=check.detail).text = check.detail
        elif check.status != "PASS":
            ET.SubElement(case, "skipped", message=check.status)
    return ET.tostring(suite, encoding="unicode", xml_declaration=True) + "\n"


def render_markdown(report: AutopsyReport) -> str:
    al = report.alignment
    la = report.label_audit
    lines = [
        f"# {PROJECT_NAME} — Dataset Autopsy & Change Manifest",
        "",
        f"- **Status**: `{report.status}` — **{report.verdict_title}**",
        f"- **Note**: *{report.detective_note}*",
        f"- **Before**: `{report.before_path}` (`{report.before_fingerprint.raw_sha256[:12]}`)",
        f"- **After**: `{report.after_path}` (`{report.after_fingerprint.raw_sha256[:12]}`)",
        f"- **Redaction**: `{'ON' if report.redacted else 'OFF'}` | **Backend**: `{report.backend}`",
        "",
        "## Alignment Summary",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Alignment Status | `{al.status}` |",
        f"| Rows (Before -> After) | {al.total_before} -> {al.total_after} |",
        f"| Matched / Added / Removed | {al.matched_rows} / {al.added_rows} / {al.removed_rows} ({al.row_drop_pct:.2f}% drop) |",
        f"| Reordered Rows | {al.reordered_rows_count} |",
        f"| Mutated Rows / Cells | {al.mutated_rows_count} / {al.mutated_cells_count} |",
        f"| Max PSI / Max KS D | {report.max_psi:.4f} / {report.max_ks_d:.4f} |",
        "",
    ]

    if la.status not in {"NOT_RUN", "UNKNOWN"}:
        lines.extend(
            [
                f"## Label Audit (`{la.label_col}`)",
                "",
                f"- **Flips**: {la.flip_count} / {la.total_matched} matched rows ({la.flip_rate * 100:.2f}%)",
                "",
                "| Before \\\\ After | " + " | ".join(sorted({c for row in la.transition_matrix.values() for c in row})) + " |",
                "| --- | " + " | ".join(["---:"] * len({c for row in la.transition_matrix.values() for c in row})) + " |",
            ]
        )
        all_dst = sorted({c for row in la.transition_matrix.values() for c in row})
        for src, row in la.transition_matrix.items():
            cells = " | ".join(str(row.get(dst, 0)) for dst in all_dst)
            lines.append(f"| `{src}` | {cells} |")
        lines.append("")

    if report.numeric_drifts:
        lines.extend(
            [
                "## Numeric Drift",
                "",
                "| Column | PSI | KS D | Median (Before -> After) | Unit Hint | Status |",
                "| --- | ---: | ---: | --- | --- | --- |",
            ]
        )
        for nd in report.numeric_drifts:
            lines.append(
                f"| `{nd.column}` | {nd.psi:.4f} | {nd.ks_d:.4f} | "
                f"{_fmt_num(nd.median_before)} -> {_fmt_num(nd.median_after)} | "
                f"{nd.unit_scale_hint or '-'} | `{nd.status}` |"
            )
        lines.append("")

    lines.extend(["## CI Gates", "", "| Gate | Status | Detail |", "| --- | --- | --- |"])
    for gc in report.gate_checks:
        lines.append(f"| `{gc.name}` | `{gc.status}` | {gc.detail} |")

    lines.extend(["", "## Descriptive Findings & Testable Hypotheses", ""])
    for h in report.hypotheses:
        lines.append(f"- {h}")
    return "\n".join(lines) + "\n"


def render_html(report: AutopsyReport) -> str:
    """Single-file offline dark-mode HTML Dataset Autopsy & Change Manifest."""
    data_json = json.dumps(report.to_dict()).replace("</", "<\\/")
    status_colors = {
        "PASS": "#10B981",
        "WARNING": "#F59E0B",
        "FAIL": "#EF4444",
        "NOT_RUN": "#64748B",
        "UNKNOWN": "#A855F7",
    }
    badge_color = status_colors.get(report.status, "#38BDF8")
    esc_before = html.escape(report.before_path)
    esc_after = html.escape(report.after_path)
    esc_title = html.escape(report.verdict_title)
    esc_note = html.escape(report.detective_note)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{PROJECT_NAME} — Dataset Autopsy &amp; Change Manifest</title>
<style>
  :root {{
    --bg: #080d18; --panel: #111827; --panel2: #0f172a; --border: #1f2937;
    --text: #f3f4f6; --muted: #9ca3af; --accent: #22d3ee;
    --pass: #10b981; --warn: #f59e0b; --fail: #ef4444; --unk: #a855f7; --nr: #64748b;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  header {{ padding: 24px 32px; border-bottom: 1px solid var(--border); background: linear-gradient(135deg, #0b1324 0%, #111827 100%); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px; }}
  .title h1 {{ margin: 0; font-size: 1.45rem; letter-spacing: -0.02em; }}
  .title p {{ margin: 4px 0 0; color: var(--muted); font-size: 0.86rem; }}
  .verdict-box {{ background: var(--panel2); border: 1px solid var(--border); border-left: 5px solid {badge_color}; padding: 12px 18px; border-radius: 10px; max-width: 480px; }}
  .verdict-status {{ font-size: 0.78rem; font-weight: 800; letter-spacing: 0.08em; color: {badge_color}; text-transform: uppercase; }}
  .verdict-title {{ font-size: 1.05rem; font-weight: 700; margin-top: 2px; }}
  .verdict-note {{ font-size: 0.84rem; color: var(--muted); margin-top: 2px; }}
  main {{ max-width: 1220px; margin: 0 auto; padding: 24px 32px 56px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; margin-bottom: 22px; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }}
  .card h3 {{ margin: 0 0 4px; font-size: 0.74rem; text-transform: uppercase; color: var(--muted); letter-spacing: 0.06em; }}
  .card .val {{ font-size: 1.38rem; font-weight: 800; }}
  .card .sub {{ font-size: 0.78rem; color: var(--muted); margin-top: 2px; }}
  section.block {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; margin-bottom: 18px; }}
  section.block h2 {{ margin: 0 0 12px; font-size: 1.02rem; color: var(--accent); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.86rem; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.04em; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; text-transform: uppercase; }}
  .pill.PASS {{ background: rgba(16,185,129,0.16); color: var(--pass); }}
  .pill.FAIL {{ background: rgba(239,68,68,0.18); color: var(--fail); }}
  .pill.WARNING {{ background: rgba(245,158,11,0.18); color: var(--warn); }}
  .pill.NOT_RUN {{ background: rgba(100,116,139,0.2); color: #cbd5e1; }}
  .pill.UNKNOWN {{ background: rgba(168,85,247,0.2); color: #d8b4fe; }}
  .bar-wrap {{ background: #030712; border-radius: 999px; height: 10px; width: 140px; overflow: hidden; display: inline-block; vertical-align: middle; margin-right: 8px; }}
  .bar-fill {{ height: 100%; border-radius: 999px; }}
  .matrix-cell {{ text-align: center; font-weight: 700; border-radius: 6px; }}
  .matrix-flip {{ background: rgba(239,68,68,0.22); color: #fca5a5; }}
  .matrix-diag {{ background: rgba(16,185,129,0.14); color: #6ee7b7; }}
  .hint {{ display: inline-block; background: rgba(245,158,11,0.16); color: #fcd34d; padding: 2px 8px; border-radius: 6px; font-size: 0.76rem; font-weight: 600; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.82rem; color: #e2e8f0; }}
  ul.hyp {{ margin: 0; padding-left: 20px; }}
  ul.hyp li {{ margin-bottom: 6px; color: #e5e7eb; font-size: 0.9rem; }}
</style>
</head>
<body>
<header>
  <div class="title">
    <h1>{PROJECT_NAME} — Dataset Autopsy &amp; Change Manifest</h1>
    <p>Before: <code>{esc_before}</code> &rarr; After: <code>{esc_after}</code></p>
    <p>Redaction: <strong>{'ON (default)' if report.redacted else 'OFF (--no-redact)'}</strong> &middot; Alignment: <code>{html.escape(report.alignment.status)}</code> &middot; Engine: <code>{html.escape(report.backend)}</code></p>
  </div>
  <div class="verdict-box">
    <div class="verdict-status">{html.escape(report.status)}</div>
    <div class="verdict-title">{esc_title}</div>
    <div class="verdict-note">{esc_note}</div>
  </div>
</header>
<main>
  <div class="kpis" id="kpis"></div>
  <section class="block" id="sec-gates"></section>
  <section class="block" id="sec-labels"></section>
  <section class="block" id="sec-drift"></section>
  <section class="block" id="sec-missing"></section>
  <section class="block" id="sec-subgroups"></section>
  <section class="block" id="sec-diffs"></section>
  <section class="block" id="sec-hyp"></section>
</main>
<script>
const R = {data_json};
const esc = s => String(s ?? '').replace(/[&<>"']/g, m => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[m]));

const kpis = [
  ['Rows (Before / After)', `${{R.alignment.total_before}} / ${{R.alignment.total_after}}`, `${{R.alignment.removed_rows}} dropped (${{R.alignment.row_drop_pct.toFixed(2)}}%)`],
  ['Alignment Status', R.alignment.status, `${{R.alignment.reordered_rows_count}} reordered, ${{R.alignment.mutated_cells_count}} cells mutated`],
  ['Label Flips', R.label_audit.status === 'NOT_RUN' ? 'NOT_RUN' : String(R.label_audit.flip_count), R.label_audit.label_col ? `col: ${{R.label_audit.label_col}} (${{(R.label_audit.flip_rate*100).toFixed(2)}}%)` : 'No --label-col'],
  ['Max Numeric PSI', R.max_psi.toFixed(4), `Max KS D = ${{R.max_ks_d.toFixed(4)}}`],
  ['Schema SHA Match', R.before_fingerprint.schema_sha256 === R.after_fingerprint.schema_sha256 ? 'MATCH' : 'CHANGED', `raw sha match: ${{R.before_fingerprint.raw_sha256 === R.after_fingerprint.raw_sha256}}`]
];
document.getElementById('kpis').innerHTML = kpis.map(([t,v,s]) =>
  `<div class="card"><h3>${{esc(t)}}</h3><div class="val">${{esc(v)}}</div><div class="sub">${{esc(s)}}</div></div>`
).join('');

document.getElementById('sec-gates').innerHTML = `<h2>CI Gates &amp; Integrity Checks</h2>
<table><thead><tr><th>Gate</th><th>Status</th><th>Detail</th></tr></thead><tbody>
${{R.gate_checks.map(g => `<tr><td><code>${{esc(g.name)}}</code></td><td><span class="pill ${{esc(g.status)}}">${{esc(g.status)}}</span></td><td>${{esc(g.detail)}}</td></tr>`).join('')}}
</tbody></table>`;

const la = R.label_audit;
if (la.status === 'NOT_RUN' || la.status === 'UNKNOWN') {{
  document.getElementById('sec-labels').innerHTML = `<h2>Label-Flip Transition Matrix</h2><p style="color:var(--muted)">Status: <span class="pill ${{esc(la.status)}}">${{esc(la.status)}}</span></p>`;
}} else {{
  const dsts = [...new Set(Object.values(la.transition_matrix).flatMap(o => Object.keys(o)))].sort();
  const rows = Object.entries(la.transition_matrix).map(([src, mp]) =>
    `<tr><td><code>${{esc(src)}}</code></td>${{dsts.map(d => {{
      const n = mp[d] || 0;
      const cls = n === 0 ? '' : (src === d ? 'matrix-diag' : 'matrix-flip');
      return `<td class="matrix-cell ${{cls}}">${{n}}</td>`;
    }}).join('')}}</tr>`
  ).join('');
  document.getElementById('sec-labels').innerHTML = `<h2>Label-Flip Transition Matrix (<code>${{esc(la.label_col)}}</code> &mdash; ${{la.flip_count}} flips)</h2>
  <table><thead><tr><th>Before \\\\ After</th>${{dsts.map(d => `<th style="text-align:center">${{esc(d)}}</th>`).join('')}}</tr></thead><tbody>${{rows}}</tbody></table>`;
}}

const numRows = R.numeric_drifts.map(n => {{
  const pct = Math.min(100, Math.round((n.psi / 1.0) * 100));
  const col = n.psi >= 0.25 ? '#ef4444' : (n.psi >= 0.1 ? '#f59e0b' : '#10b981');
  return `<tr>
    <td><code>${{esc(n.column)}}</code></td>
    <td><div class="bar-wrap"><div class="bar-fill" style="width:${{pct}}%;background:${{col}}"></div></div><code>${{n.psi.toFixed(4)}}</code></td>
    <td><code>${{n.ks_d.toFixed(4)}}</code></td>
    <td><code>${{n.median_before}} &rarr; ${{n.median_after}}</code></td>
    <td>${{n.unit_scale_hint ? `<span class="hint">${{esc(n.unit_scale_hint)}}</span>` : '-'}}</td>
    <td><span class="pill ${{esc(n.status)}}">${{esc(n.status)}}</span></td>
  </tr>`;
}}).join('');
const catRows = R.categorical_drifts.map(c => `<tr>
  <td><code>${{esc(c.column)}}</code> (cat)</td>
  <td><code>PSI ${{c.psi.toFixed(4)}}</code></td>
  <td><code>JSD ${{c.js_divergence.toFixed(4)}}</code></td>
  <td colspan="2">${{c.top_deltas.slice(0,2).map(d => `${{esc(d.category)}}: ${{d.delta_pct > 0 ? '+' : ''}}${{d.delta_pct}}pp`).join(', ')}}</td>
  <td><span class="pill ${{esc(c.status)}}">${{esc(c.status)}}</span></td>
</tr>`).join('');
document.getElementById('sec-drift').innerHTML = `<h2>Distribution Drift Bars (PSI, Exact KS D &amp; JSD)</h2>
<table><thead><tr><th>Column</th><th>PSI</th><th>KS D / JSD</th><th>Median Shift</th><th>Forensic Hint</th><th>Status</th></tr></thead>
<tbody>${{numRows}}${{catRows}}</tbody></table>`;

const missRows = R.missingness_deltas.filter(m => m.delta_pct !== 0 || m.new_sentinels.length).map(m => `<tr>
  <td><code>${{esc(m.column)}}</code></td>
  <td>${{m.before_missing}} (${{m.before_pct.toFixed(2)}}%)</td>
  <td>${{m.after_missing}} (${{m.after_pct.toFixed(2)}}%)</td>
  <td><strong>${{m.delta_pct > 0 ? '+' : ''}}${{m.delta_pct.toFixed(2)}}pp</strong></td>
  <td>${{m.new_sentinels.map(s => `<code>${{esc(s)}}</code>`).join(' ') || '-'}}</td>
</tr>`).join('');
document.getElementById('sec-missing').innerHTML = `<h2>Missingness &amp; Sentinel Injection Deltas</h2>` +
  (missRows ? `<table><thead><tr><th>Column</th><th>Before</th><th>After</th><th>Delta</th><th>New / Increased Sentinels</th></tr></thead><tbody>${{missRows}}</tbody></table>` : '<p style="color:var(--muted)">Zero missingness or sentinel changes across shared columns.</p>');

const sub = R.subgroup_shift;
document.getElementById('sec-subgroups').innerHTML = sub.status === 'NOT_RUN'
  ? `<h2>Subgroup Representation</h2><p style="color:var(--muted)">Not evaluated (pass <code>--group-col</code> to inspect subgroup drops).</p>`
  : `<h2>Subgroup Representation (<code>${{esc(sub.group_col)}}</code>)</h2>
    <table><thead><tr><th>Group</th><th>Before</th><th>After</th><th>Dropped</th><th>Share Delta</th></tr></thead><tbody>
    ${{sub.groups.map(g => `<tr><td><code>${{esc(g.group)}}</code></td><td>${{g.before_count}} (${{g.before_pct.toFixed(1)}}%)</td><td>${{g.after_count}} (${{g.after_pct.toFixed(1)}}%)</td><td>${{g.dropped_count}}</td><td><strong>${{g.delta_pct > 0 ? '+' : ''}}${{g.delta_pct.toFixed(2)}}pp</strong></td></tr>`).join('')}}
    </tbody></table>`;

const diffs = R.alignment.sample_diffs;
document.getElementById('sec-diffs').innerHTML = `<h2>Sample Cell Diffs (${{R.redacted ? 'Redacted' : 'Unredacted'}})</h2>` +
  (diffs.length ? `<table><thead><tr><th>Key</th><th>Column</th><th>Before</th><th>After</th></tr></thead><tbody>
  ${{diffs.slice(0, 15).map(d => `<tr><td><code>${{esc(d.key)}}</code></td><td><code>${{esc(d.column)}}</code></td><td><code>${{esc(d.before)}}</code></td><td><code>${{esc(d.after)}}</code></td></tr>`).join('')}}
  </tbody></table>` : '<p style="color:var(--muted)">No cell-level mutations detected.</p>');

document.getElementById('sec-hyp').innerHTML = `<h2>Descriptive Findings &amp; Testable Hypotheses</h2>
<p style="color:var(--muted);font-size:0.84rem;margin-top:0">Findings describe empirical dataset changes and testable hypotheses. They never assert that drift caused a specific model metric shift without controlled re-evaluation.</p>
<ul class="hyp">${{R.hypotheses.map(h => `<li>${{esc(h)}}</li>`).join('')}}</ul>`;
</script>
</body>
</html>
"""


def render_fingerprint(
    fp: DatasetFingerprint,
    *,
    fmt: str = "terminal",
    verbose: bool = False,
    quiet: bool = False,
) -> str:
    if fmt == "json":
        return json.dumps(fp.to_dict(), indent=2) + "\n"
    if fmt == "markdown":
        lines = [
            f"# {PROJECT_NAME} — Dataset Fingerprint",
            "",
            f"- **Path**: `{fp.path}` (`{fp.format}`)",
            f"- **Status**: `{fp.status}`",
            f"- **Shape**: {fp.row_count} rows x {fp.column_count} columns",
            f"- **Raw SHA-256**: `{fp.raw_sha256}`",
            f"- **Schema SHA-256**: `{fp.schema_sha256}`",
        ]
        if fp.key_issues:
            lines.append("")
            lines.append("## Key Issues")
            for ki in fp.key_issues:
                lines.append(f"- `{ki.code}`: {ki.message}")
        return "\n".join(lines) + "\n"
    if quiet:
        return f"[{fp.status}] {fp.path} rows={fp.row_count} cols={fp.column_count} raw={fp.raw_sha256[:12]}\n"
    lines = [
        f"=== {PROJECT_NAME} v{VERSION} — Fingerprint ===",
        f"File:        {fp.path} ({fp.format}, backend={fp.backend})",
        f"Status:      [{fp.status}]",
        f"Shape:       {fp.row_count} rows x {fp.column_count} columns",
        f"Raw SHA256:  {fp.raw_sha256}",
        f"Schema SHA:  {fp.schema_sha256}",
        f"Columns:     {', '.join(fp.columns)}",
    ]
    if verbose:
        lines.append("Types:       " + ", ".join(f"{c}:{fp.inferred_types.get(c)}" for c in fp.columns))
    if fp.key_issues:
        lines.append("Key Issues:")
        for ki in fp.key_issues:
            lines.append(f"  - {ki.code}: {ki.message}")
    return "\n".join(lines) + "\n"


def render_manifest_verify(res: dict[str, Any], *, fmt: str = "terminal", quiet: bool = False) -> str:
    if fmt == "json":
        return json.dumps(res, indent=2) + "\n"
    if fmt == "markdown":
        lines = [
            f"# {PROJECT_NAME} — Manifest Verification",
            "",
            f"- **Status**: `{res['status']}`",
            f"- **Note**: *{res['note']}*",
            f"- **Dataset**: `{res['dataset']}`",
            f"- **Manifest**: `{res['manifest']}`",
            "",
            "| Check | Status | Expected | Observed |",
            "| --- | --- | --- | --- |",
        ]
        for c in res["checks"]:
            lines.append(f"| `{c['check']}` | `{c['status']}` | `{c['expected']}` | `{c['observed']}` |")
        return "\n".join(lines) + "\n"
    if quiet:
        return f"[{res['status']}] {res['dataset']} vs {res['manifest']}\n"
    lines = [
        f"=== {PROJECT_NAME} v{VERSION} — Manifest Verification ===",
        f"Status:   [{res['status']}] {res['note']}",
        f"Dataset:  {res['dataset']}",
        f"Manifest: {res['manifest']}",
    ]
    for c in res["checks"]:
        lines.append(f"  [{c['status']}] {c['check']}: expected={c['expected']} observed={c['observed']}")
    return "\n".join(lines) + "\n"
