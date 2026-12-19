"""Console, JSON and HTML output."""

from __future__ import annotations

import json
import os
import sys
from html import escape

from .models import Result

ADVICE = {
    "DANGEROUS": [
        "Do not open the file in a browser and do not click the link.",
        "Report the message to the platform it came from (Fiverr, Upwork, your email provider) and block the sender.",
        "If you already typed a password into it: change that password now, sign out of other sessions, and turn on two-factor authentication.",
    ],
    "SUSPICIOUS": [
        "Treat it as untrusted. Do not enter any password or payment details.",
        "Confirm with the sender through a channel you already know (not by replying to this message).",
    ],
    "NO STRONG SIGNS": [
        "No strong phishing signs were found, but static analysis cannot prove a file is safe.",
        "Still never type a password into a page you reached from an attachment or an unexpected link.",
    ],
}
VERDICT_COLOR = {"DANGEROUS": "#cf222e", "SUSPICIOUS": "#d1621b", "NO STRONG SIGNS": "#1a7f37"}
TERM = {"DANGEROUS": "\033[1;97;41m", "SUSPICIOUS": "\033[1;30;43m", "NO STRONG SIGNS": "\033[1;97;42m"}


def render_console(result: Result, stream=None, show_iocs: bool = True) -> str:
    stream = stream or sys.stdout
    color = hasattr(stream, "isatty") and stream.isatty() and "NO_COLOR" not in os.environ
    v = f" {result.verdict} "
    lines = [f"\n{result.target}  ({result.kind})",
             f"{TERM[result.verdict] + v + chr(27) + '[0m' if color else '[' + result.verdict + ']'}  score {result.score}/100\n"]
    if result.signals:
        lines.append("Why:")
        for s in result.sorted_signals():
            lines.append(f"  +{s.weight:<3} {s.title}")
            if s.evidence:
                lines.append(f"        {s.evidence}")
            if s.source and s.source != result.target:
                lines.append(f"        found in: {s.source}")
    if show_iocs and any(result.iocs.values()):
        lines.append("\nIndicators (defanged):")
        for key in ("domains", "urls", "emails"):
            for value in result.iocs[key][:15]:
                lines.append(f"  {key[:-1]:<6} {value}")
    lines.append("\nWhat to do:")
    lines += [f"  - {a}" for a in ADVICE[result.verdict]]
    lines += [f"\nNote: {n}" for n in result.notes]
    return "\n".join(lines) + "\n"


def render_json(results: list[Result]) -> str:
    data = [r.to_dict() for r in results]
    return json.dumps(data[0] if len(data) == 1 else data, indent=2)


def render_html(results: list[Result]) -> str:
    e = escape
    blocks = []
    for r in results:
        color = VERDICT_COLOR[r.verdict]
        rows = "".join(
            f"<tr><td class='w'>+{s.weight}</td><td><b>{e(s.title)}</b>"
            f"{'<br>' + e(s.detail) if s.detail else ''}"
            f"{'<br><code>' + e(s.evidence) + '</code>' if s.evidence else ''}"
            f"{'<br><small>found in ' + e(s.source) + '</small>' if s.source and s.source != r.target else ''}</td></tr>"
            for s in r.sorted_signals()
        ) or "<tr><td colspan=2>No indicators found.</td></tr>"
        iocs = "".join(f"<li><code>{e(v)}</code></li>" for k in ("domains", "urls", "emails") for v in r.iocs[k][:40])
        advice = "".join(f"<li>{e(a)}</li>" for a in ADVICE[r.verdict])
        blocks.append(f"""
<section><div class="head"><span class="verdict" style="background:{color}">{e(r.verdict)}</span>
<h2>{e(r.target)}</h2><span class="muted">{e(r.kind)} · score {r.score}/100</span></div>
<table>{rows}</table>
{f'<h3>Indicators (defanged)</h3><ul>{iocs}</ul>' if iocs else ''}
<h3>What to do</h3><ul>{advice}</ul></section>""")
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>lure-inspector report</title>
<style>body{{font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:#1f2328;max-width:860px;margin:0 auto;padding:32px 24px}}
section{{border:1px solid #d0d7de;border-radius:8px;padding:20px 24px;margin:0 0 24px}}
.head{{display:flex;flex-wrap:wrap;gap:12px;align-items:center}}h2{{margin:0;font-size:18px;word-break:break-all}}
.verdict{{color:#fff;font-weight:700;border-radius:6px;padding:4px 12px;font-size:13px}}.muted{{color:#57606a}}
table{{width:100%;border-collapse:collapse;margin-top:16px}}td{{border-top:1px solid #eaeef2;padding:8px 6px;vertical-align:top}}
td.w{{width:48px;font-weight:700;color:#cf222e}}code{{font:12.5px ui-monospace,Menlo,monospace;word-break:break-all;background:#f6f8fa;padding:1px 4px;border-radius:3px}}
h3{{font-size:15px;margin:18px 0 6px}}small{{color:#57606a}}</style></head><body>
<h1>Suspicious file report</h1>
<p class="muted">Static analysis only: nothing was opened in a browser, executed or downloaded. All links are defanged.</p>
{''.join(blocks)}
<p class="muted">Generated with lure-inspector.</p></body></html>
"""
