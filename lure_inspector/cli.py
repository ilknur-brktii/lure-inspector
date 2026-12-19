"""Command-line entry point."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from . import __version__
from .analyzer import analyze_file, analyze_url
from .models import Result
from .report import render_console, render_html, render_json

EXIT = {"NO STRONG SIGNS": 0, "SUSPICIOUS": 1, "DANGEROUS": 2}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="lure-inspector",
        description="Check a suspicious HTML/SVG attachment, saved email (.eml) or link for phishing "
                    "without opening it. Nothing is executed, rendered or downloaded.",
    )
    p.add_argument("targets", nargs="+", help="files, folders, or URLs (URLs are judged by their address only)")
    p.add_argument("--json", metavar="FILE", help="write results as JSON ('-' for stdout)")
    p.add_argument("--html", metavar="FILE", help="write a shareable HTML report")
    p.add_argument("--no-iocs", action="store_true", help="hide the list of extracted links and domains")
    p.add_argument("--quiet", "-q", action="store_true", help="print nothing; use the exit code")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _expand(targets: list[str]) -> list[str]:
    out = []
    for t in targets:
        path = Path(t)
        if path.is_dir():
            out += [str(f) for f in sorted(path.rglob("*")) if f.is_file()
                    and f.suffix.lower() in (".html", ".htm", ".shtml", ".svg", ".eml", ".xhtml", ".mht", ".mhtml", ".hta")]
        else:
            out.append(t)
    return out


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")  # Windows consoles can't print every character
    results: list[Result] = []
    for target in _expand(args.targets):
        if re.match(r"(?i)^(https?|hxxps?)://", target) and not Path(target).exists():
            results.append(analyze_url(target))
            continue
        try:
            results.append(analyze_file(target))
        except OSError as exc:
            print(f"lure-inspector: cannot read {target}: {exc.strerror or exc}", file=sys.stderr)
            return 3
    if not results:
        print("lure-inspector: nothing to analyse", file=sys.stderr)
        return 3

    if not args.quiet and args.json != "-":
        for r in results:
            sys.stdout.write(render_console(r, show_iocs=not args.no_iocs))
    if args.json == "-":
        print(render_json(results))
    elif args.json:
        Path(args.json).write_text(render_json(results), encoding="utf-8")
    if args.html:
        Path(args.html).write_text(render_html(results), encoding="utf-8")
    return max(EXIT[r.verdict] for r in results)


if __name__ == "__main__":
    raise SystemExit(main())
