"""Command-line interface for the secret leak scanner."""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path

from .scanner import load_allowlist, scan_path

SEVERITY_ICON = {"high": "[HIGH]  ", "medium": "[MEDIUM]", "low": "[LOW]   "}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secret-leak-scanner",
        description=(
            "Scan your own code for leaked API keys, tokens and passwords "
            "before you commit or publish it. Findings are always redacted."
        ),
    )
    parser.add_argument("path", nargs="?", default=".", help="File or directory to scan (default: .)")
    parser.add_argument("--json", action="store_true", help="Output findings as JSON")
    parser.add_argument("--csv", action="store_true", help="Output findings as CSV")
    parser.add_argument(
        "--entropy",
        action="store_true",
        help="Also flag high-entropy quoted strings (more false positives)",
    )
    parser.add_argument(
        "--min-severity",
        choices=["low", "medium", "high"],
        default="low",
        help="Only report findings at or above this severity",
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        default=None,
        help="File with allowlisted fingerprints (one per line, # for comments)",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with code 1 if anything is found (useful in CI / pre-commit)",
    )
    return parser


def format_text(findings, files_scanned: int) -> str:
    if not findings:
        return f"No leaked secrets found. Scanned {files_scanned} file(s)."
    lines = [f"Found {len(findings)} potential secret(s) in {files_scanned} scanned file(s):", ""]
    for f in findings:
        lines.append(
            f"{SEVERITY_ICON[f.severity]} {f.path}:{f.line}  {f.description}  "
            f"[{f.rule_id}]  {f.redacted}  fingerprint={f.fingerprint}"
        )
    lines += [
        "",
        "Next steps: rotate/revoke each real credential first (deleting the line",
        "is not enough once it has been committed), move secrets to environment",
        "variables or a secret manager, and purge them from git history.",
    ]
    return "\n".join(lines)


def format_csv(findings) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["severity", "path", "line", "rule_id", "description", "redacted", "fingerprint"])
    for f in findings:
        writer.writerow([f.severity, f.path, f.line, f.rule_id, f.description, f.redacted, f.fingerprint])
    return buffer.getvalue().rstrip("\n")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    root = Path(args.path)
    if not root.exists():
        print(f"error: path does not exist: {root}", file=sys.stderr)
        return 2

    allowlist = load_allowlist(args.allowlist)
    findings, files_scanned = scan_path(
        root,
        entropy=args.entropy,
        allowlist=allowlist,
        min_severity=args.min_severity,
    )

    if args.json:
        print(json.dumps(
            {"files_scanned": files_scanned, "findings": [f.to_dict() for f in findings]},
            indent=2,
        ))
    elif args.csv:
        print(format_csv(findings))
    else:
        print(format_text(findings, files_scanned))

    if findings and args.fail_on_findings:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
