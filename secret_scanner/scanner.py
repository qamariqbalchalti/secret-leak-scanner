"""Core scanning engine: walk files, apply rules, redact every finding.

Security note: a finding never stores the raw secret. Only a redacted
preview (first 4 / last 2 characters) and a short SHA-256 fingerprint are
kept, so reports are safe to share, commit, or paste into an issue.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

from .rules import RULES, Rule, looks_like_placeholder

SKIP_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv",
    ".tox", ".mypy_cache", ".pytest_cache", "dist", "build", ".idea",
}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".pdf", ".zip", ".gz",
    ".tar", ".xz", ".7z", ".exe", ".dll", ".so", ".dylib", ".class", ".jar",
    ".mp3", ".mp4", ".mov", ".woff", ".woff2", ".ttf", ".otf", ".pyc",
}

MAX_FILE_BYTES = 1_000_000

# Quoted strings that might be high-entropy secrets even without a known
# provider format (used only when --entropy is enabled).
QUOTED_STRING = re.compile(r"[\"']([A-Za-z0-9+/=_-]{20,})[\"']")

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}


@dataclass
class Finding:
    rule_id: str
    description: str
    severity: str
    path: str
    line: int
    redacted: str
    fingerprint: str

    def to_dict(self) -> dict:
        return asdict(self)


def redact(secret: str) -> str:
    """Return a preview that identifies a secret without revealing it."""
    if len(secret) <= 8:
        return "********"
    return f"{secret[:4]}...{secret[-2:]} ({len(secret)} chars)"


def fingerprint(rule_id: str, path: str, secret: str) -> str:
    digest = hashlib.sha256(f"{rule_id}:{path}:{secret}".encode()).hexdigest()
    return digest[:12]


def shannon_entropy(text: str) -> float:
    """Shannon entropy in bits per character (higher = more random-looking)."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_probably_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def iter_files(root: Path):
    """Yield scannable files under root (or root itself if it is a file).

    Hidden files such as ``.env`` ARE scanned — that is exactly where leaked
    secrets hide — but VCS internals and dependency folders are skipped.
    """
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() not in BINARY_EXTENSIONS:
            yield path


def scan_text(text: str, display_path: str, *, entropy: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[int, str]] = set()  # (line, secret) de-duplication

    for line_number, line in enumerate(text.splitlines(), start=1):
        for rule in RULES:
            for match in rule.pattern.finditer(line):
                secret = match.group(rule.secret_group)
                if not secret:
                    continue
                # Provider formats are flagged even if they contain the word
                # "example" (e.g. AWS documentation keys); only the generic
                # assignment-style rules get placeholder filtering.
                if rule.secret_group and looks_like_placeholder(secret):
                    continue
                if (line_number, secret) in seen:
                    continue
                seen.add((line_number, secret))
                findings.append(_make_finding(rule, display_path, line_number, secret))

        if entropy:
            for match in QUOTED_STRING.finditer(line):
                candidate = match.group(1)
                if (line_number, candidate) in seen:
                    continue
                if shannon_entropy(candidate) >= 4.5 and not looks_like_placeholder(candidate):
                    seen.add((line_number, candidate))
                    findings.append(
                        Finding(
                            rule_id="high-entropy-string",
                            description="High-entropy quoted string (possible secret)",
                            severity="low",
                            path=display_path,
                            line=line_number,
                            redacted=redact(candidate),
                            fingerprint=fingerprint(
                                "high-entropy-string", display_path, candidate
                            ),
                        )
                    )
    return findings


def _make_finding(rule: Rule, path: str, line: int, secret: str) -> Finding:
    return Finding(
        rule_id=rule.id,
        description=rule.description,
        severity=rule.severity,
        path=path,
        line=line,
        redacted=redact(secret),
        fingerprint=fingerprint(rule.id, path, secret),
    )


def load_allowlist(path: Path | None) -> set[str]:
    """Load allowlisted fingerprints / substrings, one per line (# = comment)."""
    if path is None:
        return set()
    entries: set[str] = set()
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            entries.add(line)
    return entries


def scan_path(
    root: Path,
    *,
    entropy: bool = False,
    allowlist: set[str] | None = None,
    min_severity: str = "low",
) -> tuple[list[Finding], int]:
    """Scan a file or directory. Returns (findings, files_scanned)."""
    allowlist = allowlist or set()
    findings: list[Finding] = []
    files_scanned = 0
    base = root if root.is_dir() else root.parent

    for file_path in iter_files(root):
        try:
            if file_path.stat().st_size > MAX_FILE_BYTES:
                continue
            data = file_path.read_bytes()
        except OSError:
            continue
        if _is_probably_binary(data):
            continue
        files_scanned += 1
        try:
            display = str(file_path.relative_to(base))
        except ValueError:
            display = str(file_path)
        text = data.decode("utf-8", errors="ignore")
        for finding in scan_text(text, display, entropy=entropy):
            if SEVERITY_ORDER[finding.severity] < SEVERITY_ORDER[min_severity]:
                continue
            if finding.fingerprint in allowlist:
                continue
            if any(entry in finding.path for entry in allowlist if "/" in entry):
                continue
            findings.append(finding)

    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.path, f.line))
    return findings, files_scanned
