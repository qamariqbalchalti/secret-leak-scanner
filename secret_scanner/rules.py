"""Detection rules for leaked secrets.

Each rule is a compiled regular expression plus metadata. Rules are kept
deliberately specific (provider token formats first, generic assignments
second) so the scanner stays useful instead of noisy.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    severity: str  # "high" | "medium" | "low"
    pattern: re.Pattern[str]
    # Which capture group holds the secret itself (0 = whole match).
    secret_group: int = 0


RULES: list[Rule] = [
    Rule(
        "aws-access-key-id",
        "AWS access key ID",
        "high",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    Rule(
        "github-token",
        "GitHub personal access / OAuth token",
        "high",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b"),
    ),
    Rule(
        "github-fine-grained-pat",
        "GitHub fine-grained personal access token",
        "high",
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b"),
    ),
    Rule(
        "google-api-key",
        "Google API key",
        "high",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ),
    Rule(
        "slack-token",
        "Slack token",
        "high",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    Rule(
        "stripe-live-key",
        "Stripe live secret key",
        "high",
        re.compile(r"\b[rs]k_live_[0-9a-zA-Z]{16,}\b"),
    ),
    Rule(
        "private-key-block",
        "Private key block (PEM header)",
        "high",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    Rule(
        "jwt",
        "JSON Web Token (JWT)",
        "medium",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    Rule(
        "bearer-token",
        "Hard-coded Bearer authorization token",
        "medium",
        re.compile(r"(?i)\bBearer\s+([A-Za-z0-9\-._~+/]{20,}={0,2})"),
        secret_group=1,
    ),
    Rule(
        "generic-secret-assignment",
        "Hard-coded password / secret / API key assignment",
        "medium",
        re.compile(
            r"(?i)\b[A-Za-z0-9_]*(?:password|passwd|pwd|secret|api[_-]?key|"
            r"access[_-]?token|auth[_-]?token|client[_-]?secret)[A-Za-z0-9_]*"
            r"\s*[:=]\s*"
            r"[\"']([^\"'\s]{8,})[\"']"
        ),
        secret_group=1,
    ),
    Rule(
        "database-url-password",
        "Password embedded in a database / service URL",
        "high",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://"
            r"[^:/@\s]+:([^@/\s]{4,})@"
        ),
        secret_group=1,
    ),
]

# Values that look like assignments but are clearly not real secrets.
PLACEHOLDER_MARKERS = (
    "example",
    "placeholder",
    "your-",
    "your_",
    "changeme",
    "change-me",
    "xxxx",
    "****",
    "<",
    "${",
    "{{",
    "os.environ",
    "getenv",
    "process.env",
    "none",
    "null",
    "todo",
    "redacted",
    "dummy",
    "sample",
    "test-password",
    "fake",
)


def looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in PLACEHOLDER_MARKERS)
