# 🔎 Secret Leak Scanner

A defensive, beginner-friendly Python tool that scans **your own code** for
leaked credentials — API keys, tokens, private keys and hard-coded passwords —
before you commit or publish it.

One leaked API key in a public repository can be found by automated bots
within minutes and abused for spam, crypto mining or data theft. This scanner
catches the most common leaks locally, and its reports are **always redacted**,
so a report itself never becomes a second leak.

## What it detects

| Rule | Severity | Example pattern |
|---|---|---|
| AWS access key ID | High | `AKIA…` / `ASIA…` |
| GitHub tokens (classic + fine-grained) | High | `ghp_…`, `github_pat_…` |
| Google API key | High | `AIza…` |
| Slack token | High | `xoxb-…` |
| Stripe live secret key | High | `sk_live_…` |
| Private key block | High | `-----BEGIN … PRIVATE KEY-----` |
| Password inside a database URL | High | `postgres://user:****@host/db` |
| JSON Web Token (JWT) | Medium | `eyJ….….…` |
| Hard-coded Bearer token | Medium | `Authorization: Bearer …` |
| Hard-coded password / secret assignment | Medium | `password = "…"` |
| High-entropy quoted string (optional) | Low | random-looking 20+ char strings |

Placeholders such as `your-api-key-here`, `changeme` and environment lookups
like `os.environ.get("API_KEY")` are ignored to keep false positives low.
Hidden files such as `.env` **are** scanned (that is where leaks hide), while
`.git/`, `node_modules/`, virtualenvs and binary files are skipped.

## Why this matters for cybersecurity

- **Credential leakage is a top real-world breach cause.** Keys committed to
  GitHub are scraped by bots almost immediately; deleting the line afterwards
  does not remove it from git history.
- **Defence in depth:** run the scanner before every push, or in CI with
  `--fail-on-findings`, so a leak is blocked before it ever becomes public.
- **Safe reporting:** findings show only a redacted preview
  (`ghp_...AB (40 chars)`) plus a SHA-256 fingerprint — enough to identify and
  allowlist a finding, never enough to use the credential.

## Setup

Pure Python 3.10+ standard library — nothing to install.

```bash
git clone https://github.com/qamariqbalchalti/secret-leak-scanner.git
cd secret-leak-scanner
```

## Usage

```bash
# Scan the current directory
python -m secret_scanner .

# Try it on the bundled demo file (all credentials in it are invented)
python -m secret_scanner examples/

# Scan one file, JSON output for tooling
python -m secret_scanner app.py --json

# CSV report, only high-severity findings
python -m secret_scanner . --csv --min-severity high

# Also flag high-entropy quoted strings (more false positives)
python -m secret_scanner . --entropy

# CI / pre-commit gate: exit code 1 if anything is found
python -m secret_scanner . --fail-on-findings
```

Example output:

```text
Found 3 potential secret(s) in 1 scanned file(s):

[HIGH]   vulnerable_app.py:9   AWS access key ID  [aws-access-key-id]  AKIA...LE (20 chars)  fingerprint=…
[MEDIUM] vulnerable_app.py:12  Hard-coded password / secret / API key assignment  [generic-secret-assignment]  Demo...26 (16 chars)  fingerprint=…
[HIGH]   vulnerable_app.py:15  Password embedded in a database / service URL  [database-url-password]  Demo...23 (13 chars)  fingerprint=…
```

### Allowlisting a known-safe finding

If a finding is a deliberate demo value, copy its fingerprint into a file
(one per line, `#` for comments) and pass it with `--allowlist`:

```bash
python -m secret_scanner . --allowlist .secrets-allowlist
```

## If the scanner finds a real secret

1. **Rotate/revoke the credential first** — assume it is compromised.
2. Move the new secret to an environment variable or a secret manager.
3. Purge the old value from git history (e.g. `git filter-repo`) and
   force-push, knowing anyone may already have cloned it.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Ethical use

This is a defensive tool for scanning **your own** code and repositories you
are authorised to audit. Do not use it to hunt for other people's credentials.
If you accidentally find someone else's leaked secret, do not use it — notify
the owner or the provider so it can be revoked.

## License

MIT — see [LICENSE](LICENSE).

Built by [Qamar Iqbal](https://github.com/qamariqbalchalti) while studying
Cyber Security at COMSATS University Islamabad.
