import json
import tempfile
import unittest
from pathlib import Path

from secret_scanner.cli import main
from secret_scanner.scanner import redact, scan_path, scan_text, shannon_entropy

# Provider-shaped tokens are assembled at runtime so this test file itself
# never contains a literal credential-shaped string.
GH_TOKEN = "ghp_" + "A" * 36
STRIPE_KEY = "sk_" + "live_" + "B" * 24
GOOGLE_KEY = "AIza" + "C" * 35
SLACK_TOKEN = "xoxb-" + "1234567890-abcdefghij"
JWT = "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12


def rule_ids(text, **kwargs):
    return {f.rule_id for f in scan_text(text, "app.py", **kwargs)}


class RuleTests(unittest.TestCase):
    def test_aws_access_key(self):
        self.assertIn("aws-access-key-id", rule_ids('KEY = "AKIAIOSFODNN7EXAMPLE"'))

    def test_github_token(self):
        self.assertIn("github-token", rule_ids(f'TOKEN = "{GH_TOKEN}"'))

    def test_google_api_key(self):
        self.assertIn("google-api-key", rule_ids(f'KEY = "{GOOGLE_KEY}"'))

    def test_slack_and_stripe(self):
        self.assertIn("slack-token", rule_ids(f'"{SLACK_TOKEN}"'))
        self.assertIn("stripe-live-key", rule_ids(f'"{STRIPE_KEY}"'))

    def test_private_key_header(self):
        self.assertIn("private-key-block", rule_ids("-----BEGIN RSA PRIVATE KEY-----"))

    def test_jwt(self):
        self.assertIn("jwt", rule_ids(f'auth = "{JWT}"'))

    def test_generic_password_assignment(self):
        self.assertIn("generic-secret-assignment", rule_ids('password = "DemoPassw0rd!2026"'))

    def test_database_url_password(self):
        text = 'DATABASE_URL = "postgres://user:DemoDbPass123@host:5432/db"'
        self.assertIn("database-url-password", rule_ids(text))

    def test_placeholder_is_ignored(self):
        self.assertEqual(rule_ids('api_key = "your-api-key-here"'), set())
        self.assertEqual(rule_ids('password = "changeme123"'), set())

    def test_environment_lookup_is_not_flagged(self):
        self.assertEqual(rule_ids('api_key = os.environ.get("API_KEY")'), set())

    def test_clean_code_has_no_findings(self):
        self.assertEqual(rule_ids("def add(a, b):\n    return a + b\n"), set())


class RedactionTests(unittest.TestCase):
    def test_long_secret_is_redacted(self):
        preview = redact(GH_TOKEN)
        self.assertNotIn(GH_TOKEN, preview)
        self.assertTrue(preview.startswith("ghp_"))

    def test_short_secret_fully_hidden(self):
        self.assertEqual(redact("short"), "********")

    def test_finding_never_contains_raw_secret(self):
        findings = scan_text(f'TOKEN = "{GH_TOKEN}"', "app.py")
        self.assertTrue(findings)
        for finding in findings:
            self.assertNotIn(GH_TOKEN, json.dumps(finding.to_dict()))


class EntropyTests(unittest.TestCase):
    def test_random_string_has_high_entropy(self):
        self.assertGreater(shannon_entropy("aB3$xY9!qW7#zK2@pL5&"), 3.5)

    def test_repeated_string_has_low_entropy(self):
        self.assertLess(shannon_entropy("aaaaaaaaaaaaaaaaaaaa"), 1.0)

    def test_entropy_mode_flags_random_quoted_string(self):
        text = 'value = "aB3xY9qW7zK2pL5mN8vR4tQ6"'
        self.assertIn("high-entropy-string", rule_ids(text, entropy=True))
        self.assertNotIn("high-entropy-string", rule_ids(text))


class ScanPathTests(unittest.TestCase):
    def test_scans_env_file_but_skips_git_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text('password = "DemoPassw0rd!2026"\n')
            git_dir = root / ".git"
            git_dir.mkdir()
            (git_dir / "config").write_text(f'token = "{GH_TOKEN}"\n')
            findings, scanned = scan_path(root)
            self.assertEqual(scanned, 1)
            self.assertEqual({f.path for f in findings}, {".env"})

    def test_allowlist_suppresses_finding_by_fingerprint(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text('password = "DemoPassw0rd!2026"\n')
            findings, _ = scan_path(root)
            self.assertEqual(len(findings), 1)
            allowed, _ = scan_path(root, allowlist={findings[0].fingerprint})
            self.assertEqual(allowed, [])

    def test_min_severity_filters_medium(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text('password = "DemoPassw0rd!2026"\n')
            findings, _ = scan_path(root, min_severity="high")
            self.assertEqual(findings, [])


class CliTests(unittest.TestCase):
    def test_fail_on_findings_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "app.py"
            target.write_text('password = "DemoPassw0rd!2026"\n')
            self.assertEqual(main([str(target), "--fail-on-findings"]), 1)
            self.assertEqual(main([str(target)]), 0)

    def test_missing_path_exit_code(self):
        self.assertEqual(main(["/nonexistent/path/xyz"]), 2)


if __name__ == "__main__":
    unittest.main()
