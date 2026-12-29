"""DEMO FILE — every credential below is invented for demonstration.

Run:  python -m secret_scanner examples/
to see the scanner flag each line (with the values redacted in its report).
Never put real credentials in source code like this.
"""

# AWS documentation example key (not a real account).
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"

# Hard-coded password assignment.
DB_PASSWORD = "DemoPassw0rd!2026"

# Password embedded in a database URL.
DATABASE_URL = "postgres://app_user:DemoDbPass123@db.internal:5432/app"

# The safe way: read from the environment instead of hard-coding.
import os

SAFE_API_KEY = os.environ.get("API_KEY", "")
