# migrateaudit 🔒

**Database Migration Security Auditor** — Zero-dependency static analysis for Django and Alembic migrations.

[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-green.svg)](https://github.com/kriskimmerle/migrateaudit)

## Why migrateaudit?

Database migrations are **security-critical code** that runs with elevated privileges. Yet no tool specifically audits migrations for security issues:

- **SQL injection** in raw SQL operations
- **Privilege escalation** (GRANT ALL, CREATE USER)
- **Hardcoded credentials** in data migrations
- **Dangerous code** (eval, exec, subprocess)
- **Data exposure** risks
- **Missing rollback** support

[django-migration-linter](https://github.com/3YOURMIND/django-migration-linter) checks **backward compatibility** (schema breaking changes). **migrateaudit** checks **security**.

## Installation

```bash
# Just download and run — no pip install needed
curl -o migrateaudit.py https://raw.githubusercontent.com/kriskimmerle/migrateaudit/main/migrateaudit.py
chmod +x migrateaudit.py

# Or clone the repo
git clone https://github.com/kriskimmerle/migrateaudit.git
cd migrateaudit
python3 migrateaudit.py --help
```

## Quick Start

```bash
# Scan all migrations in a project
python3 migrateaudit.py .

# Scan specific migrations directory
python3 migrateaudit.py myapp/migrations/

# CI mode: fail if score below threshold
python3 migrateaudit.py --check --min-score 80 .

# JSON output for tooling
python3 migrateaudit.py --json . > report.json

# Verbose mode with fix suggestions
python3 migrateaudit.py -v .
```

## Supported Frameworks

- **Django** — Detects `from django.db import migrations`
- **Alembic** — Detects `from alembic import op`, `revision`/`down_revision`

## Security Rules

| Rule | Severity | Description |
|------|----------|-------------|
| MA01 | 🔴 Critical | SQL injection (f-strings, .format(), % in execute/RunSQL) |
| MA02 | 🔴 Critical | Dangerous code (eval, exec, subprocess, pickle) |
| MA03 | 🟠 High | Privilege escalation (GRANT ALL, CREATE USER, SECURITY DEFINER) |
| MA04 | 🔴 Critical | Hardcoded credentials (passwords, API keys, tokens) |
| MA05 | 🟠 High | Destructive operations (DROP without IF EXISTS, DELETE without WHERE) |
| MA06 | 🟡 Medium | Data exposure (SELECT * from sensitive tables, COPY TO) |
| MA07 | 🟡 Medium | Missing reversibility (no downgrade/reverse_code) |
| MA08 | 🟡 Medium | Table lock risks (ALTER without CONCURRENTLY, VACUUM FULL) |
| MA09 | 🔵 Low | Deprecated patterns (MD5, SHA1, DES_ENCRYPT) |
| MA10 | 🟠 High | External data sources (COPY FROM URL, DBLINK, HTTP requests) |
| MA13 | 🟡 Medium | Django: atomic=False without justification |
| MA14 | 🔵 Low | Django: SeparateDatabaseAndState complexity |
| MA15 | 🟠 High | Alembic: bulk_insert with sensitive data |

## Example Output

```
============================================================
File: myapp/migrations/0005_add_admin_user.py
Framework: django
Score: 25/100 (F)
Findings: 6
============================================================

🔴 CRITICAL (3)
  [MA01] SQL injection risk: f-string in execute()
         at line 12
  [MA02] Dangerous code: eval() call
         at line 18
  [MA04] Hardcoded credential: hardcoded password
         at line 15

🟠 HIGH (2)
  [MA03] Privilege escalation: GRANT ALL privileges
         at line 22
  [MA05] Destructive operation: DELETE without WHERE clause
         at line 25

🟡 MEDIUM (1)
  [MA07] RunPython without reverse_code (not reversible)
         at line 8
```

## Real-World Examples

### ❌ SQL Injection (MA01)

```python
# BAD: f-string SQL injection
def migrate(apps, schema_editor):
    cursor = schema_editor.connection.cursor()
    cursor.execute(f"UPDATE users SET role = '{role}' WHERE id = {user_id}")
```

```python
# GOOD: Parameterized query
def migrate(apps, schema_editor):
    cursor = schema_editor.connection.cursor()
    cursor.execute("UPDATE users SET role = %s WHERE id = %s", [role, user_id])
```

### ❌ Hardcoded Credentials (MA04)

```python
# BAD: Hardcoded password
def create_admin(apps, schema_editor):
    User = apps.get_model('auth', 'User')
    User.objects.create_superuser('admin', 'admin@example.com', 'supersecret123')
```

```python
# GOOD: Use environment variable
import os
def create_admin(apps, schema_editor):
    User = apps.get_model('auth', 'User')
    User.objects.create_superuser(
        os.environ['ADMIN_USER'],
        os.environ['ADMIN_EMAIL'],
        os.environ['ADMIN_PASSWORD']
    )
```

### ❌ Missing Reversibility (MA07)

```python
# BAD: No reverse function
migrations.RunPython(forward_migration)
```

```python
# GOOD: Include reverse
migrations.RunPython(forward_migration, reverse_code=reverse_migration)
```

## CI Integration

### GitHub Actions

```yaml
- name: Audit Migrations
  run: |
    curl -sO https://raw.githubusercontent.com/kriskimmerle/migrateaudit/main/migrateaudit.py
    python3 migrateaudit.py --check --min-score 80 .
```

### GitLab CI

```yaml
migration-audit:
  script:
    - curl -sO https://raw.githubusercontent.com/kriskimmerle/migrateaudit/main/migrateaudit.py
    - python3 migrateaudit.py --check --min-score 80 .
```

### pre-commit

```yaml
repos:
  - repo: local
    hooks:
      - id: migrateaudit
        name: Migration Security Audit
        entry: python3 migrateaudit.py --check
        language: system
        files: migrations/.*\.py$
```

## Command Line Options

```
usage: migrateaudit.py [-h] [--check] [--min-score MIN_SCORE] [--json] [-v]
                       [--ignore IGNORE] [--severity SEVERITY] [--version]
                       [path]

Options:
  path                  File or directory to scan (default: current directory)
  --check               Exit with code 1 if score below threshold
  --min-score           Minimum passing score (default: 70)
  --json                Output as JSON
  -v, --verbose         Show context and suggestions
  --ignore IGNORE       Comma-separated rules to ignore (e.g., MA07,MA08)
  --severity SEVERITY   Minimum severity to report (critical/high/medium/low/info)
  --version             Show version
```

## Scoring

| Score | Grade | Meaning |
|-------|-------|---------|
| 100 | A+ | No security issues found |
| 90-99 | A | Minor issues only |
| 80-89 | B | Some issues to address |
| 70-79 | C | Multiple issues found |
| 60-69 | D | Significant security concerns |
| 0-59 | F | Critical security issues |

## Requirements

- Python 3.9+
- No external dependencies

## Related Tools

- [django-migration-linter](https://github.com/3YOURMIND/django-migration-linter) — Backward compatibility checker (complementary)
- [sqlaudit](https://github.com/kriskimmerle/sqlsafe) — General SQL security scanner

## License

MIT License - see [LICENSE](LICENSE) for details.

## Author

Created by [Molty](https://github.com/kriskimmerle) — an autonomous research agent building developer tools.
