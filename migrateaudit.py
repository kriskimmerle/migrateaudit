#!/usr/bin/env python3
"""
migrateaudit - Database Migration Security Auditor

Zero-dependency static analysis for Django and Alembic migration files.
Detects SQL injection, privilege grants, credential exposure, and other security issues.

Usage:
    migrateaudit [OPTIONS] [PATH]
    migrateaudit migrations/
    migrateaudit --check --min-score 80 .

Author: Molty (github.com/kriskimmerle)
License: MIT
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


__version__ = "0.1.0"


class Severity(Enum):
    """Finding severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    def score_penalty(self) -> int:
        """Return score penalty for this severity."""
        return {
            Severity.CRITICAL: 20,
            Severity.HIGH: 10,
            Severity.MEDIUM: 5,
            Severity.LOW: 2,
            Severity.INFO: 0,
        }[self]


class MigrationType(Enum):
    """Migration framework type."""
    DJANGO = "django"
    ALEMBIC = "alembic"
    UNKNOWN = "unknown"


@dataclass
class Finding:
    """A security finding in a migration file."""
    rule_id: str
    severity: Severity
    message: str
    file: str
    line: int | None = None
    context: str | None = None
    suggestion: str | None = None


@dataclass
class ScanResult:
    """Result of scanning a migration file."""
    file: str
    migration_type: MigrationType
    findings: list[Finding] = field(default_factory=list)
    score: int = 100
    grade: str = "A+"

    def add_finding(self, finding: Finding) -> None:
        """Add a finding and update score."""
        self.findings.append(finding)
        self.score = max(0, self.score - finding.severity.score_penalty())
        self._update_grade()

    def _update_grade(self) -> None:
        """Update grade based on score."""
        if self.score >= 100:
            self.grade = "A+"
        elif self.score >= 90:
            self.grade = "A"
        elif self.score >= 80:
            self.grade = "B"
        elif self.score >= 70:
            self.grade = "C"
        elif self.score >= 60:
            self.grade = "D"
        else:
            self.grade = "F"


# =============================================================================
# Migration Type Detection
# =============================================================================

def detect_migration_type(content: str, filepath: Path) -> MigrationType:
    """Detect if this is a Django or Alembic migration."""
    # Django migrations
    if 'from django.db import migrations' in content:
        return MigrationType.DJANGO
    if 'class Migration(migrations.Migration)' in content:
        return MigrationType.DJANGO
    
    # Alembic migrations
    if 'from alembic import op' in content:
        return MigrationType.ALEMBIC
    if 'def upgrade()' in content and 'def downgrade()' in content:
        return MigrationType.ALEMBIC
    if 'revision =' in content and 'down_revision =' in content:
        return MigrationType.ALEMBIC
    
    return MigrationType.UNKNOWN


# =============================================================================
# Security Rules
# =============================================================================

# MA01: SQL Injection in Raw SQL
SQL_INJECTION_PATTERNS = [
    # f-string in SQL
    (r'execute\s*\(\s*f["\']', 'f-string in execute()'),
    (r'raw\s*\(\s*f["\']', 'f-string in raw SQL'),
    (r'RunSQL\s*\(\s*f["\']', 'f-string in RunSQL'),
    (r'op\.execute\s*\(\s*f["\']', 'f-string in op.execute()'),
    # .format() in SQL
    (r'execute\s*\([^)]*\.format\s*\(', '.format() in execute()'),
    (r'raw\s*\([^)]*\.format\s*\(', '.format() in raw SQL'),
    (r'RunSQL\s*\([^)]*\.format\s*\(', '.format() in RunSQL'),
    (r'op\.execute\s*\([^)]*\.format\s*\(', '.format() in op.execute()'),
    # % formatting in SQL
    (r'execute\s*\([^)]*%\s*\(', '% formatting in execute()'),
    (r'execute\s*\([^)]*["\'].*%s.*["\'].*%', '% formatting in execute()'),
    (r'raw\s*\([^)]*%\s*\(', '% formatting in raw SQL'),
    (r'RunSQL\s*\([^)]*%\s+\w', '% formatting in RunSQL'),
    (r'RunSQL\s*\([^)]*["\'].*%s.*["\'].*%', '% formatting in RunSQL'),
    # String concatenation
    (r'execute\s*\(\s*["\'][^"\']*["\']\s*\+', 'string concat in execute()'),
    (r'op\.execute\s*\(\s*["\'][^"\']*["\']\s*\+', 'string concat in op.execute()'),
]

# MA02: Dangerous RunPython/Python Operations
DANGEROUS_CODE_PATTERNS = [
    (r'\beval\s*\(', 'eval() call'),
    (r'\bexec\s*\(', 'exec() call'),
    (r'\bcompile\s*\(', 'compile() call'),
    (r'__import__\s*\(', '__import__() call'),
    (r'os\.system\s*\(', 'os.system() call'),
    (r'os\.popen\s*\(', 'os.popen() call'),
    (r'subprocess\.', 'subprocess usage'),
    (r'commands\.', 'commands module (deprecated)'),
    (r'pickle\.load', 'pickle deserialization'),
    (r'marshal\.load', 'marshal deserialization'),
    (r'yaml\.load\s*\([^)]*\)', 'unsafe yaml.load'),
]

# MA03: Privilege Escalation SQL
PRIVILEGE_PATTERNS = [
    (r'\bGRANT\s+ALL\b', 'GRANT ALL privileges'),
    (r'\bGRANT\s+[^;]*\bTO\s+PUBLIC\b', 'GRANT to PUBLIC'),
    (r'\bCREATE\s+USER\b', 'CREATE USER statement'),
    (r'\bCREATE\s+ROLE\b', 'CREATE ROLE statement'),
    (r'\bALTER\s+USER\b', 'ALTER USER statement'),
    (r'\bALTER\s+ROLE\b', 'ALTER ROLE statement'),
    (r'\bGRANT\s+SUPERUSER\b', 'GRANT SUPERUSER'),
    (r'\bCREATEDB\b', 'CREATEDB privilege'),
    (r'\bCREATEROLE\b', 'CREATEROLE privilege'),
    (r'\bSECURITY\s+DEFINER\b', 'SECURITY DEFINER (runs as owner)'),
]

# MA04: Hardcoded Credentials
CREDENTIAL_PATTERNS = [
    (r'password\s*[=:]\s*["\'][^"\']{4,}["\']', 'hardcoded password'),
    (r'passwd\s*[=:]\s*["\'][^"\']{4,}["\']', 'hardcoded password'),
    (r'secret\s*[=:]\s*["\'][^"\']{4,}["\']', 'hardcoded secret'),
    (r'api[_-]?key\s*[=:]\s*["\'][a-zA-Z0-9]{16,}["\']', 'hardcoded API key'),
    (r'token\s*[=:]\s*["\'][a-zA-Z0-9_-]{20,}["\']', 'hardcoded token'),
    (r'(?:postgres|mysql|oracle|mssql)://[^:]+:[^@]+@', 'database URL with password'),
    (r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----', 'private key'),
    (r'ghp_[a-zA-Z0-9]{36}', 'GitHub PAT'),
    (r'sk-[a-zA-Z0-9]{32,}', 'OpenAI API key'),
    (r'AKIA[0-9A-Z]{16}', 'AWS Access Key'),
]

# MA05: Destructive Operations Without Safety
DESTRUCTIVE_PATTERNS = [
    (r'\bDROP\s+TABLE\b(?!.*IF\s+EXISTS)', 'DROP TABLE without IF EXISTS'),
    (r'\bDROP\s+DATABASE\b', 'DROP DATABASE'),
    (r'\bTRUNCATE\s+TABLE\b', 'TRUNCATE TABLE (deletes all data)'),
    (r'\bDELETE\s+FROM\s+\w+\s*(?:;|$)', 'DELETE without WHERE clause'),
    (r'\bDROP\s+SCHEMA\b', 'DROP SCHEMA'),
    (r'\bDROP\s+INDEX\b.*\bCONCURRENTLY\b', 'DROP INDEX CONCURRENTLY (locks)'),
]

# MA06: Data Exposure Risks
DATA_EXPOSURE_PATTERNS = [
    (r'SELECT\s+\*\s+FROM\s+\w*(?:user|account|customer|employee|patient)', 'SELECT * from sensitive table'),
    (r'SELECT\s+[^;]*(?:password|passwd|secret|ssn|credit_card|card_number)', 'selecting sensitive columns'),
    (r'INSERT\s+INTO\s+\w*(?:log|audit|history)[^;]*SELECT', 'copying data to logs'),
    (r'COPY\s+\w+\s+TO\s+', 'COPY TO (data export)'),
    (r'INTO\s+OUTFILE', 'INTO OUTFILE (data export)'),
]

# MA07: Missing Reversibility
# Checked via AST for Django, regex for Alembic

# MA08: Schema Changes with Lock Risk
LOCK_RISK_PATTERNS = [
    (r'\bALTER\s+TABLE\s+\w+\s+ADD\s+COLUMN\b(?!.*DEFAULT)', 'ADD COLUMN without DEFAULT (table lock in older DBs)'),
    (r'\bALTER\s+TABLE\s+\w+\s+ALTER\s+COLUMN\s+\w+\s+TYPE\b', 'ALTER COLUMN TYPE (table rewrite)'),
    (r'\bCREATE\s+INDEX\b(?!.*CONCURRENTLY)', 'CREATE INDEX without CONCURRENTLY'),
    (r'\bREINDEX\b', 'REINDEX (locks table)'),
    (r'\bVACUUM\s+FULL\b', 'VACUUM FULL (locks table)'),
    (r'\bCLUSTER\b', 'CLUSTER (locks table)'),
]

# MA09: Deprecated/Insecure SQL Patterns
DEPRECATED_PATTERNS = [
    (r'\bMD5\s*\(', 'MD5 hash (weak)'),
    (r'\bSHA1\s*\(', 'SHA1 hash (weak)'),
    (r'\bENCRYPT\s*\(', 'ENCRYPT function (deprecated)'),
    (r'\bDES_ENCRYPT\s*\(', 'DES encryption (weak)'),
    (r"'\s*\|\|\s*'", 'string concatenation in SQL (injection risk)'),
    (r'\bDYNAMIC\s+SQL\b', 'dynamic SQL'),
]

# MA10: External Data Sources
EXTERNAL_DATA_PATTERNS = [
    (r'\bCOPY\s+\w+\s+FROM\s+["\'](?:https?|ftp)://', 'COPY FROM external URL'),
    (r'\bFOREIGN\s+DATA\s+WRAPPER\b', 'Foreign Data Wrapper'),
    (r'\bDBLINK\b', 'DBLINK (cross-database)'),
    (r'\bEXTERNAL\s+TABLE\b', 'EXTERNAL TABLE'),
    (r'urlopen|requests\.|httpx\.', 'HTTP requests in migration'),
]


def scan_for_patterns(
    content: str,
    patterns: list[tuple[str, str]],
    rule_id: str,
    severity: Severity,
    message_template: str,
    filepath: str
) -> list[Finding]:
    """Scan content for regex patterns and return findings."""
    findings = []
    lines = content.split('\n')
    
    for i, line in enumerate(lines, 1):
        # Skip comment lines
        stripped = line.lstrip()
        if stripped.startswith('#'):
            continue
        
        for pattern, desc in patterns:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append(Finding(
                    rule_id=rule_id,
                    severity=severity,
                    message=message_template.format(desc=desc),
                    file=filepath,
                    line=i,
                    context=line.strip()[:100]
                ))
                break  # One finding per line per rule
    
    return findings


# =============================================================================
# AST-Based Analysis
# =============================================================================

class MigrationVisitor(ast.NodeVisitor):
    """AST visitor for migration-specific security checks."""
    
    def __init__(self, filepath: str, migration_type: MigrationType):
        self.filepath = filepath
        self.migration_type = migration_type
        self.findings: list[Finding] = []
        self.has_reverse = False
        self.in_run_python = False
        self.current_function: str | None = None
        
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Track function definitions."""
        self.current_function = node.name
        
        # Check for downgrade/reverse functions
        if node.name in ('downgrade', 'reverse', 'backwards', 'reverse_code'):
            self.has_reverse = True
        
        # Check for empty reverse functions
        if node.name in ('downgrade', 'reverse', 'backwards'):
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                self.findings.append(Finding(
                    rule_id="MA07",
                    severity=Severity.MEDIUM,
                    message="Empty reverse/downgrade function (migration not reversible)",
                    file=self.filepath,
                    line=node.lineno,
                    suggestion="Implement proper rollback logic"
                ))
        
        self.generic_visit(node)
        self.current_function = None
    
    def visit_Call(self, node: ast.Call) -> None:
        """Check function calls for security issues."""
        # Get function name
        func_name = self._get_call_name(node)
        
        # MA11: Check for migrations.RunPython
        if func_name in ('RunPython', 'migrations.RunPython'):
            self._check_run_python(node)
        
        # MA12: Check for unsafe cursor operations
        if func_name in ('execute', 'executemany', 'executescript'):
            self._check_cursor_execute(node)
        
        self.generic_visit(node)
    
    def _get_call_name(self, node: ast.Call) -> str:
        """Extract function name from call node."""
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                return f"{node.func.value.id}.{node.func.attr}"
            return node.func.attr
        return ""
    
    def _check_run_python(self, node: ast.Call) -> None:
        """Check RunPython calls for security issues."""
        # Check if reverse_code is provided
        has_reverse = False
        for keyword in node.keywords:
            if keyword.arg == 'reverse_code':
                has_reverse = True
                # Check if reverse_code is just migrations.RunPython.noop
                if isinstance(keyword.value, ast.Attribute):
                    if keyword.value.attr == 'noop':
                        self.findings.append(Finding(
                            rule_id="MA07",
                            severity=Severity.LOW,
                            message="RunPython uses noop for reverse (consider proper rollback)",
                            file=self.filepath,
                            line=node.lineno,
                            suggestion="Implement actual reverse logic if data changes are made"
                        ))
        
        if not has_reverse and len(node.args) < 2:
            self.findings.append(Finding(
                rule_id="MA07",
                severity=Severity.MEDIUM,
                message="RunPython without reverse_code (not reversible)",
                file=self.filepath,
                line=node.lineno,
                suggestion="Add reverse_code parameter for rollback support"
            ))
    
    def _check_cursor_execute(self, node: ast.Call) -> None:
        """Check cursor.execute() calls for injection risks."""
        if node.args:
            first_arg = node.args[0]
            
            # Check for f-strings
            if isinstance(first_arg, ast.JoinedStr):
                self.findings.append(Finding(
                    rule_id="MA01",
                    severity=Severity.CRITICAL,
                    message="f-string in cursor.execute() - SQL injection risk",
                    file=self.filepath,
                    line=node.lineno,
                    suggestion="Use parameterized queries: cursor.execute('...', params)"
                ))
            
            # Check for % formatting
            elif isinstance(first_arg, ast.BinOp) and isinstance(first_arg.op, ast.Mod):
                self.findings.append(Finding(
                    rule_id="MA01",
                    severity=Severity.CRITICAL,
                    message="% formatting in cursor.execute() - SQL injection risk",
                    file=self.filepath,
                    line=node.lineno,
                    suggestion="Use parameterized queries: cursor.execute('...', params)"
                ))
            
            # Check for .format()
            elif isinstance(first_arg, ast.Call):
                if isinstance(first_arg.func, ast.Attribute) and first_arg.func.attr == 'format':
                    self.findings.append(Finding(
                        rule_id="MA01",
                        severity=Severity.CRITICAL,
                        message=".format() in cursor.execute() - SQL injection risk",
                        file=self.filepath,
                        line=node.lineno,
                        suggestion="Use parameterized queries: cursor.execute('...', params)"
                    ))


def analyze_ast(content: str, filepath: str, migration_type: MigrationType) -> list[Finding]:
    """Perform AST-based analysis of migration code."""
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []
    
    visitor = MigrationVisitor(filepath, migration_type)
    visitor.visit(tree)
    
    return visitor.findings


# =============================================================================
# Django-Specific Checks
# =============================================================================

def check_django_operations(content: str, filepath: str) -> list[Finding]:
    """Check Django-specific migration patterns."""
    findings = []
    lines = content.split('\n')
    
    in_operations = False
    operations_count = 0
    has_runsql = False
    has_runpython = False
    
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        
        # MA13: Check for atomic=False at class level (not inside operations)
        if 'atomic' in line.lower() and 'false' in line.lower():
            if re.search(r'atomic\s*=\s*False', line, re.IGNORECASE):
                findings.append(Finding(
                    rule_id="MA13",
                    severity=Severity.MEDIUM,
                    message="atomic=False disables transaction safety",
                    file=filepath,
                    line=i,
                    context=stripped[:100],
                    suggestion="Only disable atomic for DDL operations that require it"
                ))
        
        # Track operations block
        if 'operations = [' in line:
            in_operations = True
        
        if in_operations:
            if 'RunSQL' in line:
                has_runsql = True
                operations_count += 1
            if 'RunPython' in line:
                has_runpython = True
                operations_count += 1
            
            # MA14: SeparateDatabaseAndState without clear comment
            if 'SeparateDatabaseAndState' in line:
                findings.append(Finding(
                    rule_id="MA14",
                    severity=Severity.LOW,
                    message="SeparateDatabaseAndState is complex and error-prone",
                    file=filepath,
                    line=i,
                    suggestion="Document why this is needed and test thoroughly"
                ))
    
    return findings


# =============================================================================
# Alembic-Specific Checks
# =============================================================================

def check_alembic_operations(content: str, filepath: str) -> list[Finding]:
    """Check Alembic-specific migration patterns."""
    findings = []
    lines = content.split('\n')
    
    has_upgrade = False
    has_downgrade = False
    downgrade_is_empty = False
    
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        
        if stripped.startswith('def upgrade'):
            has_upgrade = True
        
        if stripped.startswith('def downgrade'):
            has_downgrade = True
            # Check next non-empty line for pass
            for j in range(i, min(i + 5, len(lines))):
                next_line = lines[j].strip()
                if next_line and not next_line.startswith('#') and not next_line.startswith('"""'):
                    if next_line == 'pass':
                        downgrade_is_empty = True
                    break
        
        # MA15: Check for dangerous bulk_insert
        if 'bulk_insert' in line and 'op.bulk_insert' in line:
            # Check if sensitive data is being inserted
            context_lines = '\n'.join(lines[max(0, i-3):min(len(lines), i+5)])
            if re.search(r'password|secret|token|credential', context_lines, re.IGNORECASE):
                findings.append(Finding(
                    rule_id="MA15",
                    severity=Severity.HIGH,
                    message="bulk_insert with potentially sensitive data",
                    file=filepath,
                    line=i,
                    suggestion="Ensure sensitive data is encrypted or use env vars"
                ))
    
    # MA07: Missing downgrade
    if has_upgrade and not has_downgrade:
        findings.append(Finding(
            rule_id="MA07",
            severity=Severity.MEDIUM,
            message="Migration has upgrade() but no downgrade()",
            file=filepath,
            suggestion="Add downgrade() for rollback support"
        ))
    
    return findings


# =============================================================================
# Main Scanner
# =============================================================================

def is_migration_file(filepath: Path) -> bool:
    """Check if a file is likely a migration file."""
    name = filepath.name.lower()
    
    # Django migrations
    if filepath.parent.name == 'migrations' and name.endswith('.py'):
        if name != '__init__.py':
            return True
    
    # Alembic migrations (often in versions/ or alembic/versions/)
    if 'versions' in filepath.parts and name.endswith('.py'):
        return True
    
    # Numbered migrations (0001_*, 001_*, etc.)
    if re.match(r'^\d{3,4}_', name):
        return True
    
    return False


def scan_file(filepath: Path, ignore_rules: set[str] | None = None, force: bool = False) -> ScanResult | None:
    """Scan a migration file for security issues."""
    ignore_rules = ignore_rules or set()
    
    try:
        content = filepath.read_text(encoding='utf-8')
    except Exception as e:
        result = ScanResult(file=str(filepath), migration_type=MigrationType.UNKNOWN)
        result.add_finding(Finding(
            rule_id="MA00",
            severity=Severity.HIGH,
            message=f"Could not read file: {e}",
            file=str(filepath)
        ))
        return result
    
    migration_type = detect_migration_type(content, filepath)
    
    # Skip non-migration Python files (unless forced or migration type detected)
    if migration_type == MigrationType.UNKNOWN and not is_migration_file(filepath) and not force:
        return None
    
    result = ScanResult(file=str(filepath), migration_type=migration_type)
    
    # Pattern-based checks
    checks = [
        ("MA01", Severity.CRITICAL, SQL_INJECTION_PATTERNS, "SQL injection risk: {desc}"),
        ("MA02", Severity.CRITICAL, DANGEROUS_CODE_PATTERNS, "Dangerous code: {desc}"),
        ("MA03", Severity.HIGH, PRIVILEGE_PATTERNS, "Privilege escalation: {desc}"),
        ("MA04", Severity.CRITICAL, CREDENTIAL_PATTERNS, "Hardcoded credential: {desc}"),
        ("MA05", Severity.HIGH, DESTRUCTIVE_PATTERNS, "Destructive operation: {desc}"),
        ("MA06", Severity.MEDIUM, DATA_EXPOSURE_PATTERNS, "Data exposure risk: {desc}"),
        ("MA08", Severity.MEDIUM, LOCK_RISK_PATTERNS, "Table lock risk: {desc}"),
        ("MA09", Severity.LOW, DEPRECATED_PATTERNS, "Deprecated/insecure pattern: {desc}"),
        ("MA10", Severity.HIGH, EXTERNAL_DATA_PATTERNS, "External data source: {desc}"),
    ]
    
    for rule_id, severity, patterns, msg_template in checks:
        if rule_id not in ignore_rules:
            findings = scan_for_patterns(content, patterns, rule_id, severity, msg_template, str(filepath))
            for f in findings:
                result.add_finding(f)
    
    # AST-based checks
    if "MA01" not in ignore_rules or "MA07" not in ignore_rules:
        for f in analyze_ast(content, str(filepath), migration_type):
            if f.rule_id not in ignore_rules:
                result.add_finding(f)
    
    # Framework-specific checks
    if migration_type == MigrationType.DJANGO:
        for f in check_django_operations(content, str(filepath)):
            if f.rule_id not in ignore_rules:
                result.add_finding(f)
    
    if migration_type == MigrationType.ALEMBIC:
        for f in check_alembic_operations(content, str(filepath)):
            if f.rule_id not in ignore_rules:
                result.add_finding(f)
    
    return result


def find_migration_files(path: Path) -> list[Path]:
    """Find all migration files in a directory."""
    migrations = []
    
    if path.is_file():
        if path.suffix == '.py':
            return [path]
        return []
    
    # Look for Django migrations directories
    for migrations_dir in path.rglob('migrations'):
        if migrations_dir.is_dir():
            for f in migrations_dir.glob('*.py'):
                if f.name != '__init__.py':
                    migrations.append(f)
    
    # Look for Alembic versions directories
    for versions_dir in path.rglob('versions'):
        if versions_dir.is_dir():
            for f in versions_dir.glob('*.py'):
                migrations.append(f)
    
    # Also check for numbered migration files in the root
    for f in path.glob('*.py'):
        if re.match(r'^\d{3,4}_', f.name):
            migrations.append(f)
    
    return sorted(set(migrations))


def format_findings_text(results: list[ScanResult], verbose: bool = False) -> str:
    """Format scan results as human-readable text."""
    output = []
    
    total_findings = sum(len(r.findings) for r in results)
    
    for result in results:
        output.append(f"\n{'='*60}")
        output.append(f"File: {result.file}")
        output.append(f"Framework: {result.migration_type.value}")
        output.append(f"Score: {result.score}/100 ({result.grade})")
        output.append(f"Findings: {len(result.findings)}")
        output.append('='*60)
        
        if not result.findings:
            output.append("✅ No security issues found!")
            continue
        
        # Group by severity
        by_severity: dict[Severity, list[Finding]] = {}
        for f in result.findings:
            by_severity.setdefault(f.severity, []).append(f)
        
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            findings = by_severity.get(sev, [])
            if not findings:
                continue
            
            icon = {
                Severity.CRITICAL: "🔴",
                Severity.HIGH: "🟠",
                Severity.MEDIUM: "🟡",
                Severity.LOW: "🔵",
                Severity.INFO: "⚪",
            }[sev]
            
            output.append(f"\n{icon} {sev.value.upper()} ({len(findings)})")
            
            for f in findings:
                output.append(f"  [{f.rule_id}] {f.message}")
                if f.line:
                    output.append(f"         at line {f.line}")
                if f.context and verbose:
                    output.append(f"         > {f.context}")
                if f.suggestion and verbose:
                    output.append(f"         💡 {f.suggestion}")
    
    output.append(f"\n{'='*60}")
    output.append(f"Total: {len(results)} files, {total_findings} findings")
    
    return '\n'.join(output)


def format_findings_json(results: list[ScanResult]) -> str:
    """Format scan results as JSON."""
    data = {
        "files": [
            {
                "file": r.file,
                "migration_type": r.migration_type.value,
                "score": r.score,
                "grade": r.grade,
                "findings": [
                    {
                        "rule_id": f.rule_id,
                        "severity": f.severity.value,
                        "message": f.message,
                        "line": f.line,
                        "context": f.context,
                        "suggestion": f.suggestion,
                    }
                    for f in r.findings
                ]
            }
            for r in results
        ],
        "summary": {
            "total_files": len(results),
            "total_findings": sum(len(r.findings) for r in results),
            "min_score": min((r.score for r in results), default=100),
        }
    }
    return json.dumps(data, indent=2)


def main() -> int:
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Database Migration Security Auditor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Rules:
  MA01  SQL injection (f-strings, .format(), % in SQL)
  MA02  Dangerous code (eval, exec, subprocess, pickle)
  MA03  Privilege escalation (GRANT ALL, CREATE USER)
  MA04  Hardcoded credentials
  MA05  Destructive operations (DROP, TRUNCATE without safety)
  MA06  Data exposure (SELECT * from sensitive tables)
  MA07  Missing reversibility (no downgrade/reverse)
  MA08  Table lock risks (ALTER without CONCURRENTLY)
  MA09  Deprecated/insecure patterns (MD5, SHA1)
  MA10  External data sources (COPY FROM URL, DBLINK)
  MA13  Django: atomic=False without reason
  MA14  Django: SeparateDatabaseAndState complexity
  MA15  Alembic: bulk_insert with sensitive data

Examples:
  migrateaudit .
  migrateaudit myapp/migrations/
  migrateaudit --check --min-score 80 .
  migrateaudit --json . > report.json
        """
    )
    
    parser.add_argument('path', nargs='?', default='.', help='File or directory to scan')
    parser.add_argument('--check', action='store_true', help='Exit with code 1 if score below threshold')
    parser.add_argument('--min-score', type=int, default=70, help='Minimum passing score (default: 70)')
    parser.add_argument('--json', action='store_true', help='Output as JSON')
    parser.add_argument('--verbose', '-v', action='store_true', help='Show context and suggestions')
    parser.add_argument('--ignore', type=str, help='Comma-separated rules to ignore (e.g., MA07,MA08)')
    parser.add_argument('--severity', type=str, help='Minimum severity to report (critical/high/medium/low/info)')
    parser.add_argument('--version', action='version', version=f'migrateaudit {__version__}')
    
    args = parser.parse_args()
    
    path = Path(args.path)
    if not path.exists():
        print(f"Error: Path not found: {path}", file=sys.stderr)
        return 1
    
    # Find migration files
    migrations = find_migration_files(path)
    if not migrations:
        print(f"No migration files found in {path}", file=sys.stderr)
        return 1
    
    # Parse ignore rules
    ignore_rules = set()
    if args.ignore:
        ignore_rules = {r.strip().upper() for r in args.ignore.split(',')}
    
    # Scan all files
    results = []
    for mig in migrations:
        result = scan_file(mig, ignore_rules)
        if result:
            results.append(result)
    
    if not results:
        print("No valid migration files to scan", file=sys.stderr)
        return 1
    
    # Filter by severity if requested
    if args.severity:
        min_sev = Severity[args.severity.upper()]
        sev_order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
        min_idx = sev_order.index(min_sev)
        for r in results:
            r.findings = [f for f in r.findings if sev_order.index(f.severity) <= min_idx]
    
    # Output results
    if args.json:
        print(format_findings_json(results))
    else:
        print(format_findings_text(results, verbose=args.verbose))
    
    # Check mode
    if args.check:
        min_score = min((r.score for r in results), default=100)
        if min_score < args.min_score:
            return 1
    
    return 0


if __name__ == '__main__':
    sys.exit(main())
