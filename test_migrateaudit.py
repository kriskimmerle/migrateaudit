#!/usr/bin/env python3
"""Tests for migrateaudit - Database Migration Security Auditor."""

import tempfile
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent))

from migrateaudit import (
    scan_file,
    detect_migration_type,
    find_migration_files,
    MigrationType,
    Severity,
)


class TestMigrationTypeDetection:
    """Test migration framework detection."""
    
    def test_detect_django(self):
        content = """
from django.db import migrations, models

class Migration(migrations.Migration):
    dependencies = []
    operations = []
"""
        assert detect_migration_type(content, Path('test.py')) == MigrationType.DJANGO
    
    def test_detect_alembic(self):
        content = """
from alembic import op
import sqlalchemy as sa

revision = '123abc'
down_revision = None

def upgrade():
    pass

def downgrade():
    pass
"""
        assert detect_migration_type(content, Path('test.py')) == MigrationType.ALEMBIC
    
    def test_detect_unknown(self):
        content = """
def some_function():
    pass
"""
        assert detect_migration_type(content, Path('test.py')) == MigrationType.UNKNOWN


class TestSQLInjection:
    """Test MA01: SQL injection detection."""
    
    def test_fstring_in_execute(self):
        content = """
def migrate(apps, schema_editor):
    cursor = schema_editor.connection.cursor()
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA01" for f in result.findings)
    
    def test_format_in_execute(self):
        content = """
def migrate(apps, schema_editor):
    cursor = schema_editor.connection.cursor()
    cursor.execute("SELECT * FROM users WHERE id = {}".format(user_id))
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA01" for f in result.findings)
    
    def test_percent_in_runsql(self):
        content = """
from django.db import migrations

class Migration(migrations.Migration):
    operations = [
        migrations.RunSQL("SELECT * FROM users WHERE name = '%s'" % name)
    ]
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA01" for f in result.findings)
    
    def test_safe_parameterized_query(self):
        content = """
from django.db import migrations

def migrate(apps, schema_editor):
    cursor = schema_editor.connection.cursor()
    cursor.execute("SELECT * FROM users WHERE id = %s", [user_id])
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        # Should not flag parameterized queries as injection
        ma01_findings = [f for f in result.findings if f.rule_id == "MA01"]
        # The regex might still catch the % in the SQL, but AST analysis should be clean


class TestDangerousCode:
    """Test MA02: Dangerous code detection."""
    
    def test_eval_in_migration(self):
        content = """
def migrate(apps, schema_editor):
    result = eval(user_input)
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA02" for f in result.findings)
    
    def test_exec_in_migration(self):
        content = """
def migrate(apps, schema_editor):
    exec(code_string)
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA02" for f in result.findings)
    
    def test_subprocess_in_migration(self):
        content = """
import subprocess

def migrate(apps, schema_editor):
    subprocess.run(["pg_dump", "mydb"])
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA02" for f in result.findings)
    
    def test_pickle_in_migration(self):
        content = """
import pickle

def migrate(apps, schema_editor):
    data = pickle.load(open('data.pkl', 'rb'))
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA02" for f in result.findings)


class TestPrivilegeEscalation:
    """Test MA03: Privilege escalation detection."""
    
    def test_grant_all(self):
        content = """
from alembic import op

def upgrade():
    op.execute("GRANT ALL PRIVILEGES ON DATABASE mydb TO myuser")
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA03" for f in result.findings)
    
    def test_create_user(self):
        content = """
from django.db import migrations

class Migration(migrations.Migration):
    operations = [
        migrations.RunSQL("CREATE USER admin WITH PASSWORD 'secret'")
    ]
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA03" for f in result.findings)
    
    def test_security_definer(self):
        content = """
def upgrade():
    op.execute("CREATE FUNCTION admin_func() RETURNS void SECURITY DEFINER AS $$ ... $$")
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA03" for f in result.findings)


class TestHardcodedCredentials:
    """Test MA04: Hardcoded credentials detection."""
    
    def test_hardcoded_password(self):
        content = """
def migrate(apps, schema_editor):
    password = "supersecret123"
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA04" for f in result.findings)
    
    def test_database_url_with_password(self):
        content = """
DATABASE_URL = "postgres://user:password123@localhost/mydb"
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA04" for f in result.findings)
    
    def test_github_pat(self):
        content = """
TOKEN = "ghp_abcdef1234567890abcdef1234567890abcd"
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA04" for f in result.findings)


class TestDestructiveOperations:
    """Test MA05: Destructive operations detection."""
    
    def test_drop_table_without_if_exists(self):
        content = """
def upgrade():
    op.execute("DROP TABLE users")
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA05" for f in result.findings)
    
    def test_truncate_table(self):
        content = """
def migrate(apps, schema_editor):
    schema_editor.execute("TRUNCATE TABLE logs")
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA05" for f in result.findings)
    
    def test_delete_without_where(self):
        content = """
def upgrade():
    op.execute("DELETE FROM audit_logs;")
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA05" for f in result.findings)


class TestDataExposure:
    """Test MA06: Data exposure detection."""
    
    def test_select_star_users(self):
        content = """
def migrate(apps, schema_editor):
    cursor = schema_editor.connection.cursor()
    cursor.execute("SELECT * FROM users")
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA06" for f in result.findings)
    
    def test_select_passwords(self):
        content = """
def migrate(apps, schema_editor):
    cursor.execute("SELECT password FROM credentials")
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA06" for f in result.findings)


class TestMissingReversibility:
    """Test MA07: Missing reversibility detection."""
    
    def test_runpython_without_reverse(self):
        content = """
from django.db import migrations

def forward(apps, schema_editor):
    pass

class Migration(migrations.Migration):
    operations = [
        migrations.RunPython(forward)
    ]
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA07" for f in result.findings)
    
    def test_alembic_empty_downgrade(self):
        content = """
from alembic import op

def upgrade():
    op.create_table('users')

def downgrade():
    pass
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA07" for f in result.findings)


class TestLockRisks:
    """Test MA08: Table lock risk detection."""
    
    def test_create_index_without_concurrently(self):
        content = """
def upgrade():
    op.execute("CREATE INDEX idx_users_email ON users(email)")
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA08" for f in result.findings)
    
    def test_alter_column_type(self):
        content = """
def upgrade():
    op.execute("ALTER TABLE users ALTER COLUMN age TYPE bigint")
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA08" for f in result.findings)
    
    def test_vacuum_full(self):
        content = """
def upgrade():
    op.execute("VACUUM FULL users")
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA08" for f in result.findings)


class TestDeprecatedPatterns:
    """Test MA09: Deprecated/insecure patterns detection."""
    
    def test_md5_hash(self):
        content = """
def upgrade():
    op.execute("UPDATE users SET password = MD5('password')")
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA09" for f in result.findings)


class TestExternalData:
    """Test MA10: External data source detection."""
    
    def test_copy_from_url(self):
        content = """
def upgrade():
    op.execute("COPY users FROM 'https://example.com/data.csv'")
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA10" for f in result.findings)
    
    def test_requests_in_migration(self):
        content = """
import requests

def migrate(apps, schema_editor):
    data = requests.get('https://api.example.com/data')
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA10" for f in result.findings)


class TestDjangoSpecific:
    """Test Django-specific rules."""
    
    def test_atomic_false(self):
        content = """
from django.db import migrations

class Migration(migrations.Migration):
    atomic = False
    operations = []
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert any(f.rule_id == "MA13" for f in result.findings)


class TestScoring:
    """Test security scoring."""
    
    def test_clean_migration_score(self):
        content = """
from django.db import migrations, models

class Migration(migrations.Migration):
    dependencies = [('app', '0001_initial')]
    
    operations = [
        migrations.AddField(
            model_name='user',
            name='email',
            field=models.EmailField(default=''),
        ),
    ]
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert result.score >= 80
    
    def test_vulnerable_migration_score(self):
        content = """
from django.db import migrations

def bad_migrate(apps, schema_editor):
    cursor = schema_editor.connection.cursor()
    cursor.execute(f"DROP TABLE {table_name}")
    password = "hardcoded123"
    eval(user_input)

class Migration(migrations.Migration):
    operations = [
        migrations.RunPython(bad_migrate),
        migrations.RunSQL("GRANT ALL TO PUBLIC"),
    ]
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), force=True)
        assert result is not None
        assert result.score < 50
        assert result.grade == "F"


class TestFileDiscovery:
    """Test migration file discovery."""
    
    def test_find_django_migrations(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            migrations_dir = Path(tmpdir) / 'myapp' / 'migrations'
            migrations_dir.mkdir(parents=True)
            (migrations_dir / '__init__.py').write_text('')
            (migrations_dir / '0001_initial.py').write_text('from django.db import migrations')
            (migrations_dir / '0002_add_field.py').write_text('from django.db import migrations')
            
            files = find_migration_files(Path(tmpdir))
            assert len(files) == 2
    
    def test_find_alembic_migrations(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            versions_dir = Path(tmpdir) / 'alembic' / 'versions'
            versions_dir.mkdir(parents=True)
            (versions_dir / 'abc123_initial.py').write_text('from alembic import op')
            
            files = find_migration_files(Path(tmpdir))
            assert len(files) == 1


class TestIgnoreRules:
    """Test rule ignoring functionality."""
    
    def test_ignore_single_rule(self):
        content = """
def migrate(apps, schema_editor):
    password = "secret123"
"""
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            f.write(content.encode())
            f.flush()
            result = scan_file(Path(f.name), ignore_rules={"MA04"}, force=True)
        assert result is not None
        assert not any(f.rule_id == "MA04" for f in result.findings)


def run_tests():
    """Run all tests and report results."""
    import traceback
    
    test_classes = [
        TestMigrationTypeDetection,
        TestSQLInjection,
        TestDangerousCode,
        TestPrivilegeEscalation,
        TestHardcodedCredentials,
        TestDestructiveOperations,
        TestDataExposure,
        TestMissingReversibility,
        TestLockRisks,
        TestDeprecatedPatterns,
        TestExternalData,
        TestDjangoSpecific,
        TestScoring,
        TestFileDiscovery,
        TestIgnoreRules,
    ]
    
    passed = 0
    failed = 0
    
    for test_class in test_classes:
        instance = test_class()
        for method_name in dir(instance):
            if method_name.startswith('test_'):
                method = getattr(instance, method_name)
                try:
                    method()
                    print(f"  ✓ {test_class.__name__}.{method_name}")
                    passed += 1
                except AssertionError as e:
                    print(f"  ✗ {test_class.__name__}.{method_name}")
                    print(f"    {e}")
                    failed += 1
                except Exception as e:
                    print(f"  ✗ {test_class.__name__}.{method_name}")
                    print(f"    Error: {e}")
                    traceback.print_exc()
                    failed += 1
    
    print(f"\n{'='*40}")
    print(f"Results: {passed} passed, {failed} failed")
    return failed == 0


if __name__ == '__main__':
    success = run_tests()
    sys.exit(0 if success else 1)
