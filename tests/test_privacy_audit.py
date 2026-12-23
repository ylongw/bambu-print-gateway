# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the actual audit CLI in a disposable workspace."""

import json
import runpy
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "privacy_audit.py"


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.delenv("PRIVACY_AUDIT_CONFIG", raising=False)
    (tmp_path / "scripts").mkdir()
    shutil.copy2(SCRIPT, tmp_path / "scripts")
    return tmp_path


def audit(root, *args):
    return subprocess.run(
        [sys.executable, "scripts/privacy_audit.py", *args],
        cwd=root,
        capture_output=True,
        text=True,
    )


@pytest.mark.parametrize("suffix", ["yaml", "yml", "json"])
def test_local_patterns_scan_auditor_itself(workspace, suffix):
    rules = [
        {"name": "self_check", "regex": "(?m)^default_forbidden_patterns:", "ignore_case": True}
    ]
    config = workspace / f".privacy-audit.local.{suffix}"
    config.write_text(
        json.dumps(rules) if suffix == "json" else yaml.safe_dump({"patterns": rules})
    )
    result = audit(workspace)
    assert result.returncode == 1
    assert "scripts/privacy_audit.py: pattern=self_check count=1" in result.stdout
    assert "local." not in result.stdout


def test_config_precedence_and_redaction(workspace, monkeypatch):
    (workspace / ".privacy-audit.local.yaml").write_text("patterns: []")
    env_file = workspace / "private.yml"
    env_file.write_text("patterns:\n  - name: custom\n    regex: SampleValue\n")
    monkeypatch.setenv("PRIVACY_AUDIT_CONFIG", str(env_file))
    assert audit(workspace).returncode == 0
    (workspace / "README.md").write_text("SampleValue SampleValue")
    hit = audit(workspace)
    assert hit.returncode == 1
    assert "README.md: pattern=custom count=2" in hit.stdout
    assert "SampleValue" not in hit.stdout and "private.yml" not in hit.stdout
    config = workspace / "selected.yaml"
    config.write_text("patterns:\n  - name: auditor\n    regex: 'DEFAULT_FORBIDDEN_PATTERNS'\n")
    explicit = audit(workspace, "--config", config)
    assert explicit.returncode == 1
    assert "scripts/privacy_audit.py: pattern=auditor" in explicit.stdout
    assert "pattern=custom" not in explicit.stdout
    for contents in ("patterns: [", "patterns: [{name: test, regex: '[SampleValue'}]", "typo: []"):
        config.write_text(contents)
        result = audit(workspace, "--config", config)
        assert result.returncode == 2
        assert "SampleValue" not in result.stderr
    assert audit(workspace, "--config", "missing.yaml").returncode == 2


def test_generic_patterns_and_yaml_scope(workspace):
    (workspace / "config.example.yaml").write_text('access_code: "12345678"\n')
    (workspace / "test_fixture.py").write_text('config = {"access_code": "12345678"}')
    config = workspace / "config.yaml"
    config.write_text("access_code: '00000000'\nother: {access_code: REPLACE_ME}\n")
    (workspace / "README.md").write_text("/Users/alice/path /home/gateway/file /home/example/doc")
    assert audit(workspace).returncode == 0

    config.write_text("access_code: 'aBcD1234'\nother: {access_code: 87654321}\n")
    text = [
        "-----BEGIN " + "RSA PRIVATE KEY-----",
        "/" + "Users/someone/config",
        "/" + "home/someone/config",
        "cf-access-client-secret: " + "a" * 32,
        "Authorization: Bearer " + "Z" * 24,
    ]
    (workspace / "README.md").write_text("\n".join(text))
    result = audit(workspace)
    assert result.returncode == 1
    assert "config.yaml: pattern=bambu_access_code_yaml count=2" in result.stdout
    for name in (
        "private_key_block",
        "personal_mac_home",
        "personal_linux_home",
        "cf_service_secret_literal",
        "bearer_secret_literal",
    ):
        assert f"README.md: pattern={name} count=1" in result.stdout
    assert "aBcD1234" not in result.stdout and "someone" not in result.stdout


def test_history_includes_auditor_and_yaml(workspace, monkeypatch):
    (workspace / ".git").mkdir()
    script = workspace / "scripts" / SCRIPT.name
    audit_module = runpy.run_path(str(script))
    log = """diff --git a/scripts/privacy_audit.py b/scripts/privacy_audit.py
+custom-history-sample
diff --git a/config.yaml b/config.yaml
--- a/config.yaml
+++ b/config.yaml
-  access_code: 'aBcD1234'
"""
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess([], 0, log))
    config = workspace / "rules.yaml"
    config.write_text("patterns: [{name: old, regex: custom-history-sample}]")
    hits = audit_module["scan_git_history"](audit_module["load_patterns"](config))
    assert "git-history: pattern=old count=1" in hits
    assert "git-history: pattern=bambu_access_code_yaml count=1" in hits
