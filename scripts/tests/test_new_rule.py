"""Tests for the rule scaffolder."""

from __future__ import annotations

import uuid

import pytest
import yaml

import new_rule


def test_scaffold_creates_paired_files(tmp_path):
    rule, tests, note = new_rule.scaffold("my_new_rule", "windows", "process_creation", tmp_path)
    assert rule == tmp_path / "rules/windows/process_creation/my_new_rule.yml"
    assert tests.is_dir() and note.name == "my_new_rule.md"

    data = yaml.safe_load(rule.read_text())
    uuid.UUID(data["id"])
    assert data["status"] == "experimental"
    assert data["author"] == "Saiprashanth Pulisetti"
    assert data["logsource"] == {"product": "windows", "category": "process_creation"}
    fps = " ".join(data["falsepositives"])
    assert "TODO" in fps and "unlikely" not in fps.lower()


def test_each_scaffold_gets_new_uuid(tmp_path):
    a, *_ = new_rule.scaffold("rule_a", "windows", "process_creation", tmp_path)
    b, *_ = new_rule.scaffold("rule_b", "windows", "process_creation", tmp_path)
    assert yaml.safe_load(a.read_text())["id"] != yaml.safe_load(b.read_text())["id"]


def test_refuses_overwrite_even_in_other_category(tmp_path):
    new_rule.scaffold("dup_rule", "windows", "process_creation", tmp_path)
    with pytest.raises(FileExistsError):
        new_rule.scaffold("dup_rule", "windows", "registry_set", tmp_path)


@pytest.mark.parametrize("bad", ["CamelCase", "has-dash", "_lead", "trail_", "a__b", ""])
def test_rejects_non_snake_case(tmp_path, bad):
    with pytest.raises(ValueError):
        new_rule.scaffold(bad, "windows", "process_creation", tmp_path)
