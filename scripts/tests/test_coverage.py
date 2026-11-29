"""Tests for the ATT&CK Navigator layer / rule index generator."""

from __future__ import annotations

import json

import coverage

RULE = """\
title: {title}
id: 2f1d8d0e-6a8f-4b7e-9a51-0c3d7d1f0a0{n}
logsource: {{category: process_creation, product: windows}}
detection: {{sel: {{Image|endswith: x}}, condition: sel}}
level: high
tags: [{tags}]
"""
NOTE = (
    "---\nrule_id: {rid}\ntechnique: T1204.004\n"
    "art_test_name: Fake test\nart_test_guid: {guid}\n---\n# x\n"
)


def make(tmp_path, rid, tags, guid="0f0e0d0c-0000-4000-8000-000000000000", note=True, n=1):
    rules, emu = tmp_path / "rules" / "windows", tmp_path / "emulation"
    rules.mkdir(parents=True, exist_ok=True)
    emu.mkdir(exist_ok=True)
    (rules / f"{rid}.yml").write_text(RULE.format(title=rid, tags=tags, n=n), encoding="utf-8")
    if note:
        (emu / f"{rid}.md").write_text(NOTE.format(rid=rid, guid=guid), encoding="utf-8")
    return tmp_path / "rules", emu


def test_scores_count_rules_per_technique(tmp_path):
    make(tmp_path, "a", "attack.execution, attack.t1204.004", n=1)
    rules, emu = make(tmp_path, "b", "attack.t1204.004, attack.T1059.001", n=2)
    layer = coverage.build_layer(coverage.load_rules(rules, emu))
    scores = {t["techniqueID"]: t.get("score") for t in layer["techniques"]}
    assert scores["T1204.004"] == 2
    assert scores["T1059.001"] == 1
    assert scores["T1204"] is None  # parent expanded, not scored
    assert layer["domain"] == "enterprise-attack"
    assert layer["gradient"]["maxValue"] == 2
    json.dumps(layer)  # serialisable


def test_tactic_tags_are_not_techniques(tmp_path):
    rules, emu = make(tmp_path, "a", "attack.execution, attack.t1204.004")
    (info,) = coverage.load_rules(rules, emu)
    assert info.techniques == ["T1204.004"]


def test_missing_technique_and_note_are_errors(tmp_path):
    make(tmp_path, "no_tech", "attack.execution", n=1)
    rules, emu = make(tmp_path, "no_note", "attack.t1204.004", note=False, n=2)
    errors, _ = coverage.validate(coverage.load_rules(rules, emu), emu)
    assert any("no_tech: no attack.tXXXX" in e for e in errors)
    assert any("no_note: missing emulation" in e for e in errors)


def test_todo_guid_is_warning(tmp_path):
    rules, emu = make(tmp_path, "a", "attack.t1204.004", guid="TODO")
    errors, warnings = coverage.validate(coverage.load_rules(rules, emu), emu)
    assert not errors
    assert warnings == ["a: emulation art_test_guid is not filled in"]


def test_table_and_readme_splice(tmp_path):
    rules, emu = make(tmp_path, "a", "attack.t1204.004")
    table = coverage.build_table(coverage.load_rules(rules, emu), root=tmp_path)
    assert "[T1204.004](https://attack.mitre.org/techniques/T1204/004/)" in table
    assert "atomics/T1204.004/T1204.004.md" in table
    readme = tmp_path / "README.md"
    readme.write_text(f"intro\n{coverage.README_START}\nold\n{coverage.README_END}\nend\n")
    assert coverage.update_readme(readme, table)
    text = readme.read_text()
    assert "old" not in text and "| [a](rules/windows/a.yml) |" in text and text.endswith("end\n")
