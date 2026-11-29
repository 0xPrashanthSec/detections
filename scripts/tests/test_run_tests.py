"""Tests for the fixture harness, including deliberately broken rules."""

from __future__ import annotations

import pytest

import run_tests
from conftest import CALC_RULE, FP_EVENTS, TP_EVENTS, proc

try:
    run_tests.check_engine()
    HAVE_ENGINE = True
except run_tests.EngineError:
    HAVE_ENGINE = False

needs_engine = pytest.mark.skipif(
    not HAVE_ENGINE, reason="Zircolite not installed (run bootstrap.sh)"
)


# --- pure logic (no engine) -------------------------------------------------


def test_missing_test_folder_fails(repo):
    rule = repo.add_rule("no_tests_rule", CALC_RULE)
    result = run_tests.evaluate(rule, repo.tests)
    assert not result.passed
    assert "missing test folder" in run_tests.reason(result)


def test_missing_fp_fixture_fails(repo):
    rule = repo.add_rule("tp_only_rule", CALC_RULE, tp=TP_EVENTS)
    result = run_tests.evaluate(rule, repo.tests)
    assert not result.passed
    assert "false_positive.json" in run_tests.reason(result)


def test_pass_logic():
    assert run_tests.Result("r", tp_hits=1, fp_hits=0).passed
    assert not run_tests.Result("r", tp_hits=0, fp_hits=0).passed
    assert not run_tests.Result("r", tp_hits=3, fp_hits=1).passed
    assert not run_tests.Result("r", tp_hits=1, fp_hits=0, error="boom").passed


def test_table_has_all_columns():
    table = run_tests.render_table([run_tests.Result("my_rule", tp_hits=2, fp_hits=0)])
    header, _, row = table.splitlines()
    assert header.split()[:5] == ["rule_id", "TP", "hits", "FP", "hits"]
    assert row.split() == ["my_rule", "2", "0", "PASS"]


def test_no_rules_is_an_error(repo, monkeypatch):
    monkeypatch.setattr(run_tests, "check_engine", lambda: None)
    assert run_tests.main(["--rules-dir", str(repo.rules), "--tests-dir", str(repo.tests)]) == 2


# --- end to end through Zircolite --------------------------------------------


@needs_engine
def test_good_rule_passes(repo, capsys):
    repo.add_rule("good_calc", CALC_RULE, tp=TP_EVENTS, fp=FP_EVENTS)
    code = run_tests.main(["--rules-dir", str(repo.rules), "--tests-dir", str(repo.tests)])
    out = capsys.readouterr().out
    assert code == 0, out
    assert "good_calc" in out and "PASS" in out


@needs_engine
def test_broken_rule_too_broad_fires_on_fp(repo, capsys):
    """Deliberately broken: matches any .exe, so the benign fixture fires."""
    broad = CALC_RULE.replace("'\\calc.exe'", "'.exe'")
    repo.add_rule("broken_too_broad", broad, tp=TP_EVENTS, fp=FP_EVENTS)
    code = run_tests.main(["--rules-dir", str(repo.rules), "--tests-dir", str(repo.tests)])
    out = capsys.readouterr().out
    assert code == 1
    assert "FAIL" in out and "false_positive.json produced 1 hit" in out


@needs_engine
def test_broken_rule_never_fires_on_tp(repo, capsys):
    """Deliberately broken: typo'd image name, so the attack fixture is missed."""
    typo = CALC_RULE.replace("calc.exe", "calcc.exe")
    repo.add_rule("broken_misses_tp", typo, tp=TP_EVENTS, fp=FP_EVENTS)
    code = run_tests.main(["--rules-dir", str(repo.rules), "--tests-dir", str(repo.tests)])
    assert code == 1
    assert "true_positive.json produced 0 hits" in capsys.readouterr().out


@needs_engine
def test_invalid_rule_yaml_fails(repo):
    """Deliberately broken: condition references an undefined selection."""
    bad = CALC_RULE.replace("condition: selection", "condition: selection and nope")
    rule = repo.add_rule("broken_condition", bad, tp=TP_EVENTS, fp=FP_EVENTS)
    assert not run_tests.evaluate(rule, repo.tests).passed


@needs_engine
def test_one_failure_fails_whole_run(repo):
    repo.add_rule("good_calc", CALC_RULE, tp=TP_EVENTS, fp=FP_EVENTS)
    repo.add_rule("broken_misses_tp", CALC_RULE, tp=[proc(9, "C:\\x\\a.exe", "a")], fp=FP_EVENTS)
    assert run_tests.main(["--rules-dir", str(repo.rules), "--tests-dir", str(repo.tests)]) == 1
