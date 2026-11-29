"""Tests for the EVTX fixture sanitiser (parsing itself needs the Zircolite venv)."""

from __future__ import annotations

import evtx_to_fixture as e


def test_sanitise_replaces_host_user_and_sid_case_insensitively():
    raw = (
        '{"Computer": "WKS-FIN-042.corp.example", "User": "CORP\\\\JSmith", '
        '"TargetObject": "HKU\\\\S-1-5-21-123-456-789-1104\\\\Software"}'
    )
    out = e.sanitise(raw, hosts=["wks-fin-042.corp.example"], users=["jsmith"])
    assert "WKS-FIN-042" not in out and "JSmith" not in out
    assert "LAB-WIN11" in out and "labuser" in out
    assert e.DUMMY_SID in out and "S-1-5-21-123" not in out


def test_sanitise_leaves_system_sids():
    assert e.sanitise('"S-1-5-18"', [], []) == '"S-1-5-18"'
