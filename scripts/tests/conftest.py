"""Shared helpers: build throwaway rules/ and tests/ trees in tmp_path."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

SYSMON_GUID = "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"


def sysmon_event(event_id: int, record_id: int, event_data: dict) -> dict:
    """Minimal evtx_dump-shaped Sysmon event."""
    return {
        "Event": {
            "System": {
                "Provider": {
                    "#attributes": {"Name": "Microsoft-Windows-Sysmon", "Guid": SYSMON_GUID}
                },
                "EventID": event_id,
                "TimeCreated": {"#attributes": {"SystemTime": "2026-11-01T10:00:00.000000Z"}},
                "EventRecordID": record_id,
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "Computer": "LAB-WIN11",
            },
            "EventData": event_data,
        }
    }


def proc(record_id: int, image: str, cmdline: str) -> dict:
    return sysmon_event(
        1, record_id, {"Image": image, "CommandLine": cmdline, "User": "LAB-WIN11\\labuser"}
    )


CALC_RULE = """\
title: Harness Test Calc Launch
id: 2f1d8d0e-6a8f-4b7e-9a51-0c3d7d1f0a01
status: experimental
description: Harness self-test rule.
author: test
date: 2026-11-29
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\calc.exe'
  condition: selection
level: low
"""

TP_EVENTS = [proc(1, "C:\\Windows\\System32\\calc.exe", "calc.exe")]
FP_EVENTS = [proc(2, "C:\\Windows\\System32\\notepad.exe", "notepad.exe")]


class Repo:
    """A fake repo root with rules/ and tests/ directories."""

    def __init__(self, root: Path) -> None:
        self.rules = root / "rules"
        self.tests = root / "tests"
        self.rules.mkdir()
        self.tests.mkdir()

    def add_rule(
        self, rule_id: str, text: str, *, tp: list | None = None, fp: list | None = None
    ) -> Path:
        path = self.rules / "windows" / "process_creation" / f"{rule_id}.yml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        if tp is not None or fp is not None:
            folder = self.tests / rule_id
            folder.mkdir()
            if tp is not None:
                (folder / "true_positive.json").write_text(json.dumps(tp), encoding="utf-8")
            if fp is not None:
                (folder / "false_positive.json").write_text(json.dumps(fp), encoding="utf-8")
        return path


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    return Repo(tmp_path)
