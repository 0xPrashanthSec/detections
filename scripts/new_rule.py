"""Scaffold a new detection: rule YAML, test fixture folder and emulation note.

    python scripts/new_rule.py <rule_id> --platform windows --category process_creation

Creates (refusing to overwrite anything that exists):
    rules/<platform>/<category>/<rule_id>.yml
    tests/<rule_id>/.gitkeep          (add true_positive.json + false_positive.json)
    emulation/<rule_id>.md
"""

from __future__ import annotations

import argparse
import re
import sys
import uuid
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AUTHOR = "Saiprashanth Pulisetti"
RULE_ID = re.compile(r"^[a-z0-9]+(?:_[a-z0-9]+)*$")
NAME = re.compile(r"^[a-z0-9_]+$")

RULE_TEMPLATE = """\
title: TODO Short Title In Title Case
id: {uuid}
status: experimental
description: |
    TODO: what behaviour this detects and why it matters (one or two sentences).
references:
    - https://attack.mitre.org/techniques/TODO/
    - https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/TODO/TODO.md
author: {author}
date: {date}
tags:
    - attack.TODO_tactic
    - attack.tTODO
logsource:
    product: {platform}
    category: {category}
detection:
    selection:
        TODO_Field|contains: 'TODO'
    condition: selection
falsepositives:
    - "TODO: replace with real reasoning: which legitimate software, admin task or user
      habit produces this behaviour, and how you verified it against benign logs."
level: medium
"""

NOTE_TEMPLATE = """\
---
rule_id: {rule_id}
technique: TODO          # e.g. T1204.004
art_test_name: TODO      # Atomic Red Team test name
art_test_guid: TODO      # auto_generated_guid from the atomic YAML
---

# Emulation: {rule_id}

## Atomic Red Team test

- Technique: TODO
- Test: TODO (GUID `TODO`)

## Steps

1. TODO

## Expected telemetry

| Source | EventID | Key fields |
|--------|---------|------------|
| Sysmon | TODO | TODO |

## Capturing the true-positive fixture

1. On a Sysmon-enabled lab VM (`LAB-WIN11`, user `labuser`), run the atomic with
   Invoke-AtomicRedTeam.
2. Export the relevant Sysmon events as a JSON array (evtx_dump shape).
3. Strip or replace hostnames, usernames, SIDs and IPs (use `LAB-WIN11`, `labuser`,
   RFC 5737 addresses).
4. Save as `tests/{rule_id}/true_positive.json`.
"""


def scaffold(rule_id: str, platform: str, category: str, root: Path = ROOT) -> list[Path]:
    """Create the rule, test folder and emulation note. Returns the created paths."""
    if not RULE_ID.match(rule_id):
        raise ValueError(f"rule_id must be snake_case ([a-z0-9_]): {rule_id!r}")
    for label, value in (("platform", platform), ("category", category)):
        if not NAME.match(value):
            raise ValueError(f"{label} must be lowercase [a-z0-9_]: {value!r}")

    rule = root / "rules" / platform / category / f"{rule_id}.yml"
    tests = root / "tests" / rule_id
    note = root / "emulation" / f"{rule_id}.md"
    existing = [p for p in (rule, tests, note) if p.exists()]
    if existing or any(root.joinpath("rules").rglob(f"{rule_id}.yml")):
        where = ", ".join(str(p.relative_to(root)) for p in existing) or "rules/"
        raise FileExistsError(f"rule_id {rule_id!r} already in use: {where}")

    rule.parent.mkdir(parents=True, exist_ok=True)
    rule.write_text(
        RULE_TEMPLATE.format(
            uuid=uuid.uuid4(),
            author=AUTHOR,
            date=date.today().isoformat(),
            platform=platform,
            category=category,
        ),
        encoding="utf-8",
    )
    tests.mkdir(parents=True)
    (tests / ".gitkeep").touch()
    note.parent.mkdir(parents=True, exist_ok=True)
    note.write_text(NOTE_TEMPLATE.format(rule_id=rule_id), encoding="utf-8")
    return [rule, tests, note]


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns the process exit code."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("rule_id", help="snake_case ID shared by rule, tests and note")
    parser.add_argument("--platform", required=True, help="e.g. windows, linux, macos")
    parser.add_argument("--category", required=True, help="Sigma logsource category")
    args = parser.parse_args(argv)
    try:
        created = scaffold(args.rule_id, args.platform, args.category)
    except (ValueError, FileExistsError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    for path in created:
        print(f"created {path.relative_to(ROOT)}")
    print("next: write the detection, add TP/FP fixtures, fill the emulation note")
    return 0


if __name__ == "__main__":
    sys.exit(main())
