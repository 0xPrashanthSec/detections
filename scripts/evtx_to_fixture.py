"""Convert a Sysmon .evtx export into a sanitised JSON-array fixture for run_tests.py.

Run with the Zircolite venv, which ships the ``evtx`` parser::

    .tools/zircolite-venv/bin/python scripts/evtx_to_fixture.py capture.evtx
        --event-id 1 --event-id 13 --host REALHOST --user realuser
        -o tests/<rule_id>/true_positive.json

Output events have the same evtx_dump shape as the fixtures (``Event.System`` /
``Event.EventData``). Every occurrence of each ``--host`` / ``--user`` value (any case)
becomes ``LAB-WIN11`` / ``labuser``, and user SIDs become a dummy SID. Review the output
for IPs and other identifiers before committing; this does not catch everything.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

LAB_HOST = "LAB-WIN11"
LAB_USER = "labuser"
DUMMY_SID = "S-1-5-21-1000000000-2000000000-3000000000-1001"
USER_SID = re.compile(r"S-1-5-21-\d+-\d+-\d+-\d+")


def sanitise(text: str, hosts: list[str], users: list[str]) -> str:
    """Replace real host names, user names and domain SIDs in serialised JSON text."""
    for value, lab in [(h, LAB_HOST) for h in hosts] + [(u, LAB_USER) for u in users]:
        text = re.sub(re.escape(value), lab, text, flags=re.IGNORECASE)
    return USER_SID.sub(DUMMY_SID, text)


def read_events(path: Path, event_ids: set[int]) -> list[dict[str, Any]]:
    """Parse an EVTX file and keep the records whose EventID is in ``event_ids``."""
    from evtx import PyEvtxParser  # only available in the Zircolite venv

    events = []
    for record in PyEvtxParser(str(path)).records_json():
        event = json.loads(record["data"])
        eid = event["Event"]["System"]["EventID"]
        eid = int(eid["#text"]) if isinstance(eid, dict) else int(eid)
        if not event_ids or eid in event_ids:
            events.append(event)
    return events


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns the process exit code."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("evtx", type=Path)
    parser.add_argument("-o", "--output", type=Path, required=True)
    parser.add_argument("--event-id", type=int, action="append", default=[], dest="event_ids")
    parser.add_argument("--host", action="append", default=[], help="real hostname to replace")
    parser.add_argument("--user", action="append", default=[], help="real username to replace")
    args = parser.parse_args(argv)

    events = read_events(args.evtx, set(args.event_ids))
    if not events:
        print("ERROR: no matching events in the EVTX file", file=sys.stderr)
        return 1
    text = sanitise(json.dumps(events, indent=2, ensure_ascii=False), args.host, args.user)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text + "\n", encoding="utf-8")
    print(f"wrote {len(events)} event(s) to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
