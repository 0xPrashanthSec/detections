"""Fixture test harness: run every Sigma rule against its TP and FP Sysmon JSON fixtures.

Rules and fixtures are paired by ``rule_id`` (the rule file stem)::

    rules/<platform>/<category>/<rule_id>.yml
    tests/<rule_id>/true_positive.json    -> must produce >= 1 hit
    tests/<rule_id>/false_positive.json   -> must produce 0 hits

The engine is Zircolite, run from its own venv. It converts native Sigma YAML via
pySigma with the ``sysmon`` pipeline (``process_creation`` -> ``EventID=1``,
``registry_set`` -> ``EventID=13``...). Fixtures are JSON arrays of events in
``evtx_dump`` shape (``Event.System.*`` / ``Event.EventData.*``); Zircolite flattens
``Event.EventData.Image`` to ``Image``, which is the Sysmon field name Sigma expects.

Exit code is 0 only if every rule passes.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ZIRCOLITE_DIR = Path(os.environ.get("ZIRCOLITE_DIR", ROOT / ".tools" / "zircolite"))
ZIRCOLITE_PYTHON = Path(
    os.environ.get("ZIRCOLITE_PYTHON", ROOT / ".tools" / "zircolite-venv" / "bin" / "python")
)
TP_FILE = "true_positive.json"
FP_FILE = "false_positive.json"


class EngineError(RuntimeError):
    """Zircolite failed to run (bad rule, bad fixture, missing install)."""


@dataclass
class Result:
    """Outcome of testing one rule against its fixtures."""

    rule_id: str
    tp_hits: int | None = None
    fp_hits: int | None = None
    error: str | None = None

    @property
    def passed(self) -> bool:
        """A rule passes when it fires on TP, stays silent on FP, and nothing errored."""
        return self.error is None and bool(self.tp_hits) and self.fp_hits == 0


def discover_rules(rules_dir: Path) -> list[Path]:
    """Return all rule files under ``rules_dir``, sorted for stable output."""
    return sorted(rules_dir.rglob("*.yml"))


def check_engine() -> None:
    """Fail early with a clear message if Zircolite is not installed."""
    if not (ZIRCOLITE_DIR / "zircolite.py").is_file() or not ZIRCOLITE_PYTHON.is_file():
        raise EngineError(
            f"Zircolite not found (dir={ZIRCOLITE_DIR}, python={ZIRCOLITE_PYTHON}). "
            "Run ./scripts/bootstrap.sh or set ZIRCOLITE_DIR / ZIRCOLITE_PYTHON."
        )


def count_hits(rule: Path, fixture: Path) -> int:
    """Run Zircolite with one rule over one JSON-array fixture; return matched events."""
    with tempfile.TemporaryDirectory(prefix="zircolite-") as tmp:
        outfile = Path(tmp) / "detections.json"
        cmd = [
            str(ZIRCOLITE_PYTHON),
            str(ZIRCOLITE_DIR / "zircolite.py"),
            "--events", str(fixture),
            "--json-array-input",
            "--ruleset", str(rule),
            "--pipeline", "sysmon",
            "--outfile", str(outfile),
            "--logfile", str(Path(tmp) / "zircolite.log"),
            "--quiet",
        ]  # fmt: skip
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0 or not outfile.is_file():
            lines = [" ".join(ln.split()) for ln in (proc.stderr + proc.stdout).splitlines()]
            tail = list(dict.fromkeys(ln for ln in lines if ln))[-3:]  # dedupe, keep order
            raise EngineError(f"zircolite exit {proc.returncode}: {' | '.join(tail)}")
        detections = json.loads(outfile.read_text(encoding="utf-8"))
    return sum(int(d.get("count", 0)) for d in detections)


def evaluate(rule: Path, tests_dir: Path) -> Result:
    """Test one rule against ``tests/<rule_id>/`` fixtures."""
    result = Result(rule_id=rule.stem)
    folder = tests_dir / rule.stem
    if not folder.is_dir():
        result.error = f"missing test folder {folder.relative_to(tests_dir.parent)}/"
        return result
    for name in (TP_FILE, FP_FILE):
        if not (folder / name).is_file():
            result.error = f"missing fixture {name}"
            return result
    try:
        result.tp_hits = count_hits(rule, folder / TP_FILE)
        result.fp_hits = count_hits(rule, folder / FP_FILE)
    except EngineError as exc:
        result.error = str(exc)
    return result


def reason(result: Result) -> str:
    """Human-readable failure reason (empty string when the rule passed)."""
    if result.error:
        return result.error
    if not result.tp_hits:
        return "true_positive.json produced 0 hits"
    if result.fp_hits:
        return f"false_positive.json produced {result.fp_hits} hit(s)"
    return ""


def render_table(results: list[Result]) -> str:
    """Render the summary table: rule_id, TP hits, FP hits, PASS/FAIL, reason."""
    rows = [("rule_id", "TP hits", "FP hits", "result", "reason")]
    for r in results:
        rows.append(
            (
                r.rule_id,
                "-" if r.tp_hits is None else str(r.tp_hits),
                "-" if r.fp_hits is None else str(r.fp_hits),
                "PASS" if r.passed else "FAIL",
                reason(r),
            )
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    lines = ["  ".join(cell.ljust(w) for cell, w in zip(row, widths, strict=True)) for row in rows]
    lines.insert(1, "  ".join("-" * w for w in widths))
    return "\n".join(line.rstrip() for line in lines)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns the process exit code."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rules-dir", type=Path, default=ROOT / "rules")
    parser.add_argument("--tests-dir", type=Path, default=ROOT / "tests")
    args = parser.parse_args(argv)

    try:
        check_engine()
    except EngineError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    rules = discover_rules(args.rules_dir)
    if not rules:
        print(f"ERROR: no rules found under {args.rules_dir}", file=sys.stderr)
        return 2

    results = [evaluate(rule, args.tests_dir) for rule in rules]
    print(render_table(results))
    failed = [r for r in results if not r.passed]
    print(f"\n{len(results) - len(failed)}/{len(results)} rules passed")
    for r in failed:  # GitHub Actions annotation, harmless elsewhere
        print(f"::error title=Fixture test failed::{r.rule_id}: {reason(r)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
