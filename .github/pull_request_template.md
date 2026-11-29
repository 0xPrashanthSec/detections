## What this detects

<!-- Behaviour, ATT&CK technique, and the Atomic Red Team test that reproduces it. -->

Rule ID(s):

## Pre-submit checklist

- [ ] No duplicate of SigmaHQ: searched SigmaHQ/sigma; any overlap is listed under `related:` and the description says what this adds
- [ ] `sigma check --fail-on-error --fail-on-issues rules/` passes
- [ ] Real true-positive log attached (`tests/<rule_id>/true_positive.json`, lab capture, no synthetic events)
- [ ] False-positive log attached (`tests/<rule_id>/false_positive.json`)
- [ ] False positives reasoned in `falsepositives:` (no "Unlikely" / "Unknown")
- [ ] Emulation note filled in (`emulation/<rule_id>.md`: ART test name + GUID, steps, expected telemetry)
- [ ] No client or employer data (only `LAB-WIN11`, `labuser`, RFC 5737 IPs)

## Local run

<!-- Paste the summary table from `python scripts/run_tests.py`. -->

```
```
