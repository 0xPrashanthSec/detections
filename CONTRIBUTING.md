# Contributing

Every rule ships with evidence that it works: a real attack log it fires on, a benign log it ignores, and
a documented way to reproduce the attack.

## Workflow

```bash
python scripts/new_rule.py <rule_id> --platform windows --category <sigma_category>
# write the detection, then the fixtures and the emulation note
./scripts/ci_local.sh
```

`rule_id` is snake_case. It is the rule file name, the test folder name and the emulation note name.

## Pre-submit checklist

- [ ] **No duplicate of SigmaHQ.** Searched [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) (`rules/`,
      `rules-emerging-threats/`, `rules-threat-hunting/`) for the same behaviour. Any overlap is listed under
      `related:` with the SigmaHQ rule ID, and the description says what this rule adds.
- [ ] **`sigma check` passes:** `sigma check --fail-on-error --fail-on-issues rules/` reports 0 issues.
- [ ] **Real true-positive log attached:** `tests/<rule_id>/true_positive.json`, captured from a lab run of
      the emulation (not hand-written), with the synthetic `_fixture_note` events removed.
- [ ] **False-positive log attached:** `tests/<rule_id>/false_positive.json`, containing benign activity
      close enough to the detection logic to prove the filters work.
- [ ] **False positives reasoned:** the `falsepositives:` section names concrete legitimate software, admin
      tasks or user habits, and how to tune for them. Never "Unlikely" or "Unknown".
- [ ] **Emulation note filled in:** `emulation/<rule_id>.md` has the ART technique, test name and GUID (no
      `TODO`), the steps, and the expected telemetry.
- [ ] **No client or employer data.** No real hostnames, usernames, domains, SIDs, IPs, file paths, tenant
      IDs or case details anywhere. Use `LAB-WIN11`, `labuser` and RFC 5737 addresses (`192.0.2.0/24`,
      `198.51.100.0/24`, `203.0.113.0/24`).

## Rule conventions (SigmaHQ style)

- `status: experimental` for new rules, with a fresh UUID `id`, `date` and `author`.
- Behaviour-based logic: no hashes, single IPs or single domains as the detection.
- Tags: one ATT&CK tactic (`attack.execution`) and at least one technique (`attack.t1204.004`).
- `references:` include the ATT&CK technique page and the Atomic Red Team test.
- Selection and filter naming: `selection_*`, `filter_main_*` (always-on exclusions), `filter_optional_*`
  (environment-specific exclusions).

## Capturing fixtures

On a Sysmon-enabled lab VM, run the atomic with Invoke-AtomicRedTeam. Export the relevant Sysmon events
with `wevtutil epl`, then convert and sanitise:

```bash
.tools/zircolite-venv/bin/python scripts/evtx_to_fixture.py capture.evtx \
  --event-id 1 --host <REAL-HOST> --user <real-user> -o tests/<rule_id>/true_positive.json
```

The script replaces the host, user and domain SIDs. Read the output before committing anyway.
