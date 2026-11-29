# detections

[![CI](https://github.com/0xPrashanthSec/detections/actions/workflows/ci.yml/badge.svg)](https://github.com/0xPrashanthSec/detections/actions/workflows/ci.yml)

Detection-as-code for Windows threats, written as [Sigma](https://sigmahq.io) rules. CI checks every rule
before it merges:

1. **Lint:** `sigma check` with zero validation issues.
2. **Convert:** to **KQL** (Microsoft Defender XDR / Sentinel) and **ES|QL** (Elastic, ECS). The queries are
   kept as CI artifacts.
3. **Test:** the rule must fire on a true-positive attack log and stay silent on a false-positive benign
   log. Logs are Sysmon events, replayed with [Zircolite](https://github.com/wagga40/Zircolite). No SIEM
   needed.
4. **Trace:** the rule links to its ATT&CK technique and to the [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
   test that reproduces it.
5. **Map:** an ATT&CK Navigator layer is generated from the rule tags.

## Run it locally

```bash
./scripts/bootstrap.sh          # project-local venvs: sigma-cli + backends, Zircolite (nothing global)
source .venv/bin/activate
./scripts/ci_local.sh           # ruff → pytest → sigma check → convert → fixture tests → coverage
```

Python 3.12+. Individual steps: `python scripts/run_tests.py`, `./scripts/convert.sh`,
`python scripts/coverage.py`.

## Rule index

<!-- RULE_INDEX:START -->
| Rule | Level | ATT&CK | Atomic Red Team test |
|------|-------|--------|----------------------|
| [HackTool - SharpImpersonation Execution](rules/windows/process_creation/proc_creation_win_hktl_sharp_impersonation.yml) | high | [T1134.001](https://attack.mitre.org/techniques/T1134/001/), [T1134.003](https://attack.mitre.org/techniques/T1134/003/) | [T1134.001](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1134.001/T1134.001.md): TODO (`TODO`) |
| [ClickFix PowerShell Hidden Window With Fake CAPTCHA Comment](rules/windows/process_creation/proc_creation_win_powershell_clickfix_captcha_comment.yml) | high | [T1204.004](https://attack.mitre.org/techniques/T1204/004/) | [T1204.004](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1204.004/T1204.004.md): TODO (`TODO`) |
| [ClickFix Suspicious Command Written To RunMRU](rules/windows/registry_set/registry_set_clickfix_runmru_suspicious_command.yml) | medium | [T1204.004](https://attack.mitre.org/techniques/T1204/004/) | [T1204.004](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1204.004/T1204.004.md): TODO (`TODO`) |
<!-- RULE_INDEX:END -->

## ATT&CK coverage

- [Open the coverage layer in ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/#layerURL=https%3A%2F%2Fraw.githubusercontent.com%2F0xPrashanthSec%2Fdetections%2Fmain%2Fdocs%2Fcoverage%2Fattack_navigator_layer.json)
- Raw layer: [`docs/coverage/attack_navigator_layer.json`](docs/coverage/attack_navigator_layer.json). Each
  technique's score is the number of rules covering it.

## Layout

```
rules/<platform>/<category>/<rule_id>.yml   Sigma rule
tests/<rule_id>/true_positive.json          attack events (must fire)
tests/<rule_id>/false_positive.json         benign events (must not fire)
emulation/<rule_id>.md                      ART test, steps, expected telemetry, capture procedure
scripts/                                    harness, coverage, scaffolder, converters (+ tests)
```

Rule, test folder and emulation note share one snake_case `rule_id`. The scripts pair them by that ID,
with no lookup table. Start a new rule with:

```bash
python scripts/new_rule.py <rule_id> --platform windows --category process_creation
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the pre-submit checklist.

## How the pieces fit

| Stage | Tool | Notes |
|-------|------|-------|
| Lint | `sigma check --fail-on-issues` | sigma-cli 3.1.0, pySigma 1.5.1 |
| KQL | `sigma convert -t kusto -p microsoft_xdr` | `DeviceProcessEvents` / `DeviceRegistryEvents` |
| ES\|QL | `sigma convert -t esql -p ecs_windows --disable-pipeline-check` | see limitations |
| Fixture tests | Zircolite 4.9.0, `--pipeline sysmon` | runs in its own venv (needs pySigma 2.x) |
| Coverage | `scripts/coverage.py` | Navigator layer format 4.5, Enterprise |

**Why Zircolite and not Chainsaw:** Zircolite runs native Sigma YAML through pySigma and the official Sysmon
pipeline, so the fixture tests evaluate the same rule logic that `sigma check` and the converters see,
including every modifier (`windash`, `contains|all`...). Chainsaw is fast, but it has its own Sigma
implementation and its own field-mapping file, so a rule could pass in Chainsaw and behave differently in a
SIEM.

## Known limitations

- **Fixtures are synthetic for now.** Events marked `"_fixture_note": "synthetic - replace with lab capture"`
  follow the real Sysmon schema but were not captured from a live host. Each emulation note explains how to
  replace them with a real capture.
- **ES|QL case sensitivity.** The `esql` backend adds `.caseless` for `process.executable`, but it emits plain
  `LIKE` on `process.command_line` and `winlog.event_data.Details`. ES|QL `LIKE` is case-sensitive, so in
  Elastic, mixed-case evasions such as `-WindowStyle Hidden` may slip past the lowercase patterns. KQL
  `contains` and the Zircolite tests are case-insensitive.
- **No ES|QL pipeline is declared for `esql`.** In sigma-cli 3.1.0, `ecs_windows` is the correct ECS mapping,
  but it only declares the other Elastic backends. That's why the pipeline check is disabled.
