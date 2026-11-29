---
rule_id: proc_creation_win_powershell_clickfix_captcha_comment
technique: T1204.004
art_test_name: TODO      # exact test name from atomics/T1204.004/T1204.004.yaml
art_test_guid: TODO      # auto_generated_guid of that test
---

# Emulation: ClickFix PowerShell Hidden Window With Fake CAPTCHA Comment

## Atomic Red Team test

- Technique: [T1204.004 Malicious Copy and Paste](https://attack.mitre.org/techniques/T1204/004/)
- Atomic: [atomics/T1204.004](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1204.004/T1204.004.md), test `TODO` (GUID `TODO`)
- Companion rule: [registry_set_clickfix_runmru_suspicious_command](registry_set_clickfix_runmru_suspicious_command.md) (same atomic, registry side)

## What the atomic does

Runs:

```
cmd.exe /c powershell -w hidden -nop -c "Start-Process calc.exe" # I am not a robot - reCAPTCHA Verification ID 4721
```

`cmd.exe` doesn't treat `#` as special, so it passes the whole tail, comment included, to PowerShell. The
comment shows up in `powershell.exe`'s own command line. PowerShell ignores it at runtime. In the Run
dialog, the user only sees the "I am not a robot" text at the end.

## Expected telemetry

| Source | EventID | Key fields |
|--------|---------|------------|
| Sysmon | 1 (ProcessCreate) | `Image` = `cmd.exe`, `CommandLine` = full lure (must **not** match: not PowerShell) |
| Sysmon | 1 | `Image` = `...\powershell.exe`, `OriginalFileName` = `PowerShell.EXE`, `CommandLine` contains `-w hidden`, `#` and `robot`/`reCAPTCHA Verification`, `ParentImage` = `cmd.exe` |
| Sysmon | 1 | `Image` = `calc.exe` (payload, not detected by this rule) |

The SigmaHQ rule `d487ed4a` requires `ParentImage` to be `explorer.exe`. In this chain PowerShell's parent is
`cmd.exe`, and under Invoke-AtomicRedTeam the whole chain's parent is the PowerShell host. This rule
deliberately does not check the parent.

## Capturing the real true-positive fixture

Use the same run as the registry rule (see
[registry_set_clickfix_runmru_suspicious_command.md](registry_set_clickfix_runmru_suspicious_command.md)):
run the atomic with Invoke-AtomicRedTeam on the Sysmon-enabled `LAB-WIN11` VM, then export EventID 1 and 13
with `wevtutil epl`. Then:

```bash
.tools/zircolite-venv/bin/python scripts/evtx_to_fixture.py clickfix.evtx \
  --event-id 1 --host <REAL-VM-HOSTNAME> --user <real-username> \
  -o tests/proc_creation_win_powershell_clickfix_captcha_comment/true_positive.json
python scripts/run_tests.py
```

Before committing, read the JSON and remove anything identifying that the script missed (IPs other than
RFC 5737 ones, domain names, file paths containing real names).
