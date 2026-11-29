---
rule_id: registry_set_clickfix_runmru_suspicious_command
technique: T1204.004
art_test_name: TODO      # exact test name from atomics/T1204.004/T1204.004.yaml
art_test_guid: TODO      # auto_generated_guid of that test
---

# Emulation: ClickFix Suspicious Command Written To RunMRU

## Atomic Red Team test

- Technique: [T1204.004 Malicious Copy and Paste](https://attack.mitre.org/techniques/T1204/004/)
- Atomic: [atomics/T1204.004](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1204.004/T1204.004.md), test `TODO` (GUID `TODO`)
- Companion rule: [proc_creation_win_powershell_clickfix_captcha_comment](proc_creation_win_powershell_clickfix_captcha_comment.md) (same atomic, process side)

## What the atomic does

1. Writes the "pasted" command to the Run dialog history, as Explorer does after Win+R:
   - Key: `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`
   - Value: `z`
   - Data: `cmd.exe /c powershell -w hidden -nop -c "Start-Process calc.exe" # I am not a robot - reCAPTCHA Verification ID 4721\1`
2. Runs that command, which starts `calc.exe` as a harmless payload.

## Expected telemetry

| Source | EventID | Key fields |
|--------|---------|------------|
| Sysmon | 13 (RegistryEvent, SetValue) | `TargetObject` = `HKU\<SID>\...\Explorer\RunMRU\z`, `Details` = the command plus `\1` |
| Sysmon | 13 | `TargetObject` = `...\RunMRU\MRUList`, `Details` = ordering letters (must **not** match) |

Sysmon reports the hive as `HKU\<SID>`, not `HKCU`, which is why the rule matches on `\Software\...\RunMRU`
without a hive prefix. In a real ClickFix intrusion `Image` is `explorer.exe`. When the atomic writes the
key itself, `Image` is the PowerShell host. The rule does not depend on `Image`.

## Capturing the real true-positive fixture

Prerequisites: an isolated Windows 11 lab VM named `LAB-WIN11`, local user `labuser`, Sysmon installed with a
config that logs EventID 13 for `\CurrentVersion\Explorer\RunMRU` (SwiftOnSecurity and Olaf Hartong's
sysmon-modular both do), and [Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam).

```powershell
# 1. Prepare and run the atomic
Invoke-AtomicTest T1204.004 -TestGuids <GUID> -ShowDetailsBrief
Invoke-AtomicTest T1204.004 -TestGuids <GUID> -GetPrereqs
$start = Get-Date
Invoke-AtomicTest T1204.004 -TestGuids <GUID>

# 2. Export only Sysmon EventID 1 and 13 from the last 15 minutes
wevtutil epl Microsoft-Windows-Sysmon/Operational C:\lab\clickfix.evtx `
  "/q:*[System[(EventID=1 or EventID=13) and TimeCreated[timediff(@SystemTime) <= 900000]]]"

# 3. Clean up
Invoke-AtomicTest T1204.004 -TestGuids <GUID> -Cleanup
```

Copy `clickfix.evtx` to the repo host (it is git-ignored outside `tests/`), then convert and strip the
hostname and username:

```bash
.tools/zircolite-venv/bin/python scripts/evtx_to_fixture.py clickfix.evtx \
  --event-id 13 --host <REAL-VM-HOSTNAME> --user <real-username> \
  -o tests/registry_set_clickfix_runmru_suspicious_command/true_positive.json
python scripts/run_tests.py
```

Before committing, read the JSON. Look for any IPs other than RFC 5737 ones, domain names, and any other
identifiers. Delete the `_fixture_note` placeholder events.
