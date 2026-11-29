---
rule_id: proc_creation_win_hktl_sharp_impersonation
technique: T1134.001
art_test_name: TODO      # no upstream atomic runs SharpImpersonation yet (checked atomics/T1134.001, 2026-11-30)
art_test_guid: TODO
---

# Emulation: HackTool - SharpImpersonation Execution

## Upstream

This is my rule merged into SigmaHQ: [SigmaHQ/sigma#3823](https://github.com/SigmaHQ/sigma/pull/3823)
(upstream ID `f89b08d0-77ad-4728-817b-9b16c5a69c7a`, now at
`rules/windows/process_creation/proc_creation_win_hktl_sharp_impersonation.yml`). The detection logic
here is unchanged. This repo adds the false-positive reasoning, the fixtures and this emulation note.

## Atomic Red Team test

- Techniques: [T1134.001 Token Impersonation/Theft](https://attack.mitre.org/techniques/T1134/001/),
  [T1134.003 Make and Impersonate Token](https://attack.mitre.org/techniques/T1134/003/)
- Atomic: **none upstream yet.** [atomics/T1134.001](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1134.001/T1134.001.md)
  covers named pipe impersonation, SeDebugPrivilege token duplication, NSudo, Bad Potato and Juicy Potato,
  but nothing runs SharpImpersonation. Until an atomic exists, use the manual steps below. The
  `art_test_*` fields stay `TODO` so the coverage report keeps flagging the gap.

## Steps (manual)

On an isolated lab VM (`LAB-WIN11`) with Sysmon installed and logging EventID 1:

1. Build SharpImpersonation from source ([S3cur3Th1sSh1t/SharpImpersonation](https://github.com/S3cur3Th1sSh1t/SharpImpersonation))
   on the lab VM. Don't download prebuilt binaries. Expect Defender to flag it; add a lab-only exclusion
   for the build folder.
2. Log `labuser` on interactively (a second session) so that a token is available to steal.
3. From an elevated prompt, run each usage the rule covers:

   ```
   SharpImpersonation.exe list
   SharpImpersonation.exe user:LAB-WIN11\labuser binary:"C:\Windows\System32\cmd.exe"
   SharpImpersonation.exe user:LAB-WIN11\labuser technique:ImpersonateLoggedOnuser
   ```

   Skip the `shellcode:` variant unless you have a benign shellcode stub hosted on an RFC 5737 lab address.
4. Copy the binary to `C:\Users\Public\svchelper.exe` and rerun one command, to show that a renamed copy
   is still caught via `OriginalFileName` and the argument syntax.

## Expected telemetry

| Source | EventID | Key fields |
|--------|---------|------------|
| Sysmon | 1 (ProcessCreate) | `Image` ends `\SharpImpersonation.exe` (or renamed), `OriginalFileName` = `SharpImpersonation.exe`, `CommandLine` has `user:` with `binary:` / `shellcode:` / `technique:`, `IntegrityLevel` = `High` |
| Sysmon | 1 | Child process (e.g. `cmd.exe`) whose `User` is the impersonated account, not the operator |
| Security | 4624 / 4648 | Possible logon events for the impersonated account, depending on technique |

## Capturing the real true-positive fixture

```powershell
wevtutil epl Microsoft-Windows-Sysmon/Operational C:\lab\sharpimp.evtx `
  "/q:*[System[(EventID=1) and TimeCreated[timediff(@SystemTime) <= 900000]]]"
```

```bash
.tools/zircolite-venv/bin/python scripts/evtx_to_fixture.py sharpimp.evtx \
  --event-id 1 --host <REAL-VM-HOSTNAME> --user <real-username> \
  -o tests/proc_creation_win_hktl_sharp_impersonation/true_positive.json
python scripts/run_tests.py
```

Before committing, read the JSON and remove anything identifying that the script missed (IPs other than
RFC 5737 ones, domain names, real account names inside `user:` arguments).
