# Downtime

**Windows Update unpatch, lockdown & recovery toolkit — plus a standalone MSI payload packer for Linux.**

`Downtime` is a pure-C Coffee BOF (with Maelstrom MOP + GUI Python wrappers) for controlling Windows Update and component versions on authorized lab / red-team targets, together with a small cross-platform tool to wrap any Windows `.exe` into an installable `.msi`.

Built around three ideas:
1. **Unpatch only what you need, coherently.** Downgrade specific drivers/DLLs (or kernel suites) through the real Windows servicing channel (`Pending.xml` + `poqexec` at boot) — without mixing component revisions from different cumulative updates.
2. **Keep it downgraded, and always be able to come back.** Strong lockdown of Windows Update that survives `WaaSMedicSvc` repair, paired with a multi-layer failsafe **`unlock`** that restores Windows Update **even when our own backup files are gone**.
3. **Collect vulnerable binaries and package payloads cleanly.** Pull target drivers/DLLs straight into your C2 loot store, and build `.msi` files on Linux with a fast, non-blocking CustomAction DLL.

---

## Contents

| Path | What |
|---|---|
| `bof/src/downdate.c` | Pure-C COFF BOF (no CRT, `DLL$Func` imports, `CALLBACK_OUTPUT` only) |
| `bof/downdate.py` | Maelstrom wrapper (works via MOP Python script loader and GUI Script Manager) |
| `bof/ObjectFiles/downdate.x64.o` | Prebuilt x64 BOF |
| `bof/makefile` | MinGW-w64 build (auto-runs `tools/bof_audit.py` when inside a Maelstrom tree) |
| `tools/build_msi.py` | Standalone CLI `.msi` packer (wraps any x64 `.exe` with a CustomAction DLL) |

---

## 1. BOF `downdate` — commands and flags

### `downdate info`
Prints registry `CurrentBuild`/`UBR`, `RtlGetVersion` (true `ntoskrnl` build), admin elevation, VBS/DeviceGuard status, `TrustedInstaller` start type, `Start` values for Windows Update services and any active `NoAutoUpdate` policy.

### `downdate stage` — stage an unpatch / component downgrade
```text
downdate stage (--preset NAME | --file DST [--src SRC] | --pair SRC=DST) [flags]
```
Presets: `kernel`, `kernel-suite`, `afd`, `hv`, `credguard`, `sk` (list with `downdate presets`).

| Flag | Effect |
|---|---|
| `--src auto\|PATH` | `auto` (default) picks oldest revision from `C:\Windows\WinSxS`. If `SRC` is an existing file on the operator machine, wrapper uploads it first. |
| `--coherent` / `--no-coherent` | Require **one shared WinSxS revision across the whole file group** (default ON for multi-file presets — avoids mixing `ntoskrnl`/`ci.dll`/drivers from different cumulative updates). |
| `--force` | Allow per-file oldest fallback (mixed-revision risk), source version >= destination, or VBS override. |
| `--dry-run` | Validate plan and versions — writes **nothing** to disk or registry. |
| `--backup-dir DIR` | Backup directory (default `C:\ProgramData\downdate\backup`; existing backups are **never overwritten**). |
| `--no-ti-start` | Do not change `TrustedInstaller` service start type. |
| `--reboot` / `--reboot-timeout SEC` | Reboot after staging (**OFF by default** — files change only at boot through `poqexec`). |
| `--confirm` | Required for real (non-dry-run) staging. |

### `downdate rollback` — revert staged files
```text
downdate rollback [--backup-dir DIR] [--reboot] [--reboot-timeout SEC] --confirm
```
Restores backup copies via a new `Pending.xml` and also restores the previous `TrustedInstaller` start type. Supports `--dry-run`.

### `downdate collect` — pull drivers/DLLs into loot
```text
downdate collect [--preset lpe-drivers|core|kernel|afd|clfs | --file PATH...] [--outdir DIR] [--no-download]
```
Copies files from target (e.g. after a downgrade) to local staging and, when run through the MOP wrapper, pulls them into teamserver loot via native `download`. Useful for building a library of vulnerable driver/DLL versions and reusing them later with `--src`.

### `downdate spoof` — registry build spoof (cosmetic)
```text
downdate spoof --build NUM --ubr NUM [--dry-run] --confirm
downdate spoof --restore --confirm
```
Sets `CurrentBuild`, `CurrentBuildNumber` and `UBR` in `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` (originals saved once for `--restore`). Affects `winver` and registry readers; **`RtlGetVersion` still reports the real kernel build**.

### `downdate lockdown` — hard block of Windows Update
```text
downdate lockdown [--soft] [--stop-services] [--dry-run] --confirm
```
- Default (**HARD**): `Start=4` in registry for `wuauserv`, `UsoSvc`, `WaaSMedicSvc`, `BITS`, `DoSvc` (+ `uhssvc` if present), `ChangeServiceConfig(SERVICE_DISABLED)` over SCM so it takes effect **immediately** (registry-only writes don't update SCM's cached start type!), ACL `Deny` on service registry keys (write values / create subkeys / delete), and policies `AU\NoAutoUpdate=1` + `AUOptions=1`.
- Does **not** block `ControlService(STOP)` by default (session-safe); opt in with `--stop-services`.
- `--soft` skips the registry ACL `Deny`.

### `downdate unlock` — failsafe multi-layer restore
```text
downdate unlock [--light] [--clear-pending] [--dry-run] --confirm
```
Works **without our own backup files** and against other blockers:
1. Opens service keys with `WRITE_DAC|READ_CONTROL`; if denied, takes ownership (`WRITE_OWNER` with `SeTakeOwnershipPrivilege`, or `SetNamedSecurityInfo`) to `SYSTEM`.
2. Writes a fresh valid **clean DACL** (Full Control for `SYSTEM` and `Administrators`, read for `Everyone`) — removing all `Deny` ACEs and repairing even broken or empty DACLs (an empty DACL blocks everyone on Windows). Restores original key owner from backup if available (`--light` skips owner restore).
3. Restores `Start` via **both** registry and SCM `ChangeServiceConfig` with **read-back verification** and retries (a backup value of `4` is never kept).
4. Ensures `TrustedInstaller` is not left disabled.
5. Cleans blocking policies (`NoAutoUpdate`, `AUOptions`, `SetDisableUXWUAccess`, `DisableWindowsUpdateAccess`) and reports WSUS policy presence without touching domain WSUS settings.
6. Checks `wuaueng.dll`, `wuapi.dll`, `WaaSMedicSvc.dll` (`MZ` header) and restores them from `*_BAK.dll` / `.bak` / `.old` if another blocker renamed them.
7. Re-enables key WU / UpdateOrchestrator / WaaSMedic scheduled tasks, trigger-starts core services and prints a final **`PASS` / `PARTIAL`** summary.
8. `--clear-pending` additionally removes `PoqexecCmdline` and `PendingXmlIdentifier` (cancels a staged Pending.xml before reboot).

---

## Building the BOF

Requirements: `x86_64-w64-mingw32-gcc`, `python3` (optional `tools/bof_audit.py` from Maelstrom for CoffeeLdr COFF auditing).

```bash
cd bof
make            # builds ObjectFiles/downdate.x64.o
```

Load `bof/downdate.py` in Maelstrom:
- **GUI:** Script Manager → Load Script → `downdate.py`, then run `downdate info` etc. in a session console.
- **MOP:** `mop.py script load /path/to/downdate.py`, then:
  ```bash
  python3 tools/mop.py task <SID> downdate info
  python3 tools/mop.py task <SID> downdate stage --preset afd --dry-run
  python3 tools/mop.py task <SID> downdate lockdown --confirm
  python3 tools/mop.py task <SID> downdate unlock --confirm
  ```

---

## 2. Manual MSI packer (`tools/build_msi.py`)

Build an `.msi` from any Windows x64 `.exe` directly on Linux (requires MinGW-w64 and `wixl` + `msibuild` from `msitools`/`wixl`):

```bash
python3 tools/build_msi.py agent.exe -o payload.msi
# or non-elevated per-user install scope:
python3 tools/build_msi.py agent.exe -o lab.msi --per-user
```

Details and flags: see [`tools/README.md`](tools/README.md).

On target:
```bat
msiexec /i payload.msi /qn /norestart
```

Verified: packages install cleanly (`EXITCODE=0`, `RunPayload` returns `1` in MSI logs) and the extracted payload runs in the background after `msiexec` exits.

---

## Safety & OPSEC notes (read before testing)

- **Authorized labs only.** Use on machines you own or are explicitly permitted to test.
- **Snapshot your VM.** Downgrading system binaries is done at boot before services start — a bad component mix can stop a host from booting. `--coherent` and the dry-run gates exist to reduce this risk, not eliminate it.
- **Backups before reboot.** For any downgrade that requires a reboot, stage your rollback path (persistence / secondary access) first.
- **EDR / Anti-Tamper reality:**
  - Mass changes to service start types and service-key ACLs are a classic anti-update / ransomware precursor pattern. On endpoints with strong Anti-Tamper (e.g. Bitdefender), EDR may kill the process performing `lockdown` or block loading a DLL containing an unmasked C2 payload. Run `unlock` from a separate/external access channel if the `lockdown` process is killed.
  - EDR on-access scanning can block unsigned EXE files written to `%TEMP%` even after a successful MSI install. `build_msi.py` and our BOF keep tooling clean; AV evasion of the payload itself depends on your payload profile and target EDR.

---

## Credits & References

- **Windows Downdate** — Alon Leviev / SafeBreach Labs (`0xDeku`), *Windows Downdate: Downgrade Attacks Using Windows Updates* (BH USA 2024 / DEF CON 32): https://github.com/0xDeku/Windows-Downdate — reference for servicing XML/Pending.xml structure. See `NOTICE` (BSD-3-Clause).
- **Sordum Windows Update Blocker** — "Protect Service Settings" service ACL protection concept: https://www.sordum.org/9470/windows-update-blocker-v1-8/
- Community Windows Update disablers (service/policy coverage): https://github.com/tsgrgo/windows-update-disabler
- **msitools** (`wixl`, `msibuild`): https://gitlab.gnome.org/GNOME/msitools

## License

MIT — see `LICENSE` and `NOTICE` for third-party credits and BSD-3-Clause attribution.

*For security research and authorized testing only.*
