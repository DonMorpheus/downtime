# Downtime Tools — A/B Verification Harness & Standalone BOF Runner

This directory holds the test/verification tooling for the `downdate` BOF:

| File | Purpose |
|---|---|
| `ab_poc_loop.py` | Repeatable A/B downgrade/rollback loop (`stage` → reboot → verify → `rollback` → reboot → verify → `unlock`) with JSON and log evidence |
| `pack_dd.py` | `pack_dd(...)` helper packing arguments exactly as `downdate.c` reads them via `BeaconDataParse` |
| `bof_runner/coff_runner.c` | Source of a small x64 Windows COFF loader that maps `.o` sections in one `VirtualAlloc` block and runs `go()` |
| `bof_runner/coff_runner.exe` | Prebuilt x64 COFF loader (compile from `coff_runner.c` if you want your own build) |
| `bof_runner/run_bof_w11.py` | Uploads BOF + arguments over SSH, runs as a SYSTEM Task Scheduler job, polls output, cleans up |

**No standalone `build_msi.py` script is shipped here.** MSI generation is built directly into **Maelstrom teamserver** (`wrap.BuildMsi`) and exposed via MOP (`mop.py payload --format msi [--fileless]`) and the GUI Payload dialog (`MSI`).

---

## 1. A/B PoC verification loop (`ab_poc_loop.py`)

`ab_poc_loop.py` runs repeatable downgrade verification cycles on a Windows lab VM — by default **without a live C2 session** — by driving `downdate.x64.o` over SSH + a Task Scheduler job as `SYSTEM` (`tools/bof_runner/`). The `.o` is XOR-encrypted with a random 16-byte key in transit (so AV on-access scanning does not quarantine the object file on upload); `coff_runner.exe` decrypts it **only in RAM** before mapping.

Per round it performs:
1. Snapshot target file version, SHA-256 and OS build (`before`).
2. `downdate stage` (`Pending.xml` + `poqexec`) → reboot → snapshot + verify version and hash changed (`downgrade_verified`) → optional `--poc-cmd`.
3. `downdate rollback` (restore pre-downgrade backup) → reboot → verify exact original version and SHA-256 (`rollback_verified`) → optional `--poc-cmd`.
4. Cleans stale `PoqexecCmdline` and runs `downdate unlock` so Windows Update is healthy after testing.

### Usage

```bash
python3 tools/ab_poc_loop.py \
  --target 'C:\Windows\System32\drivers\clfs.sys' \
  --ssh-host <ssh-alias-or-user@ip> \
  --ssh-key ~/.ssh/<lab-key> \
  --bof bof/ObjectFiles/downdate.x64.o \
  --rounds 1 \
  --evidence-dir ./ab_evidence \
  --poc-cmd 'cmd /c ver'
```

Outputs per-round `result.json`, BOF stdout logs (`stage_bof.log`, `rollback_bof.log`, `unlock_bof.log`) and `summary.json`. Only run on disposable lab VMs (snapshot first).

Note: `ab_poc_loop.py` relies on `stage --src auto` picking an older revision in WinSxS on the target. On hosts where WinSxS only has the current revision (`source == destination`), use the Maelstrom wrapper `downdate stage --src <older_file>` (as described in the top-level `README.md`) or pass a specific source path.

---

## 2. Standalone COFF runner (`bof_runner/`)

Why a separate runner? Some EDRs kill long-lived C2 processes or quarantine `.o` files uploaded to disk, and large collectors prefer a full 1 MB main-thread stack over a small worker-thread stack. `coff_runner.exe` runs on a fresh local process's main thread, started by Task Scheduler as `SYSTEM`.

Features:
- Maps COFF `.o` sections into a single `VirtualAlloc(RWX)` block with import slots appended (REL32 always in range).
- Handles x64 relocations: `REL32` (`type 4`), `ADDR64` (`type 1`), `ADDR32NB` (`type 3`), `DIR32` (`type 2`).
- Resolves `__imp_DLL$Func` via `LoadLibraryA` / `GetProcAddress`, implements `BeaconDataParse`, `BeaconDataInt`, `BeaconDataShort`, `BeaconDataLength`, `BeaconDataExtract`, `BeaconPrintf`, `BeaconIsAdmin` (output written and flushed to a result file per line).
- Optional 5th argument: 32-char hex XOR key to decrypt the `.o` **in memory** before parsing its COFF header.
- Prints `[RUNNER] go() returned cleanly` and terminates itself cleanly.

Build from source (MinGW on Linux):
```bash
x86_64-w64-mingw32-gcc -O2 -o coff_runner.exe coff_runner.c
```

Run a BOF manually over SSH:
```bash
# Pack arguments matching ddown/down stage: cmd, flags, timeout, bdir, odir, count, sbuild, ubr, pairs...
python3 -c "
import sys; sys.path.insert(0, 'tools')
from pack_dd import pack_dd
# cmd=0 (info)
open('/tmp/dd_args.bin', 'wb').write(pack_dd(0))
# cmd=1 (stage): pack_dd(1, flags, timeout, bdir, '', [('auto', r'C:\Windows\System32\drivers\clfs.sys')])
"
python3 tools/bof_runner/run_bof_w11.py \
  bof/ObjectFiles/downdate.x64.o /tmp/dd_args.bin \
  --ssh-host <ssh-alias> --ssh-key ~/.ssh/<key> \
  --user SYSTEM --timeout 60
```

### Argument layout (`pack_dd.py`)
`pack_dd(cmd, flags=0, timeout=5, bdir="", odir="", pairs=None, sbuild="", ubr=0)` packs:
1. `int32 cmd` (`0=info, 1=stage, 2=rollback, 3=collect, 4=spoof, 5=lockdown, 6=unlock`)
2. `int32 flags` (`F_REBOOT=1`, `F_DRYRUN=2`, `F_COHERENT=4`, `F_FORCE=8`, `F_NO_TI_START=16`, `F_RESTORE_VER=32`, `F_COL_FIND=512`, `F_COL_ALL=1024`, ...)
3. `int32 timeout` (reboot timeout seconds)
4. length-prefixed `bdir` (NUL-terminated UTF-8, `<L` byte length)
5. length-prefixed `odir`
6. `int32 count` (number of pairs)
7. length-prefixed `sbuild` (string field: `--find` pattern for collect, build number for spoof)
8. `int32 ubr` (for spoof)
9. `count` × (`src`, `dst`) string pairs

The whole payload is prefixed with a 4-byte `<L` total byte length (the format `InlineExecute` / `BeaconDataParse` expects).
