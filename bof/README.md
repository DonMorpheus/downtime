# downdate BOF

Pure-C x64 Coffee Object File (`.o`) for Maelstrom / CoffeeLdr-compatible loaders (`BeaconData*`, `BeaconPrintf`, `BeaconIsAdmin`, `DLL$Func` imports — imports resolve via `LoadLibrary`/`GetProcAddress`).

## Build

```bash
make            # uses x86_64-w64-mingw32-gcc; strips and runs tools/bof_audit.py if present
```

## Commands summary

```
downdate info
downdate presets
downdate stage   (--preset kernel|kernel-suite|afd|hv|credguard|sk | --file DST [--src SRC] | --pair SRC=DST)
                 [--coherent|--no-coherent] [--force] [--dry-run] [--backup-dir DIR]
                 [--no-ti-start] [--reboot] [--reboot-timeout SEC] --confirm
downdate rollback [--backup-dir DIR] [--reboot] [--reboot-timeout SEC] --confirm
downdate collect [--preset lpe-drivers|core|kernel|afd|clfs | --file NAME_OR_PATH... | --find PATTERN] [--all] [--outdir DIR] [--no-download]
                 (bare --file names auto-resolved; --all pulls all WinSxS/DriverStore versions; SHA-256 verified download)
downdate spoof   (--build NUM --ubr NUM | --restore) [--dry-run] --confirm
downdate lockdown [--soft] [--stop-services] [--dry-run] --confirm
downdate unlock  [--light] [--clear-pending] [--dry-run] --confirm
```

All BOF output is emitted through `CALLBACK_OUTPUT` (never `CALLBACK_ERROR`), so refused actions or validation failures do not abort `InlineExecute` or mark tasks as crashed.

See top-level `../README.md` for detailed flag semantics and safety notes.
