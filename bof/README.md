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
downdate collect (--preset NAME [--preset ...] | --file SPEC... | --find PAT) [--all] [--list] [--batch-size N]
                 [--include S] [--exclude S] [--only-ext .sys,.dll] [--max-size MB] [--lib DIR] [--skip-existing]
                 [--outdir DIR] [--no-download] [--keep-staging] [--threaded]
                 (presets incl. top100 = 100 curated files & top100-* slices + byovd; --list plan-only 0 writes;
                  serialized batches; per-batch staging cleanup; SHA-256 verified loot + MANIFEST.sha256 lib)
downdate spoof   (--build NUM --ubr NUM | --restore) [--dry-run] --confirm
downdate lockdown [--soft] [--stop-services] [--dry-run] --confirm
downdate unlock  [--light] [--clear-pending] [--dry-run] --confirm
```

All BOF output is emitted through `CALLBACK_OUTPUT` (never `CALLBACK_ERROR`), so refused actions or validation failures do not abort `InlineExecute` or mark tasks as crashed.

See top-level `../README.md` for detailed flag semantics and safety notes.
