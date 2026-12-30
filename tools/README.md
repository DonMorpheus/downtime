# Manual MSI Packer (`build_msi.py`)

Standalone Python CLI that turns any Windows x64 `.exe` into an installable Windows Installer `.msi` on Linux — no Windows box or Visual Studio required.

## Dependencies

- `x86_64-w64-mingw32-gcc` (MinGW-w64 cross compiler)
- `wixl` and `msibuild` (from Debian/Kali packages `wixl`, `libwixl` / `msitools` — package `msitools` supplies `msibuild`)

Both global (`/usr/bin`) and rootless local installs (`~/.local/msitools/usr/bin` with libraries in `~/.local/msitools/usr/lib/x86_64-linux-gnu`) are auto-detected. Without root, packages can be fetched and extracted with `apt-get download` + `dpkg -x`.

## Usage

```bash
python3 build_msi.py agent.exe -o payload.msi
python3 build_msi.py agent.exe -o lab.msi --per-user --args "-silent"
```

| Flag | Description |
|---|---|
| `-o, --out` | Output `.msi` path (default: `<input>.msi`) |
| `--product-name` | MSI `ProductName` (default: `Windows Module Update`) |
| `--manufacturer` | MSI `Manufacturer` (default: `Contoso Systems`) |
| `--dir-name` | Install folder name created under AppData for the package support file |
| `--temp-prefix` | Filename prefix in `%TEMP%` for the extracted EXE |
| `--args` | Command-line arguments passed to the launched EXE |
| `--per-user` | Per-user install scope (`perUser` + `LocalAppDataFolder`) — works without admin |
| `--cc` | Explicit path to `x86_64-w64-mingw32-gcc` |

## How it works

1. Compiles a tiny, pure-`kernel32` CustomAction DLL (no CRT imports, no `DllMain` CRT startup — safe inside the Windows Installer service process) that embeds your payload bytes in `.data` XOR-encoded with a fresh 16-byte key per build, with `.text` restored to a normal executable code section.
2. On install, the exported `RunPayload` function decodes the bytes, writes them to `%TEMP%\<prefix><pid>_<tick>.exe`, launches them via `CreateProcessA` with `bInheritHandles=FALSE` and `CREATE_NO_WINDOW`, and returns `ERROR_SUCCESS` immediately — `msiexec` never waits on the payload process or its pipes.
3. Builds a complete, CAB-compressed MSI skeleton with `wixl` and sets the exact `CustomAction` table row (`Type=1`, `Source=CaDll`, `Target=RunPayload`) with `msibuild`. The CustomAction is sequenced right after `InstallInitialize` in `InstallExecuteSequence`, so it runs during silent installs (`msiexec /i payload.msi /qn`).

## Run on target

```bat
msiexec /i payload.msi /qn /norestart
```

Per-machine packages (default) require an elevated token. Use `--per-user` for non-elevated installs.

## Note on antivirus / EDR

On machines with active EDR/AV (for example Bitdefender Anti-Tamper / on-access scanning), the **MSI package and its CustomAction install cleanly (`EXITCODE=0`)**, while execution of an unsigned C2 implant extracted to `%TEMP%` may still be blocked or scanned on write. For AV-resistant execution, adapt the DLL stub to run the payload from memory instead of writing an `.exe` to disk.
