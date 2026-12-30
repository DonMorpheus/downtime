/*
 * coff_runner.c — standalone x86_64 COFF BOF runner (Windows EXE, MinGW-w64).
 *
 * Loads a .o COFF object, maps sections into ONE RWX block (so REL32 relocations
 * always reach import slots), resolves DLL$Func imports and __imp_Beacon* symbols,
 * applies x64 relocations (ADDR64/DIR64, REL32, ADDR32NB, DIR32) and calls go(args, len).
 *
 * Usage:
 *   coff_runner.exe <bof.o> <args.bin> <output.txt>
 * (args.bin should be in Maelstrom BeaconData buffer format: uint32 size prefix + packed fields).
 *
 * All BOF BeaconPrintf(CALLBACK_OUTPUT, ...) text is written to <output.txt> and flushed per line,
 * so even if EDR terminates the runner afterwards, output up to that point is already on disk.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>

#pragma pack(push, 1)
typedef struct {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
} COFF_HDR;

typedef struct {
    uint8_t  Name[8];
    uint32_t VirtualSize;
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;
} SEC_HDR;

typedef struct {
    uint32_t VirtualAddress;
    uint32_t SymbolTableIndex;
    uint16_t Type;
} REL_ENTRY;

typedef struct {
    union {
        uint8_t  ShortName[8];
        struct { uint32_t Zeroes; uint32_t Offset; } LongName;
    } Name;
    uint32_t Value;
    int16_t  SectionNumber;
    uint16_t Type;
    uint8_t  StorageClass;
    uint8_t  NumberOfAuxSymbols;
} SYM_ENTRY;
#pragma pack(pop)

/* Minimal datap mirror matching Demon's ObjectApi layout */
typedef struct { char *original; char *buffer; int length; int size; } RUN_DATAP;

static HANDLE g_logFile = INVALID_HANDLE_VALUE;
#define LOGS(s) log_write((s), strlen(s))

static void log_write(const char *s, size_t n) {
    if (g_logFile != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(g_logFile, s, (DWORD)n, &w, NULL);
        FlushFileBuffers(g_logFile);
    }
}

typedef struct { void *ptr; int length; int size; char *original; char *buffer; } DP_LAYOUT;
/* Keep exact layout compatible with BOF's datap {char* original, char* buffer; int length, size} */

static void __cdecl my_DataParse(void *pv, char *buf, int size) {
    RUN_DATAP *p = (RUN_DATAP *)pv;
    p->original = buf;
    p->buffer = buf + 4;
    p->length = size - 4;
    p->size = size - 4;
}

static int __cdecl my_DataInt(void *pv) {
    RUN_DATAP *p = (RUN_DATAP *)pv;
    int v = 0;
    if (p->length >= 4) { memcpy(&v, p->buffer, 4); p->buffer += 4; p->length -= 4; }
    return v;
}

static short __cdecl my_DataShort(void *pv) {
    RUN_DATAP *p = (RUN_DATAP *)pv;
    short v = 0;
    if (p->length >= 2) { memcpy(&v, p->buffer, 2); p->buffer += 2; p->length -= 2; }
    return v;
}

static int __cdecl my_DataLength(void *pv) {
    return ((RUN_DATAP *)pv)->length;
}

static char *__cdecl my_DataExtract(void *pv, int *size) {
    RUN_DATAP *p = (RUN_DATAP *)pv;
    if (p->length < 4) { if (size) *size = 0; return NULL; }
    int n = 0;
    memcpy(&n, p->buffer, 4);
    if (n < 0 || n + 4 > p->length) { if (size) *size = 0; return NULL; }
    char *r = p->buffer + 4;
    p->buffer += 4 + n;
    p->length -= 4 + n;
    if (size) *size = n;
    return r;
}

static void __cdecl my_Printf(int type, const char *fmt, ...) {
    (void)type;
    char stackbuf[8192];
    va_list ap;
    va_start(ap, fmt);
    int n = _vsnprintf(stackbuf, sizeof(stackbuf) - 1, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n > (int)sizeof(stackbuf) - 1) n = (int)sizeof(stackbuf) - 1;
    stackbuf[n] = 0;
    log_write(stackbuf, (size_t)n);
}

static BOOL __cdecl my_IsAdmin(void) {
    /* Check elevation via token (simplified: member of admins SID) */
    BOOL isAdmin = FALSE;
    PSID adminSid = NULL;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0,0,0,0,0,0, &adminSid)) {
        CheckTokenMembership(NULL, adminSid, &isAdmin);
        FreeSid(adminSid);
    }
    return isAdmin;
}

static void *resolve_beacon(const char *name) {
    if (strcmp(name, "BeaconDataParse") == 0) return (void*)my_DataParse;
    if (strcmp(name, "BeaconDataInt") == 0) return (void*)my_DataInt;
    if (strcmp(name, "BeaconDataShort") == 0) return (void*)my_DataShort;
    if (strcmp(name, "BeaconDataLength") == 0) return (void*)my_DataLength;
    if (strcmp(name, "BeaconDataExtract") == 0) return (void*)my_DataExtract;
    if (strcmp(name, "BeaconPrintf") == 0) return (void*)my_Printf;
    if (strcmp(name, "BeaconIsAdmin") == 0) return (void*)my_IsAdmin;
    return NULL;
}

static void enable_backup_priv(void) {
    HANDLE tok = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) {
        TOKEN_PRIVILEGES tp;
        memset(&tp, 0, sizeof(tp));
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if (LookupPrivilegeValueA(NULL, "SeBackupPrivilege", &tp.Privileges[0].Luid))
            AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
        CloseHandle(tok);
    }
}
static int read_whole(const char *path, unsigned char **out, DWORD *out_size) {
    enable_backup_priv();
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD sz = GetFileSize(h, NULL);
    unsigned char *buf = (unsigned char *)HeapAlloc(GetProcessHeap(), 0, sz + 16);
    if (!buf) { CloseHandle(h); return 0; }
    DWORD r = 0;
    if (sz > 0) ReadFile(h, buf, sz, &r, NULL);
    CloseHandle(h);
    *out = buf; *out_size = r;
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: coff_runner.exe <bof.o> <args.bin> <output.txt>\n");
        return 2;
    }
    g_logFile = CreateFileA(argv[3], GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_logFile == INVALID_HANDLE_VALUE) return 3;

    unsigned char *coff = NULL, *argsbuf = NULL;
    DWORD coff_len = 0, args_len = 0;
    if (!read_whole(argv[1], &coff, &coff_len)) {
        char eb[600]; int n = snprintf(eb, sizeof(eb), "[RUNNER] cannot read BOF file '%s' (gle=%lu)\n", argv[1], (unsigned long)GetLastError());
        log_write(eb, n); return 4;
    }
    if (!read_whole(argv[2], &argsbuf, &args_len)) {
        char eb[600]; int n = snprintf(eb, sizeof(eb), "[RUNNER] cannot read ARGS file '%s' (gle=%lu)\n", argv[2], (unsigned long)GetLastError());
        log_write(eb, n); return 4;
    }

    char abuf[160]; int an = snprintf(abuf, sizeof(abuf), "[RUNNER] argc=%d a4len=%d\n", argc, (argc >= 5 && argv[4]) ? (int)strlen(argv[4]) : -1);
    log_write(abuf, an);
    /* Optional XOR key hex (16 bytes = 32 hex chars) decrypting BOF in RAM */
    if (argc >= 5 && argv[4] && strlen(argv[4]) == 32) {
        unsigned char key[16];
        for (int i = 0; i < 16; i++) {
            unsigned int v = 0;
            sscanf(argv[4] + 2 * i, "%2x", &v);
            key[i] = (unsigned char)v;
        }
        for (DWORD i = 0; i < coff_len; i++) coff[i] ^= key[i % 16];
        LOGS("[RUNNER] XOR decrypt applied (key arg present)\n");
    }


    COFF_HDR *fh = (COFF_HDR *)coff;
    if (fh->Machine != 0x8664) {
        LOGS("[RUNNER] unsupported Machine (need x64)\n");
        return 5;
    }

    unsigned int nsec = fh->NumberOfSections;
    SEC_HDR *secs = (SEC_HDR *)(coff + 20 + fh->SizeOfOptionalHeader);
    SYM_ENTRY *syms = (SYM_ENTRY *)(coff + fh->PointerToSymbolTable);
    unsigned int nsym = fh->NumberOfSymbols;
    unsigned char *strtab = (unsigned char *)(coff + fh->PointerToSymbolTable + nsym * sizeof(SYM_ENTRY));

    /* Compute single-block layout for all sections + import slot area */
    size_t off = 0;
    size_t *sec_off = (size_t *)calloc(nsec + 1, sizeof(size_t));
    for (unsigned int i = 0; i < nsec; i++) {
        sec_off[i] = off;
        size_t rsz = secs[i].SizeOfRawData;
        if (rsz < secs[i].VirtualSize) rsz = secs[i].VirtualSize;
        if (rsz == 0) rsz = 16;
        off += (rsz + 15) & ~(size_t)15;
    }
    size_t slot_base_off = (off + 15) & ~(size_t)15;
    size_t total_size = slot_base_off + (size_t)(nsym + 4) * sizeof(void *);

    unsigned char *block = (unsigned char *)VirtualAlloc(NULL, total_size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!block) {
        LOGS("[RUNNER] VirtualAlloc failed\n");
        return 6;
    }
    memset(block, 0, total_size);

    unsigned char **sec_ptr = (unsigned char **)calloc(nsec + 2, sizeof(unsigned char *));
    for (unsigned int i = 0; i < nsec; i++) {
        sec_ptr[i + 1] = block + sec_off[i];
        if (secs[i].SizeOfRawData > 0 && secs[i].PointerToRawData + secs[i].SizeOfRawData <= coff_len) {
            memcpy(sec_ptr[i + 1], coff + secs[i].PointerToRawData, secs[i].SizeOfRawData);
        }
    }
    void **slots = (void **)(block + slot_base_off);
    

    char errbuf[1024];
    /* Build clean per-symbol resolved address table in one pass (unique slot per symbol for simplicity) */
    void **sym_addr = (void **)calloc(nsym, sizeof(void *));
    for (unsigned int i = 0; i < nsym; i++) {
        SYM_ENTRY *s = &syms[i];
        if (s->SectionNumber > 0 && s->SectionNumber <= nsec) {
            sym_addr[i] = sec_ptr[s->SectionNumber] + s->Value;
            continue;
        }
        char namebuf[512];
        if (s->Name.LongName.Zeroes == 0) strncpy(namebuf, (char *)strtab + s->Name.LongName.Offset, sizeof(namebuf) - 1);
        else { memcpy(namebuf, s->Name.ShortName, 8); namebuf[8] = 0; }
        namebuf[sizeof(namebuf) - 1] = 0;

        void *fn_addr = NULL;
        char *inner = (strncmp(namebuf, "__imp_", 6) == 0) ? namebuf + 6 : namebuf;
        char *dollar = strchr(inner, '$');
        if (dollar) {
            char dllname[64], funcname[256];
            size_t dl = (size_t)(dollar - inner); if (dl >= sizeof(dllname)) dl = sizeof(dllname) - 1;
            memcpy(dllname, inner, dl); dllname[dl] = 0;
            size_t fl = strlen(dollar + 1); if (fl >= sizeof(funcname)) fl = sizeof(funcname) - 1;
            memcpy(funcname, dollar + 1, fl); funcname[fl] = 0;

            HMODULE hm = LoadLibraryA(dllname);
            if (!hm) hm = LoadLibraryA((snprintf(errbuf, sizeof(errbuf), "%s.dll", dllname), errbuf));
            if (hm) fn_addr = (void *)GetProcAddress(hm, funcname);
        } else if (strncmp(inner, "Beacon", 6) == 0) {
            fn_addr = resolve_beacon(inner);
        } else {
            fn_addr = (void *)GetProcAddress(GetModuleHandleA(NULL), inner);
        }
        slots[i] = fn_addr;
        /* __imp_ symbols refer to pointer-to-function slot; non-imp bare undefined refer to function directly */
        sym_addr[i] = (strncmp(namebuf, "__imp_", 6) == 0) ? (void *)&slots[i] : fn_addr;
    }

    /* Apply relocations */
    for (unsigned int si = 0; si < nsec; si++) {
        unsigned short nrel = secs[si].NumberOfRelocations;
        if (nrel == 0 || secs[si].PointerToRelocations == 0) continue;
        REL_ENTRY *rels = (REL_ENTRY *)(coff + secs[si].PointerToRelocations);
        for (unsigned short ri = 0; ri < nrel; ri++) {
            REL_ENTRY *r = &rels[ri];
            if (r->SymbolTableIndex >= nsym) continue;
            unsigned char *pos = sec_ptr[si + 1] + r->VirtualAddress;
            uint64_t saddr = (uint64_t)sym_addr[r->SymbolTableIndex];
            if (r->Type == 0) continue;
            if (r->Type == 1) { /* ADDR64 */
                uint64_t add = *(uint64_t *)pos;
                *(uint64_t *)pos = saddr + add;
            } else if (r->Type == 4) { /* REL32 */
                int32_t add = *(int32_t *)pos;
                int64_t val = (int64_t)(saddr + (uint64_t)(int64_t)add) - (int64_t)((uint64_t)pos + 4);
                *(int32_t *)pos = (int32_t)val;
            } else if (r->Type == 3) { /* ADDR32NB */
                int32_t add = *(int32_t *)pos;
                *(uint32_t *)pos = (uint32_t)((uint64_t)(int64_t)(saddr + (uint64_t)(int64_t)add) - (uint64_t)block);
            } else if (r->Type == 2) { /* DIR32 */
                int32_t add = *(int32_t *)pos;
                *(uint32_t *)pos = (uint32_t)(saddr + (uint64_t)(int64_t)add);
            }
        }
    }

    /* Find go symbol */
    void (*entry_go)(char *, int) = NULL;
    for (unsigned int i = 0; i < nsym; i++) {
        char namebuf[16];
        if (syms[i].Name.LongName.Zeroes == 0) continue;
        memcpy(namebuf, syms[i].Name.ShortName, 8);
        namebuf[8] = 0;
        if (strcmp(namebuf, "go") == 0 || strcmp(namebuf, "_go") == 0) {
            entry_go = (void (*)(char *, int))sym_addr[i];
            break;
        }
    }
    if (!entry_go) {
        LOGS("[RUNNER] symbol 'go' not found\n");
        return 7;
    }

    LOGS("[RUNNER] calling go()...\n");
    entry_go((char *)argsbuf, (int)args_len);
    LOGS("[RUNNER] go() returned cleanly\n");
    CloseHandle(g_logFile);
    /* Terminate process so runner never hangs after BOF completion */
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}
