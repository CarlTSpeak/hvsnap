/*!
    @file   hvctl.cpp

    @brief  hvsnap user-mode controller (freeze-test build, NPT trigger).

    @details
    Drives the hvsnap kernel driver's guest-invisible freeze-at-RIP primitive:

      1. Resolve the target: --pid or --name; absolute --rip, or --module+--offset.
      2. VirtualAllocEx a "park stub" page (EB FE = jmp $) in the target.
      3. ARM the driver with {pid, rip, parkStubVa}. The DRIVER installs an NPT
         execute-trap on the target page (No-Execute in the nested page tables) --
         no bytes are modified in the target, so self-checksums pass, and the
         guest cannot see or remove the trap.
      4. Poll QUERY for the hit. On hit the driver has redirected the hitting
         thread's RIP to the park stub.
      5. Suspend EVERY thread in the target (consistent freeze).
      6. Wait for the operator, then RESTORE: fix the parked thread(s) RIP back to
         the target, DISARM (driver restores the NPT), resume all threads, free
         the stub.

    This build validates the freeze primitive; the full Pinscan-format memory
    snapshot (Op1) and debugger hand-off (Op2) are layered on once freeze is
    proven.

    Build (x64). Run ELEVATED (needs the driver device + full process access).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <tlhelp32.h>
#include <cstdio>
#include <vector>
#include <string>
#include <conio.h>

#include "..\\hvsnap\\hvsnap_ioctl.h"
#include "snapshot.h"

static_assert(HVSNAP_STATE_V1_SIZE == 56u, "HVSNAP_STATE_V1_SIZE must match StolenTsc end");
static_assert(HVSNAP_STATE_V2_SIZE == 240u, "HVSNAP_STATE_V2_SIZE must match HitCr8 end");
static_assert(HVSNAP_STATE_V2_SIZE < sizeof(HVSNAP_STATE), "HVSNAP_STATE v3 fields must extend v2");

namespace
{

std::string Narrow(const std::wstring& w)
{
    if (w.empty()) { return std::string(); }
    int n = WideCharToMultiByte(CP_ACP, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_ACP, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

struct Options
{
    DWORD Pid = 0;
    std::wstring ProcName;
    std::wstring ModuleName;
    unsigned long long Rip = 0;
    unsigned long long Offset = 0;
    bool HaveRip = false;
    bool HaveOffset = false;
    unsigned TimeoutSec = 60;
    std::wstring OutDir;         // snapshot output base dir (default: cwd)
    std::wstring Prefix = L"hv"; // snapshot tag prefix
    int HoldSec = -1;            // freeze/debug: hold N s instead of waiting for Enter (-1 = Enter)
    std::wstring LaunchPath;     // if set: CreateProcess(CREATE_SUSPENDED) then arm before 1st instruction
    std::wstring LaunchArgs;     // (launch) command-line arguments passed to the launched exe
    bool Launch = false;

    // Conditional trigger (--when <reg><op><imm>, optional &mask) + --skip N.
    bool HaveWhen = false;
    unsigned WhenReg = 0;        // x86 GP index 0..15
    unsigned WhenOp = 0;         // HVSNAP_OP_*
    unsigned WhenSize = 8;       // operand width in bytes
    unsigned long long WhenImm = 0;
    unsigned long long WhenMask = 0;
    unsigned long long HitSkip = 0;
    std::wstring WhenText;       // original expression, for display
    bool Cloak = false;          // hide the freeze gap from the target's RDTSC/RDTSCP
    unsigned RecheckMs = 250;    // poll RECHECK (move the VA trap after COW) every N ms; 0 = off
    unsigned RecheckFailures = 5; // stop RECHECK polling after N failed calls in a row (0 = never); a success restarts the count
    bool KeepFrozen = false;     // (snapshot) stay frozen after the dump instead of auto-thawing
    bool TerminateAfter = false; // (snapshot/freeze) terminate the target after the clean thaw
    bool Handoff = false;        // (snapshot) after the dump, hand off to a debugger at the RIP
    bool NoExt3 = false;         // (snapshot) skip the v3 sidecar (snapshot.ext3.json)
    unsigned RingMb = 256;       // (trace) driver capture-ring size in MB
    int DurationSec = -1;        // (trace) seconds to trace (-1 = until Enter)
    unsigned long long MaxRecords = 0; // (trace) stop after N records (0 = unlimited)
};

void PrintUsage()
{
    wprintf(
        L"hvctl (NPT freeze-at-RIP)  --  freeze a process at an exact RIP\n\n"
        L"Usage:\n"
        L"  hvctl <freeze|snapshot> --pid <N> --rip <0xADDR> [options]\n"
        L"  hvctl <freeze|snapshot> --name <proc.exe> --module <mod.dll> --offset <0xN> [options]\n"
        L"  hvctl <freeze|snapshot> --launch \"<path.exe>\" --rip <0xADDR> [options]\n\n"
        L"Modes:\n"
        L"  freeze     freeze at the RIP, wait for Enter, then thaw\n"
        L"  snapshot   freeze at the RIP, write a Pinscan-format snapshot, then thaw\n"
        L"  debug      freeze at the RIP (thread suspended AT the RIP, trap removed),\n"
        L"             wait while you attach a debugger, then resume on Enter\n"
        L"  trace      log a register sample on every (optionally --when-gated) hit of the RIP\n"
        L"             WITHOUT freezing; stream to a .bin, then 'trace-tocsv' to CSV\n\n"
        L"Options:\n"
        L"  --pid N            target process id\n"
        L"  --name proc.exe    target by image name (first match)\n"
        L"  --launch \"exe\"     launch the exe SUSPENDED, arm the trap, then resume\n"
        L"                     (race-free way to catch init code that runs at startup)\n"
        L"  --args \"...\"       (launch) command-line arguments to pass to the launched exe\n"
        L"  --module mod.dll   module to resolve --offset against (in the target)\n"
        L"  --rip 0xADDR       absolute runtime address to break at\n"
        L"  --offset 0xN       offset from the module base\n"
        L"  --timeout N        seconds to wait for the hit (default 60)\n"
        L"  --out DIR          snapshot output base dir (default: current dir)\n"
        L"  --prefix NAME      snapshot tag prefix (default: hv)\n"
        L"  --when EXPR        conditional trigger: only freeze when EXPR holds at the RIP,\n"
        L"                     e.g. --when rcx==0x5  |  --when \"r10&0xff!=0\"  (ops: == != < > <= >=)\n"
        L"  --when-size N      operand width in bytes for --when (1/2/4/8, default 8)\n"
        L"  --skip N           skip the first N matching hits before freezing (default 0)\n"
        L"  --cloak            hide the freeze gap from the target's RDTSC/RDTSCP (anti-timing).\n"
        L"                     RDTSC is intercepted guest-wide until 'hvctl cloak-off' or unload.\n"
        L"  --recheck-ms N     while waiting, poll RECHECK every N ms: when the trapped page was\n"
        L"                     copy-on-written (an in-place unpacker), move the execute trap to the\n"
        L"                     page's new frame (default 250; 0 = off)\n"
        L"  --recheck-failures N  stop RECHECK polling after N failed calls in a row (default 5;\n"
        L"                     0 = never stop): the target's own unpacking makes single calls fail\n"
        L"                     for a moment, which is not the target having exited\n"
        L"  --keep-frozen      (snapshot) stay frozen after the dump (thaw on Enter) instead of\n"
        L"                     auto-resuming; combine with --hold N to stay frozen N seconds.\n"
        L"  --terminate-after  after the snapshot and clean thaw, TERMINATE the target process\n"
        L"                     instead of letting it continue running.\n"
        L"  --no-ext3          (snapshot) skip the v3 extended sidecar (snapshot.ext3.json); the\n"
        L"                     v2 sidecar (snapshot.ext.json) is always written.\n"
        L"  --handoff          (snapshot) after the dump, hand off to a debugger AT the RIP\n"
        L"                     (removes the NPT trap, restores the RIP) -- snapshot + debug in one.\n"
        L"  --out FILE         (trace) output .bin path (default: trace.bin)\n"
        L"  --ring-mb N        (trace) driver capture-ring size in MB (default: 256)\n"
        L"  --duration N       (trace) seconds to trace (default: until a key is pressed)\n"
        L"  --max-records N    (trace) stop after N records (default: unlimited)\n\n"
        L"Commands:\n"
        L"  hvctl cloak-off              remove TSC cloaking (undo --cloak) w/o unloading the driver\n"
        L"  hvctl trace-tocsv IN OUT     convert a captured trace .bin to CSV\n\n"
        L"Run elevated. Load the driver first (load-hvsnap.ps1).\n");
}

unsigned long long ParseHex(const wchar_t* s)
{
    return _wcstoui64(s, nullptr, 0);
}

// Map a register name to its x86 GP encoding index (0..15). Returns false if unknown.
bool RegNameToIndex(const std::wstring& n, unsigned* out)
{
    static const wchar_t* kRegs[16] = {
        L"rax", L"rcx", L"rdx", L"rbx", L"rsp", L"rbp", L"rsi", L"rdi",
        L"r8",  L"r9",  L"r10", L"r11", L"r12", L"r13", L"r14", L"r15"
    };
    for (unsigned i = 0; i < 16; ++i)
    {
        if (n == kRegs[i]) { *out = i; return true; }
    }
    return false;
}

// Parse a --when expression: <reg>[&<mask>]<op><imm>, op in {==,!=,<=,>=,<,>}.
// Fills opt.WhenReg/WhenOp/WhenImm/WhenMask. Returns false on syntax error.
bool ParseWhen(const std::wstring& exprIn, Options& opt)
{
    // strip spaces so `rcx == 5` and `rcx==5` both work
    std::wstring e;
    for (wchar_t c : exprIn) { if (c != L' ' && c != L'\t') e += c; }
    if (e.empty()) { return false; }

    // operator: find the two-char forms first, then single-char
    static const struct { const wchar_t* s; unsigned op; } kOps[] = {
        { L"==", HVSNAP_OP_EQ }, { L"!=", HVSNAP_OP_NE },
        { L"<=", HVSNAP_OP_ULE }, { L">=", HVSNAP_OP_UGE },
        { L"<",  HVSNAP_OP_ULT }, { L">",  HVSNAP_OP_UGT },
    };
    size_t opPos = std::wstring::npos; size_t opLen = 0; unsigned op = 0;
    for (const auto& k : kOps)
    {
        size_t p = e.find(k.s);
        if (p != std::wstring::npos && (opPos == std::wstring::npos || p < opPos))
        {
            opPos = p; opLen = wcslen(k.s); op = k.op;
        }
    }
    if (opPos == std::wstring::npos) { return false; }

    std::wstring lhs = e.substr(0, opPos);
    std::wstring rhs = e.substr(opPos + opLen);
    if (lhs.empty() || rhs.empty()) { return false; }

    // lhs = <reg>[&<mask>]
    std::wstring regName = lhs;
    unsigned long long mask = 0;
    size_t amp = lhs.find(L'&');
    if (amp != std::wstring::npos)
    {
        regName = lhs.substr(0, amp);
        mask = _wcstoui64(lhs.substr(amp + 1).c_str(), nullptr, 0);
    }
    unsigned reg = 0;
    if (!RegNameToIndex(regName, &reg)) { return false; }

    opt.WhenReg = reg;
    opt.WhenOp = op;
    opt.WhenMask = mask;
    opt.WhenImm = _wcstoui64(rhs.c_str(), nullptr, 0);
    opt.WhenText = exprIn;
    opt.HaveWhen = true;
    return true;
}

DWORD FindPidByName(const std::wstring& name)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) { return 0; }

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe))
    {
        do
        {
            if (_wcsicmp(pe.szExeFile, name.c_str()) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

unsigned long long FindModuleBase(DWORD pid, const std::wstring& moduleName)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) { return 0; }

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    unsigned long long base = 0;
    if (Module32FirstW(snap, &me))
    {
        do
        {
            if (_wcsicmp(me.szModule, moduleName.c_str()) == 0)
            {
                base = reinterpret_cast<unsigned long long>(me.modBaseAddr);
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return base;
}

std::vector<DWORD> EnumThreadIds(DWORD pid)
{
    std::vector<DWORD> ids;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) { return ids; }

    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te))
    {
        do
        {
            if (te.th32OwnerProcessID == pid) { ids.push_back(te.th32ThreadID); }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return ids;
}

//
// For the console control handler. hvctl's cleanup does not run when hvctl is
// interrupted (Ctrl+C, a closing console, logoff, shutdown), and the trap's
// page lock is charged to the target: left armed, it is the one thing in this
// tool that can bugcheck the host (F's review of PR 7, round 3). The handler
// disarms first, by IOCTL, then releases the target as the release path does.
//
// What each cover is for (F's review of 2c876f2, round 4). A target that exits
// while hvctl is alive is covered by the driver's process-exit callback only.
// hvctl dying without its cleanup is covered by the driver's IRP_MJ_CLEANUP on
// its last handle. Neither of those moves a parked thread or ends a launched
// target: only this handler does, and only for an interrupt hvctl sees.
//
// The handler runs on a thread of its own. It acts on the same handles cleanup
// closes and the same stub cleanup frees, so both hold g_CtrlLock for as long
// as they use them, and the handler clears the globals once it has acted.
//
static CRITICAL_SECTION g_CtrlLock;
static bool g_CtrlLockReady = false;    // the lock is initialized and may be taken
static HANDLE g_CtrlDevice = INVALID_HANDLE_VALUE;
static HANDLE g_CtrlProcess = nullptr;
static DWORD g_CtrlPid = 0;
static unsigned long long g_CtrlRip = 0;
static unsigned long long g_CtrlParkStub = 0;
static bool g_CtrlLaunched = false;
static bool g_CtrlKeepParkStub = false;
static std::vector<DWORD> g_CtrlFrozenTids;

static bool IsTidInList(const std::vector<DWORD>& list, DWORD tid)
{
    for (DWORD id : list) { if (id == tid) { return true; } }
    return false;
}

static void ReleaseTargetForInterrupt()
{
    DWORD r = 0;
    if (!g_CtrlLockReady) { return; }
    EnterCriticalSection(&g_CtrlLock);
    if (g_CtrlDevice == INVALID_HANDLE_VALUE && g_CtrlProcess == nullptr)
    {
        LeaveCriticalSection(&g_CtrlLock);
        return;
    }
    wprintf(L"\n[!] Interrupted: disarming.\n");
    if (g_CtrlDevice != INVALID_HANDLE_VALUE &&
        !DeviceIoControl(g_CtrlDevice, HVSNAP_IOCTL_DISARM, nullptr, 0, nullptr, 0, &r, nullptr))
    {
        wprintf(L"[!] DISARM failed (err %lu): the driver may still hold its lock on the target's page. "
                L"The target is left alone; unload the driver while the target is still alive.\n", GetLastError());
        LeaveCriticalSection(&g_CtrlLock);
        return;
    }
    if (g_CtrlProcess != nullptr)
    {
        unsigned long long expected = 0;
        HVSNAP_STATE st{};
        if (g_CtrlDevice != INVALID_HANDLE_VALUE &&
            DeviceIoControl(g_CtrlDevice, HVSNAP_IOCTL_QUERY, nullptr, 0, &st, sizeof(st), &r, nullptr))
        {
            expected = st.ParkedCount;
        }
        // Each thread in turn: suspend (if we haven't already frozen it), move it
        // off the park stub if parked, and resume the exact suspend depth we hold.
        size_t moved = 0;
        size_t failed = 0;
        std::vector<DWORD> tids = EnumThreadIds(g_CtrlPid);
        for (DWORD tid : tids)
        {
            const bool alreadyFrozen = IsTidInList(g_CtrlFrozenTids, tid);
            HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, tid);
            if (th == nullptr) { ++failed; continue; }
            bool didTempSuspend = false;
            if (!alreadyFrozen)
            {
                if (SuspendThread(th) == (DWORD)-1)
                {
                    ++failed;
                    CloseHandle(th);
                    continue;
                }
                didTempSuspend = true;
            }
            alignas(16) CONTEXT ctx{};
            ctx.ContextFlags = CONTEXT_CONTROL;
            if (GetThreadContext(th, &ctx))
            {
                if (g_CtrlParkStub != 0 && ctx.Rip == g_CtrlParkStub)
                {
                    ctx.Rip = g_CtrlRip;
                    if (SetThreadContext(th, &ctx)) { ++moved; } else { ++failed; }
                }
            }
            else
            {
                ++failed;
            }
            if (didTempSuspend) { ResumeThread(th); }
            if (alreadyFrozen)  { ResumeThread(th); }
            CloseHandle(th);
        }
        g_CtrlFrozenTids.clear();
        if (moved < expected || failed != 0)
        {
            g_CtrlKeepParkStub = true;
        }
        wprintf(L"[+] Released: moved %zu parked thread(s) off the park stub (the driver counted %llu); "
                L"resumed the threads.\n", moved, expected);
    }
    if (g_CtrlLaunched && g_CtrlProcess != nullptr)
    {
        wprintf(L"[!] Terminating launched target (interrupted).\n");
        TerminateProcess(g_CtrlProcess, 1);
    }
    // Acted on. A second event, or cleanup arriving after this, has nothing
    // left to do and sends no IOCTL.
    g_CtrlDevice = INVALID_HANDLE_VALUE;
    g_CtrlProcess = nullptr;
    g_CtrlParkStub = 0;
    LeaveCriticalSection(&g_CtrlLock);
}

static BOOL WINAPI ConsoleControlHandler(DWORD type)
{
    UNREFERENCED_PARAMETER(type);
    ReleaseTargetForInterrupt();
    // FALSE: hvctl ends here. Its handles then close, and the driver's
    // IRP_MJ_CLEANUP disarms again.
    return FALSE;
}

// Trace .bin file header (written by `trace`, consumed by `trace-tocsv`).
static const char kTraceMagic[8] = { 'H','V','T','R','R','E','C','1' };

// Convert a captured .bin trace to CSV (offline; not on the hot path).
int TraceToCsv(const std::wstring& inPath, const std::wstring& outPath)
{
    FILE* in = nullptr;
    if (_wfopen_s(&in, inPath.c_str(), L"rb") != 0 || in == nullptr)
    {
        wprintf(L"[!] Cannot open %s\n", inPath.c_str());
        return 1;
    }
    char magic[8] = {0};
    unsigned recSize = 0, reserved = 0;
    if (fread(magic, 1, 8, in) != 8 || fread(&recSize, 4, 1, in) != 1 ||
        fread(&reserved, 4, 1, in) != 1 ||
        memcmp(magic, kTraceMagic, 8) != 0 || recSize != sizeof(HVSNAP_RECORD))
    {
        wprintf(L"[!] %s is not a valid hvsnap trace (bad magic/record size).\n", inPath.c_str());
        fclose(in);
        return 1;
    }
    FILE* out = nullptr;
    if (_wfopen_s(&out, outPath.c_str(), L"wb") != 0 || out == nullptr)
    {
        wprintf(L"[!] Cannot create %s\n", outPath.c_str());
        fclose(in);
        return 1;
    }
    // 8 MB stdio buffer so millions of rows flush efficiently.
    static char obuf[8 << 20];
    setvbuf(out, obuf, _IOFBF, sizeof(obuf));

    fputs("hit_index,rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi,r8,r9,r10,r11,r12,r13,r14,r15,"
          "rip,rflags,cr3,fs_base,gs_base,cs,ss,ds,es,fs,gs\n", out);

    HVSNAP_RECORD r;
    unsigned long long rows = 0;
    while (fread(&r, sizeof(r), 1, in) == 1)
    {
        fprintf(out,
            "%llu,0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,"
            "0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,"
            "0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,"
            "0x%x,0x%x,0x%x,0x%x,0x%x,0x%x\n",
            (unsigned long long)r.HitIndex,
            (unsigned long long)r.Rax, (unsigned long long)r.Rcx, (unsigned long long)r.Rdx,
            (unsigned long long)r.Rbx, (unsigned long long)r.Rsp, (unsigned long long)r.Rbp,
            (unsigned long long)r.Rsi, (unsigned long long)r.Rdi, (unsigned long long)r.R8,
            (unsigned long long)r.R9, (unsigned long long)r.R10, (unsigned long long)r.R11,
            (unsigned long long)r.R12, (unsigned long long)r.R13, (unsigned long long)r.R14,
            (unsigned long long)r.R15, (unsigned long long)r.Rip, (unsigned long long)r.Rflags,
            (unsigned long long)r.Cr3, (unsigned long long)r.FsBase, (unsigned long long)r.GsBase,
            (unsigned)r.Cs, (unsigned)r.Ss, (unsigned)r.Ds, (unsigned)r.Es,
            (unsigned)r.Fs, (unsigned)r.Gs);
        rows++;
    }
    fclose(in);
    fclose(out);
    wprintf(L"[+] Wrote %llu rows -> %s\n", rows, outPath.c_str());
    return 0;
}

} // namespace

int wmain(int argc, wchar_t** argv)
{
    // Unbuffered stdout so progress (e.g. the debug-handoff banner) is visible
    // immediately even when redirected to a file/pipe.
    setvbuf(stdout, nullptr, _IONBF, 0);

    // Standalone command: turn TSC cloaking off (remove the guest-wide RDTSC
    // intercept) without unloading the driver.
    if (argc >= 2 && _wcsicmp(argv[1], L"cloak-off") == 0)
    {
        HANDLE d = CreateFileW(HVSNAP_WIN32_NAME, GENERIC_READ | GENERIC_WRITE, 0,
                               nullptr, OPEN_EXISTING, 0, nullptr);
        if (d == INVALID_HANDLE_VALUE)
        {
            wprintf(L"[!] Cannot open %s (err %lu). Is the driver loaded and are you elevated?\n",
                    HVSNAP_WIN32_NAME, GetLastError());
            return 1;
        }
        DWORD ret = 0;
        BOOL ok = DeviceIoControl(d, HVSNAP_IOCTL_CLOAK_OFF, nullptr, 0, nullptr, 0, &ret, nullptr);
        CloseHandle(d);
        wprintf(ok ? L"[+] TSC cloak removed (RDTSC/RDTSCP no longer intercepted).\n"
                   : L"[!] CLOAK_OFF failed (err %lu).\n", GetLastError());
        return ok ? 0 : 1;
    }

    // Standalone command: convert a captured .bin register trace to CSV (offline).
    if (argc >= 2 && _wcsicmp(argv[1], L"trace-tocsv") == 0)
    {
        if (argc < 4) { wprintf(L"Usage: hvctl trace-tocsv <in.bin> <out.csv>\n"); return 1; }
        return TraceToCsv(argv[2], argv[3]);
    }

    bool snapshotMode = false;
    bool debugMode = false;
    bool traceMode = false;
    if (argc >= 2 && _wcsicmp(argv[1], L"snapshot") == 0) { snapshotMode = true; }
    else if (argc >= 2 && _wcsicmp(argv[1], L"debug") == 0) { debugMode = true; }
    else if (argc >= 2 && _wcsicmp(argv[1], L"trace") == 0) { traceMode = true; }
    else if (!(argc >= 2 && _wcsicmp(argv[1], L"freeze") == 0)) { PrintUsage(); return 1; }

    Options opt;
    for (int i = 2; i < argc; ++i)
    {
        std::wstring a = argv[i];
        auto next = [&](const wchar_t** out) -> bool {
            if (i + 1 >= argc) { return false; }
            *out = argv[++i];
            return true;
        };
        const wchar_t* v = nullptr;
        if (a == L"--pid" && next(&v)) { opt.Pid = static_cast<DWORD>(wcstoul(v, nullptr, 0)); }
        else if (a == L"--name" && next(&v)) { opt.ProcName = v; }
        else if (a == L"--launch" && next(&v)) { opt.LaunchPath = v; opt.Launch = true; }
        else if (a == L"--args" && next(&v)) { opt.LaunchArgs = v; }
        else if (a == L"--module" && next(&v)) { opt.ModuleName = v; }
        else if (a == L"--rip" && next(&v)) { opt.Rip = ParseHex(v); opt.HaveRip = true; }
        else if (a == L"--offset" && next(&v)) { opt.Offset = ParseHex(v); opt.HaveOffset = true; }
        else if (a == L"--timeout" && next(&v)) { opt.TimeoutSec = static_cast<unsigned>(wcstoul(v, nullptr, 0)); }
        else if (a == L"--recheck-ms" && next(&v)) { opt.RecheckMs = static_cast<unsigned>(wcstoul(v, nullptr, 0)); }
        else if (a == L"--recheck-failures" && next(&v)) { opt.RecheckFailures = static_cast<unsigned>(wcstoul(v, nullptr, 0)); }
        else if (a == L"--out" && next(&v)) { opt.OutDir = v; }
        else if (a == L"--prefix" && next(&v)) { opt.Prefix = v; }
        else if (a == L"--hold" && next(&v)) { opt.HoldSec = (int)wcstol(v, nullptr, 0); }
        else if (a == L"--when" && next(&v))
        {
            if (!ParseWhen(v, opt)) { wprintf(L"[!] Bad --when expression: %s\n", v); return 1; }
        }
        else if (a == L"--when-size" && next(&v)) { opt.WhenSize = (unsigned)wcstoul(v, nullptr, 0); }
        else if (a == L"--skip" && next(&v)) { opt.HitSkip = _wcstoui64(v, nullptr, 0); }
        else if (a == L"--cloak") { opt.Cloak = true; }
        else if (a == L"--keep-frozen") { opt.KeepFrozen = true; }
        else if (a == L"--terminate-after") { opt.TerminateAfter = true; }
        else if (a == L"--no-ext3") { opt.NoExt3 = true; }
        else if (a == L"--handoff") { opt.Handoff = true; }
        else if (a == L"--ring-mb" && next(&v)) { opt.RingMb = (unsigned)wcstoul(v, nullptr, 0); }
        else if (a == L"--duration" && next(&v)) { opt.DurationSec = (int)wcstol(v, nullptr, 0); }
        else if (a == L"--max-records" && next(&v)) { opt.MaxRecords = _wcstoui64(v, nullptr, 0); }
        else { wprintf(L"Unknown/incomplete arg: %s\n", a.c_str()); PrintUsage(); return 1; }
    }

    // --- cleanup-scoped state (declared before any 'goto cleanup') ---
    HANDLE dev  = INVALID_HANDLE_VALUE;
    HANDLE proc = nullptr;
    HANDLE hLaunchThread = nullptr;   // main thread of a --launch'd (suspended) process
    bool   launched = false;
    int    rc = 1;
    LPVOID parkStub = nullptr;
    bool   armed = false;
    // The target parked but its hit record was never read, and it was released
    // without a snapshot (disarm first, then the parked thread moved off the
    // stub and resumed). Set in the wait loop, read by the timeout line.
    bool   releasedWithoutHit = false;
    bool   snapshotOk = true;
    // A parked thread could not be moved off the park stub: the stub is target
    // memory, so it is left alone and dies with the process.
    bool   keepParkStub = false;
    // Why RECHECK polling stopped, for the timeout line (null: it did not).
    const wchar_t* recheckStoppedBecause = nullptr;
    // True only when polling stopped after failed calls: then, and only then,
    // the trap may have been left on a frame nobody executes.
    bool   recheckStalePossible = false;
    SIZE_T n = 0;
    DWORD  hitTid = 0;
    DWORD  pid = 0;
    unsigned long long rip = 0;
    unsigned long long measuredFsBase = 0;
    unsigned long long measuredGsBase = 0;
    bool   haveMeasuredBases = false;
    unsigned long long measuredCr0 = 0, measuredCr2 = 0, measuredCr3 = 0;
    unsigned long long measuredCr4 = 0, measuredEfer = 0;
    bool   haveMeasuredControl = false;
    unsigned long long measuredDr6 = 0, measuredDr7 = 0;
    unsigned long long measuredStar = 0, measuredLStar = 0, measuredCStar = 0;
    unsigned long long measuredSfMask = 0, measuredKernelGsBase = 0;
    unsigned long long measuredSysenterCs = 0, measuredSysenterEsp = 0, measuredSysenterEip = 0;
    unsigned long long measuredCpl = 0, measuredGPat = 0, measuredDbgCtl = 0;
    Ext3DescriptorTables descriptorTables{};   // v3 tier (descriptor tables); .present stays
                                              // false against a pre-v3 driver
    unsigned long long measuredTscGuest = 0, measuredTscAux = 0, measuredCr8 = 0;
    bool   haveMeasuredExtended = false;

    // --- launch (CREATE_SUSPENDED) or resolve an existing PID ---
    if (opt.Launch)
    {
        // The process is created frozen at its very entry, before a single
        // instruction of user code (incl. the loader / packer stub) runs. We
        // arm the NPT trap while it is suspended, then resume -- so init code
        // that executes microseconds after start is caught with no race.
        std::wstring workdir = opt.LaunchPath;
        size_t slash = workdir.find_last_of(L"\\/");
        if (slash != std::wstring::npos) { workdir.resize(slash); } else { workdir.clear(); }

        // Command line: quoted exe path (argv[0]) followed by any --args verbatim.
        std::wstring cmd = L"\"" + opt.LaunchPath + L"\"";
        if (!opt.LaunchArgs.empty()) { cmd += L" " + opt.LaunchArgs; }
        std::vector<wchar_t> cmdbuf(cmd.begin(), cmd.end());
        cmdbuf.push_back(L'\0');

        STARTUPINFOW si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(opt.LaunchPath.c_str(), cmdbuf.data(), nullptr, nullptr, FALSE,
                            CREATE_SUSPENDED, nullptr,
                            workdir.empty() ? nullptr : workdir.c_str(), &si, &pi))
        {
            wprintf(L"[!] CreateProcess(--launch '%ls') failed (err %lu).\n",
                    opt.LaunchPath.c_str(), GetLastError());
            return 1;
        }
        pid = pi.dwProcessId;
        proc = pi.hProcess;      // full-access handle; enough for VirtualAllocEx/RPM/etc.
        hLaunchThread = pi.hThread;
        launched = true;
        wprintf(L"[*] Launched SUSPENDED pid=%lu: %ls%ls%ls\n", pid, opt.LaunchPath.c_str(),
                opt.LaunchArgs.empty() ? L"" : L" ", opt.LaunchArgs.c_str());
    }
    else
    {
        pid = opt.Pid;
        if (pid == 0 && !opt.ProcName.empty()) { pid = FindPidByName(opt.ProcName); }
        if (pid == 0)
        {
            wprintf(L"[!] Could not resolve target PID (use --pid, --name, or --launch).\n");
            return 1;
        }
    }

    // --- resolve absolute RIP ---
    if (opt.HaveRip)
    {
        rip = opt.Rip;
    }
    else if (!opt.ModuleName.empty() && opt.HaveOffset)
    {
        // NB: under --launch the loader has not populated the module list at
        // CREATE_SUSPENDED, so --module/--offset is unreliable there -- use --rip.
        unsigned long long base = FindModuleBase(pid, opt.ModuleName);
        if (base == 0)
        {
            wprintf(L"[!] Module '%s' not found in pid %lu.\n", opt.ModuleName.c_str(), pid);
            goto cleanup;
        }
        rip = base + opt.Offset;
        wprintf(L"[*] Module %s base=0x%llx + offset=0x%llx -> rip=0x%llx\n",
                opt.ModuleName.c_str(), base, opt.Offset, rip);
    }
    else
    {
        wprintf(L"[!] Specify --rip, or --module + --offset.\n");
        goto cleanup;
    }

    wprintf(L"[*] Target pid=%lu rip=0x%llx\n", pid, rip);

    // --- open the driver device ---
    dev = CreateFileW(HVSNAP_WIN32_NAME, GENERIC_READ | GENERIC_WRITE, 0,
                      nullptr, OPEN_EXISTING, 0, nullptr);
    if (dev == INVALID_HANDLE_VALUE)
    {
        wprintf(L"[!] Cannot open %s (err %lu). Is hvsnap.sys loaded and are you elevated?\n",
                HVSNAP_WIN32_NAME, GetLastError());
        goto cleanup;
    }

    // --- open the target (unless we already own the launched handle) ---
    if (!launched)
    {
        DWORD access = PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE |
                       PROCESS_QUERY_INFORMATION | SYNCHRONIZE;
        if (opt.TerminateAfter)
        {
            access |= PROCESS_TERMINATE;
        }
        proc = OpenProcess(access, FALSE, pid);
        if (proc == nullptr)
        {
            wprintf(L"[!] OpenProcess(%lu) failed (err %lu).\n", pid, GetLastError());
            goto cleanup;
        }
    }

    // --- allocate the park stub (jmp $) in the target ---
    parkStub = VirtualAllocEx(proc, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (parkStub == nullptr)
    {
        wprintf(L"[!] VirtualAllocEx(park stub) failed (err %lu).\n", GetLastError());
        goto cleanup;
    }
    {
        BYTE jmpSelf[2] = { 0xEB, 0xFE }; // jmp $
        if (!WriteProcessMemory(proc, parkStub, jmpSelf, sizeof(jmpSelf), &n) || n != sizeof(jmpSelf))
        {
            wprintf(L"[!] WriteProcessMemory(park stub) failed (err %lu).\n", GetLastError());
            goto cleanup;
        }
        FlushInstructionCache(proc, parkStub, sizeof(jmpSelf));
        wprintf(L"[*] Park stub at 0x%llx (jmp $)\n",
                reinterpret_cast<unsigned long long>(parkStub));
    }

    // From here on an interrupt has a target to release. The globals first,
    // the handler last, so it never runs with them half set. The second
    // argument ADDS a handler: FALSE removes one, which left the handler never
    // live in 2c876f2 (J's regression; F's review, round 4).
    if (!g_CtrlLockReady)
    {
        InitializeCriticalSection(&g_CtrlLock);
        g_CtrlLockReady = true;
    }
    g_CtrlDevice = dev;
    g_CtrlProcess = proc;
    g_CtrlPid = pid;
    g_CtrlRip = rip;
    g_CtrlParkStub = reinterpret_cast<unsigned long long>(parkStub);
    g_CtrlLaunched = launched;
    if (!SetConsoleCtrlHandler(ConsoleControlHandler, TRUE))
    {
        wprintf(L"[!] SetConsoleCtrlHandler failed (err %lu): an interrupt will end hvctl without "
                L"moving parked threads off the stub. The driver still disarms when hvctl's last "
                L"handle closes.\n", GetLastError());
    }

    // --- ARM the driver (installs the NPT execute-trap; no bytes touched) ---
    {
        HVSNAP_ARM_REQUEST req{};
        req.TargetPid = pid;
        req.TargetRip = rip;
        req.ParkStubVa = reinterpret_cast<unsigned long long>(parkStub);
        if (opt.HaveWhen)
        {
            req.Predicate.Kind = HVSNAP_PRED_REG;
            req.Predicate.Reg = opt.WhenReg;
            req.Predicate.Op = opt.WhenOp;
            req.Predicate.Size = opt.WhenSize;
            req.Predicate.Imm = opt.WhenImm;
            req.Predicate.Mask = opt.WhenMask;
        }
        else
        {
            req.Predicate.Kind = HVSNAP_PRED_NONE;
        }
        req.HitSkip = opt.HitSkip;
        req.CloakTsc = opt.Cloak ? 1u : 0u;
        req.TraceEnabled = traceMode ? 1u : 0u;
        req.TraceRingBytes = static_cast<unsigned long long>(opt.RingMb) * 1024ull * 1024ull;
        DWORD ret = 0;
        if (!DeviceIoControl(dev, HVSNAP_IOCTL_ARM, &req, sizeof(req), nullptr, 0, &ret, nullptr))
        {
            wprintf(L"[!] IOCTL ARM failed (err %lu). (NPT trap install failed in the driver.)\n",
                    GetLastError());
            goto cleanup;
        }
        armed = true;
        if (opt.HaveWhen)
        {
            wprintf(L"[*] Conditional trigger: %s  (size=%u, skip=%llu)\n",
                    opt.WhenText.c_str(), opt.WhenSize, opt.HitSkip);
        }
        if (opt.Cloak)
        {
            wprintf(L"[*] TSC cloak ON: the freeze gap will be hidden from the target's "
                    L"RDTSC/RDTSCP.\n"
                    L"    (RDTSC is intercepted guest-wide until 'hvctl cloak-off' or driver "
                    L"unload.)\n");
        }
        wprintf(L"[*] Armed (NPT execute-trap). Waiting up to %us for the target to reach the RIP...\n",
                opt.TimeoutSec);
    }

    // --- launch mode: release the suspended target now that the trap is armed.
    //     The process starts from its entry with the trap already in place, so
    //     init code at the target RIP is caught on its first execution. ---
    if (launched)
    {
        wprintf(L"[*] Resuming launched target (trap armed before any code ran)...\n");
        if (ResumeThread(hLaunchThread) == (DWORD)-1)
        {
            wprintf(L"[!] ResumeThread failed (err %lu).\n", GetLastError());
            goto cleanup;
        }
    }

    // --- trace mode: stream captured register records to a .bin, then stop ---
    if (traceMode)
    {
        std::wstring binPath = opt.OutDir.empty() ? L"trace.bin" : opt.OutDir;
        FILE* bin = nullptr;
        if (_wfopen_s(&bin, binPath.c_str(), L"wb") != 0 || bin == nullptr)
        {
            wprintf(L"[!] Cannot create trace file %ls\n", binPath.c_str());
            goto cleanup;
        }
        bool traceWriteOk = true;
        {
            unsigned recSize = static_cast<unsigned>(sizeof(HVSNAP_RECORD)), reserved = 0;
            if (fwrite(kTraceMagic, 1, sizeof(kTraceMagic), bin) != sizeof(kTraceMagic) ||
                fwrite(&recSize, sizeof(recSize), 1, bin) != 1 ||
                fwrite(&reserved, sizeof(reserved), 1, bin) != 1)
            {
                traceWriteOk = false;
            }
        }

        std::vector<unsigned char> drainBuf(16u << 20);   // 16 MB per drain
        unsigned long long totalRecords = 0, totalDropped = 0;
        const ULONGLONG startTick = GetTickCount64();
        const ULONGLONG deadline = (opt.DurationSec >= 0)
                                   ? (startTick + static_cast<ULONGLONG>(opt.DurationSec) * 1000ULL)
                                   : 0ULL;
        ULONGLONG lastReport = startTick;

        wprintf(L"[*] TRACE running -> %ls  (ring=%u MB)\n", binPath.c_str(), opt.RingMb);
        if (opt.DurationSec >= 0) { wprintf(L"    duration=%ds", opt.DurationSec); }
        else                      { wprintf(L"    press any key to stop"); }
        if (opt.MaxRecords)       { wprintf(L", max-records=%llu", opt.MaxRecords); }
        wprintf(L"\n");

        bool stop = !traceWriteOk;
        while (!stop)
        {
            DWORD outLen = 0;
            bool idle = true;
            if (DeviceIoControl(dev, HVSNAP_IOCTL_TRACE_DRAIN, nullptr, 0,
                                drainBuf.data(), static_cast<DWORD>(drainBuf.size()), &outLen, nullptr) &&
                outLen >= sizeof(HVSNAP_DRAIN_HEADER))
            {
                auto* h = reinterpret_cast<HVSNAP_DRAIN_HEADER*>(drainBuf.data());
                if (h->RecordCount > 0)
                {
                    if (fwrite(drainBuf.data() + sizeof(HVSNAP_DRAIN_HEADER),
                               sizeof(HVSNAP_RECORD), h->RecordCount, bin) != h->RecordCount)
                    {
                        traceWriteOk = false;
                        stop = true;
                    }
                    totalRecords += h->RecordCount;
                    idle = false;
                }
                totalDropped = h->TotalDropped;
                if (h->MoreAvailable) { idle = false; }
            }
            if (idle) { Sleep(1); }

            ULONGLONG now = GetTickCount64();
            if (now - lastReport >= 1000ULL)
            {
                wprintf(L"\r[*] captured=%llu  dropped=%llu    ", totalRecords, totalDropped);
                lastReport = now;
            }

            if (opt.MaxRecords != 0 && totalRecords >= opt.MaxRecords) { stop = true; }
            if (deadline != 0 && GetTickCount64() >= deadline) { stop = true; }
            if (deadline == 0 && _kbhit()) { (void)_getch(); stop = true; }
        }

        wprintf(L"\n[*] Stopping trace (disarm + final drain)...\n");
        {
            DWORD r2 = 0;
            if (DeviceIoControl(dev, HVSNAP_IOCTL_DISARM, nullptr, 0, nullptr, 0, &r2, nullptr))
            {
                armed = false;
            }
            else
            {
                wprintf(L"[!] DISARM failed (err %lu); cleanup will try again.\n", GetLastError());
            }
        }
        for (;;)
        {
            DWORD outLen = 0;
            if (!DeviceIoControl(dev, HVSNAP_IOCTL_TRACE_DRAIN, nullptr, 0,
                                 drainBuf.data(), static_cast<DWORD>(drainBuf.size()), &outLen, nullptr) ||
                outLen < sizeof(HVSNAP_DRAIN_HEADER))
            {
                break;
            }
            auto* h = reinterpret_cast<HVSNAP_DRAIN_HEADER*>(drainBuf.data());
            if (h->RecordCount > 0)
            {
                if (traceWriteOk &&
                    fwrite(drainBuf.data() + sizeof(HVSNAP_DRAIN_HEADER),
                           sizeof(HVSNAP_RECORD), h->RecordCount, bin) != h->RecordCount)
                {
                    traceWriteOk = false;
                }
                totalRecords += h->RecordCount;
            }
            totalDropped = h->TotalDropped;
            if (h->MoreAvailable == 0 && h->RecordCount == 0) { break; }
        }
        {
            DWORD r2 = 0;
            DeviceIoControl(dev, HVSNAP_IOCTL_TRACE_STOP, nullptr, 0, nullptr, 0, &r2, nullptr);
        }
        if (fclose(bin) != 0) { traceWriteOk = false; }
        if (!traceWriteOk)
        {
            wprintf(L"[!] TRACE write failed on %ls\n", binPath.c_str());
            rc = 1;
            goto cleanup;
        }
        wprintf(L"[+] TRACE done: %llu records, %llu dropped -> %ls\n",
                totalRecords, totalDropped, binPath.c_str());
        wprintf(L"    Convert to CSV: hvctl trace-tocsv \"%ls\" trace.csv\n", binPath.c_str());
        rc = 0;
        goto cleanup;
    }

    // --- poll for the hit ---
    {
        HVSNAP_STATE st{};
        DWORD ret = 0;
        const ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(opt.TimeoutSec) * 1000ULL;
        bool hit = false;
        ULONGLONG nextRecheck = GetTickCount64();
        // RECHECK polling state. `recheckSupported` is false only when RECHECK
        // cannot help at all: the driver has none (error 1), or the trap is not
        // armed. `recheckUsable` is false once polling has stopped: for that,
        // after too many failures in a row, or because the target is parked.
        // `recheckFailures` counts the consecutive failures; a success
        // restarts it.
        bool recheckSupported = (opt.RecheckMs != 0);
        bool recheckUsable = recheckSupported;
        unsigned recheckFailures = 0;
        // Take the state of a hit from wherever the hit was found: the loop,
        // the last QUERY or the grace wait. Before, only the loop read the
        // measured registers, so a hit found after it left them zero.
        const auto absorb = [&](const HVSNAP_STATE& s, DWORD bytes) {
            // Extended driver generations fill more of the state; `bytes` says
            // how much actually fit. Every level degrades gracefully against
            // an older driver (fields stay 0, provenance falls back):
            // the v2 tier (segment bases..CR8) needs HVSNAP_STATE_V2_SIZE
            // bytes back, the v3 tier (descriptor tables) the full struct.
            if (bytes >= HVSNAP_STATE_V2_SIZE)
            {
                measuredFsBase = s.HitFsBase;
                measuredGsBase = s.HitGsBase;
                haveMeasuredBases = true;
                measuredCr0 = s.HitCr0;
                measuredCr2 = s.HitCr2;
                measuredCr3 = s.HitCr3;
                measuredCr4 = s.HitCr4;
                measuredEfer = s.HitEfer;
                haveMeasuredControl = true;
                measuredDr6 = s.HitDr6;
                measuredDr7 = s.HitDr7;
                measuredStar = s.HitStar;
                measuredLStar = s.HitLStar;
                measuredCStar = s.HitCStar;
                measuredSfMask = s.HitSfMask;
                measuredKernelGsBase = s.HitKernelGsBase;
                measuredSysenterCs = s.HitSysenterCs;
                measuredSysenterEsp = s.HitSysenterEsp;
                measuredSysenterEip = s.HitSysenterEip;
                measuredCpl = s.HitCpl;
                measuredGPat = s.HitGPat;
                measuredDbgCtl = s.HitDbgCtl;
                measuredTscGuest = s.HitTscGuest;
                measuredTscAux = s.HitTscAux;
                measuredCr8 = s.HitCr8;
                haveMeasuredExtended = true;
            }
            if (bytes >= sizeof(s))
            {
                descriptorTables.present = true;
                descriptorTables.gdtr_base = s.HitGdtrBase;
                descriptorTables.idtr_base = s.HitIdtrBase;
                descriptorTables.ldtr_base = s.HitLdtrBase;
                descriptorTables.tr_base = s.HitTrBase;
                descriptorTables.gdtr_limit = s.HitGdtrLimit;
                descriptorTables.idtr_limit = s.HitIdtrLimit;
                descriptorTables.ldtr_limit = s.HitLdtrLimit;
                descriptorTables.tr_limit = s.HitTrLimit;
                descriptorTables.ldtr_attrib = s.HitLdtrAttrib;
                descriptorTables.tr_attrib = s.HitTrAttrib;
                descriptorTables.ldtr_selector = s.HitLdtrSelector;
                descriptorTables.tr_selector = s.HitTrSelector;
            }
        };
        while (GetTickCount64() < deadline)
        {
            if (DeviceIoControl(dev, HVSNAP_IOCTL_QUERY, nullptr, 0, &st, sizeof(st), &ret, nullptr))
            {
                if (st.Hit != 0)
                {
                    hit = true;
                    absorb(st, ret);
                    break;
                }
                if (st.Active == 0)
                {
                    if (WaitForSingleObject(proc, 0) == WAIT_OBJECT_0)
                    {
                        DWORD exitCode = 0;
                        GetExitCodeProcess(proc, &exitCode);
                        wprintf(L"[!] Target process (pid %lu) exited with code 0x%lx before hitting RIP 0x%llx.\n",
                                pid, exitCode, rip);
                        goto cleanup;
                    }
                    // Even with --recheck-ms 0, a one-shot RECHECK lets us surface
                    // HVSNAP_RECHECK_STEP_REFUSED immediately instead of waiting out --timeout.
                    HVSNAP_RECHECK_REPLY rcs{};
                    DWORD rcsRet = 0;
                    if (DeviceIoControl(dev, HVSNAP_IOCTL_RECHECK, nullptr, 0, &rcs, sizeof(rcs), &rcsRet, nullptr) &&
                        rcs.State == HVSNAP_RECHECK_STEP_REFUSED)
                    {
                        HVSNAP_STATE chk{};
                        DWORD chkRet = 0;
                        if (DeviceIoControl(dev, HVSNAP_IOCTL_QUERY, nullptr, 0, &chk, sizeof(chk), &chkRet, nullptr) &&
                            chk.Hit != 0)
                        {
                            st = chk;
                            hit = true;
                            absorb(st, chkRet);
                            break;
                        }
                        if (chk.ParkedCount != 0) { keepParkStub = true; }
                        wprintf(L"[!] Step-over refused on trapped page at unsafe instruction RIP=0x%llx "
                                L"(trap disarmed cleanly without leaking RFLAGS.TF).\n",
                                rcs.NewGpa);
                        rc = 3;
                        goto cleanup;
                    }
                }
            }
            if (recheckUsable && GetTickCount64() >= nextRecheck)
            {
                HVSNAP_RECHECK_REPLY rcp{};
                // Review fix (8): surface RECHECK failures instead of
                // silently reporting 'no hit' after a failed move.
                // The target's own unpacking makes a call fail for a moment
                // (error 998 while it changes page protections: seen on the
                // machine on 2026-11-25, where stopping at the first failure
                // lost a trap that the next poll moved, and the hit came).
                // So polling stops only after RecheckFailures calls in a row.
                if (!DeviceIoControl(dev, HVSNAP_IOCTL_RECHECK, nullptr, 0, &rcp, sizeof(rcp), &ret, nullptr))
                {
                    const DWORD err = GetLastError();
                    ++recheckFailures;
                    if (err == ERROR_INVALID_FUNCTION)
                    {
                        // STATUS_INVALID_DEVICE_REQUEST, from a driver built before
                        // RECHECK existed. Only this error means "no RECHECK" (review
                        // answer 2): error 50 is THIS driver refusing one frame.
                        wprintf(L"[i] this driver has no RECHECK (err %lu): the trap will not follow a copy-on-write.\n",
                                err);
                        recheckSupported = false;
                        recheckStoppedBecause = L"the driver has no RECHECK";
                        recheckUsable = false;
                    }
                    else
                    {
                        // stop first, and print "goes on" only when it does go on
                        // (with --recheck-failures 1 one failure used to say both)
                        if (opt.RecheckFailures != 0 && recheckFailures >= opt.RecheckFailures)
                        {
                            wprintf(L"[!] RECHECK failed %u times in a row (last err %lu); the trap stays armed on its old frame, "
                                    L"which may be a frame nobody executes. Polling stopped.\n",
                                    recheckFailures, err);
                            recheckStoppedBecause = L"too many failed calls in a row";
                            recheckStalePossible = true;
                            recheckUsable = false;
                        }
                        else if (recheckFailures == 1 || recheckFailures % 16 == 0)
                        {
                            // the first failure of a run, then every 16th: a run of failures stays visible without a line per poll
                            if (err == ERROR_NOT_SUPPORTED)
                            {
                                wprintf(L"[!] RECHECK refused (err %lu): the page's new frame is above the driver's 1 TB map. "
                                        L"The trap stays armed on the old frame. %u in a row so far; polling goes on.\n",
                                        err, recheckFailures);
                            }
                            else
                            {
                                wprintf(L"[!] RECHECK failed (err %lu): %u in a row so far; the trap stays armed on its old frame; polling goes on.\n",
                                        err, recheckFailures);
                            }
                        }
                    }
                }
                else
                {
                    if (recheckFailures != 0)
                    {
                        wprintf(L"[i] RECHECK answered again after %u failed call(s); polling goes on.\n", recheckFailures);
                    }
                    recheckFailures = 0;
                    if (rcp.State == HVSNAP_RECHECK_STEP_REFUSED)
                    {
                        HVSNAP_STATE chk{};
                        DWORD chkRet = 0;
                        if (DeviceIoControl(dev, HVSNAP_IOCTL_QUERY, nullptr, 0, &chk, sizeof(chk), &chkRet, nullptr) &&
                            chk.Hit != 0)
                        {
                            st = chk;
                            hit = true;
                            absorb(st, chkRet);
                            break;
                        }
                        if (chk.ParkedCount != 0) { keepParkStub = true; }
                        wprintf(L"[!] Step-over refused on trapped page at unsafe instruction RIP=0x%llx "
                                L"(trap disarmed cleanly without leaking RFLAGS.TF).\n",
                                rcp.NewGpa);
                        rc = 3;
                        goto cleanup;
                    }
                    else if (rcp.State == HVSNAP_RECHECK_NOT_ARMED)
                    {
                        if (WaitForSingleObject(proc, 0) == WAIT_OBJECT_0)
                        {
                            DWORD exitCode = 0;
                            GetExitCodeProcess(proc, &exitCode);
                            wprintf(L"[!] Target process (pid %lu) exited with code 0x%lx before hitting RIP 0x%llx.\n",
                                    pid, exitCode, rip);
                            goto cleanup;
                        }
                        wprintf(L"[i] RECHECK: the trap is not armed, so there is nothing to follow. Polling stopped.\n");
                        recheckSupported = false;
                        recheckStoppedBecause = L"the trap is not armed";
                        recheckUsable = false;
                    }
                    else if (rcp.State == HVSNAP_RECHECK_PARKED)
                    {
                        wprintf(L"[i] RECHECK: the target is already parked.\n");
                        recheckStoppedBecause = L"the target is parked";
                        recheckUsable = false;
                    }
                    else if (rcp.Changed != 0)
                    {
                        wprintf(L"[*] RECHECK: moved the VA trap after a frame change (COW): old GPA 0x%llx -> new GPA 0x%llx\n",
                                rcp.OldGpa, rcp.NewGpa);
                    }
                }
                if (recheckUsable)
                {
                    nextRecheck = GetTickCount64() + static_cast<ULONGLONG>(opt.RecheckMs);
                }
            }
            Sleep(2);
        }
        if (!hit)
        {
            // One more QUERY before declaring no-hit: a hit may have landed
            // between the loop's last poll and its deadline. Always, whatever
            // RECHECK is doing (this was skipped whenever RECHECK was off).
            HVSNAP_STATE probe{};
            if (DeviceIoControl(dev, HVSNAP_IOCTL_QUERY, nullptr, 0, &probe, sizeof(probe), &ret, nullptr) &&
                probe.Hit != 0)
            {
                st = probe;
                hit = true;
                absorb(st, ret);
            }
        }
        if (!hit && recheckSupported)
        {
            // Re-resolve once more before declaring no-hit: a COW that moved the
            // frame between the last poll and the deadline is caught here. Run
            // it even when polling has stopped: only "no RECHECK" and "not
            // armed" make it pointless (F, re-review of 529cadf).
            HVSNAP_RECHECK_REPLY rcf{};
            if (!DeviceIoControl(dev, HVSNAP_IOCTL_RECHECK, nullptr, 0, &rcf, sizeof(rcf), &ret, nullptr))
            {
                wprintf(L"[!] RECHECK (final) failed (err %lu)\n", GetLastError());
            }
            else if (rcf.State == HVSNAP_RECHECK_STEP_REFUSED)
            {
                HVSNAP_STATE chk{};
                DWORD chkRet = 0;
                if (DeviceIoControl(dev, HVSNAP_IOCTL_QUERY, nullptr, 0, &chk, sizeof(chk), &chkRet, nullptr) &&
                    chk.Hit != 0)
                {
                    st = chk;
                    hit = true;
                    absorb(st, chkRet);
                }
                else
                {
                    if (chk.ParkedCount != 0) { keepParkStub = true; }
                    wprintf(L"[!] Step-over refused on trapped page at unsafe instruction RIP=0x%llx "
                            L"(trap disarmed cleanly without leaking RFLAGS.TF).\n",
                            rcf.NewGpa);
                    rc = 3;
                    goto cleanup;
                }
            }
            else if (rcf.Changed != 0 || rcf.State == HVSNAP_RECHECK_PARKED)
            {
                // A park that landed after the final QUERY must get its grace
                // wait too: reported as no hit, cleanup would have freed the
                // park stub under the parked thread, and crashed the target.
                // "Parked" and "hit" are two flags: the park claims Hit, writes
                // the register payload, publishes HitTid, and only then sets
                // HitReady, which is what QUERY reports. The gap is the few
                // dozen instructions in between, so a short retry bridges it.
                const bool parked = (rcf.State == HVSNAP_RECHECK_PARKED);
                const ULONGLONG graceMs = parked ? 5000ULL : 1000ULL;
                if (parked)
                {
                    wprintf(L"[*] RECHECK (final): the target has parked; reading the hit\n");
                }
                else
                {
                    wprintf(L"[*] RECHECK (final): moved the VA trap (old GPA 0x%llx -> new GPA 0x%llx); waiting one more second\n",
                            rcf.OldGpa, rcf.NewGpa);
                }
                const ULONGLONG graceDeadline = GetTickCount64() + graceMs;
                while (GetTickCount64() < graceDeadline)
                {
                    if (DeviceIoControl(dev, HVSNAP_IOCTL_QUERY, nullptr, 0, &st, sizeof(st), &ret, nullptr) && st.Hit != 0)
                    {
                        hit = true;
                        absorb(st, ret);
                        break;
                    }
                    Sleep(2);
                }
                if (parked && !hit)
                {
                    //
                    // The record never became readable. Release the target the
                    // way the hit path ends (F, review of e77c701): disarm
                    // FIRST, because the disarm restores the page table entry,
                    // flushes, and releases the driver's lock on the target's
                    // page (a process that exits with that lock held bugchecks
                    // the host, PROCESS_HAS_LOCKED_PAGES); and only then move
                    // any thread parked on the stub back to the target address
                    // and resume it. The trap is never left armed on purpose.
                    //
                    wprintf(L"[!] The target parked, but its hit record was not read in %llu ms. "
                            L"Releasing it without a snapshot.\n", graceMs);
                    if (g_CtrlLockReady) { EnterCriticalSection(&g_CtrlLock); }
                    unsigned long long expected = 0;
                    {
                        HVSNAP_STATE ps{};
                        DWORD pr = 0;
                        if (DeviceIoControl(dev, HVSNAP_IOCTL_QUERY, nullptr, 0, &ps, sizeof(ps), &pr, nullptr))
                        {
                            expected = ps.ParkedCount;
                        }
                    }
                    DWORD dr = 0;
                    if (DeviceIoControl(dev, HVSNAP_IOCTL_DISARM, nullptr, 0, nullptr, 0, &dr, nullptr))
                    {
                        armed = false;
                    }
                    else
                    {
                        wprintf(L"[!] DISARM failed (err %lu): the driver still holds its lock on the target's page. "
                                L"The parked thread is left alone; unload the driver while the target is still alive.\n",
                                GetLastError());
                    }
                    if (!armed)
                    {
                        // Each thread in turn: suspend, read, move if it sits on the stub,
                        // resume. A context read from a running thread is not trustworthy.
                        const unsigned long long stubVa = reinterpret_cast<unsigned long long>(parkStub);
                        size_t moved = 0;
                        size_t failed = 0;
                        for (DWORD tid : EnumThreadIds(pid))
                        {
                            HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT,
                                                   FALSE, tid);
                            if (th == nullptr) { ++failed; continue; }
                            if (SuspendThread(th) == (DWORD)-1) { ++failed; CloseHandle(th); continue; }
                            alignas(16) CONTEXT ctx{};
                            ctx.ContextFlags = CONTEXT_CONTROL;
                            bool onStub = false;
                            if (GetThreadContext(th, &ctx)) { onStub = (ctx.Rip == stubVa); }
                            else { ++failed; }
                            if (onStub)
                            {
                                ctx.Rip = rip;
                                if (SetThreadContext(th, &ctx)) { ++moved; } else { ++failed; }
                            }
                            ResumeThread(th);
                            CloseHandle(th);
                        }
                        wprintf(L"[+] Released: moved %zu parked thread(s) off the park stub (the driver counted %llu); "
                                L"resumed the threads.\n", moved, expected);
                        if (moved != expected || failed != 0)
                        {
                            // A thread may still be on the stub: it stays, and dies with the process.
                            keepParkStub = true;
                            g_CtrlKeepParkStub = true;
                            wprintf(L"[!] Not every parked thread could be moved: the park stub is left in place.\n");
                        }
                        releasedWithoutHit = true;
                        rc = 2;
                        if (g_CtrlLockReady) { LeaveCriticalSection(&g_CtrlLock); }
                        // Straight to cleanup: no hit was read, so there is nothing to freeze
                        // or thaw (J's regression caught the fall-through into the hit path).
                        goto cleanup;
                    }
                    if (g_CtrlLockReady) { LeaveCriticalSection(&g_CtrlLock); }
                }
            }
        }
        if (!hit && !releasedWithoutHit)
        {
            HVSNAP_STATE last{};
            DeviceIoControl(dev, HVSNAP_IOCTL_QUERY, nullptr, 0, &last, sizeof(last), &ret, nullptr);
            wprintf(L"[!] Timed out with no hit");
            if (recheckStoppedBecause != nullptr)
            {
                // say why: a trap left behind by failed polling is the one
                // reason a reached RIP gives no hit
                wprintf(L" (RECHECK polling had stopped: %ls%ls)", recheckStoppedBecause,
                        recheckStalePossible ? L", so the trap may have stayed on an old frame" : L"");
            }
            else if (opt.RecheckMs == 0)
            {
                wprintf(L" (RECHECK polling was off, so the trap did not follow copy-on-write)");
            }
            if (opt.HaveWhen)
            {
                wprintf(L". Predicate matched %llu time(s); RIP may not have been reached, "
                        L"or the condition never held.", last.MatchCount);
            }
            wprintf(L" Cleaning up.\n");
            goto cleanup;
        }
        hitTid = static_cast<DWORD>(st.HitTid);
        wprintf(L"[+] HIT: tid=%llu parkedThreads=%llu matches=%llu\n",
                st.HitTid, st.ParkedCount, st.MatchCount);
    }

    // --- freeze: suspend EVERY thread in the target (consistent) ---
    {
        if (g_CtrlLockReady) { EnterCriticalSection(&g_CtrlLock); }
        std::vector<DWORD> tids = EnumThreadIds(pid);
        g_CtrlFrozenTids.clear();
        for (DWORD tid : tids)
        {
            HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT,
                                   FALSE, tid);
            if (th != nullptr)
            {
                if (SuspendThread(th) != (DWORD)-1) { g_CtrlFrozenTids.push_back(tid); }
                CloseHandle(th);
            }
        }
        const size_t suspended = g_CtrlFrozenTids.size();
        if (g_CtrlLockReady) { LeaveCriticalSection(&g_CtrlLock); }
        wprintf(L"[+] FROZEN: suspended %zu/%zu threads.\n", suspended, tids.size());

        if (snapshotMode)
        {
            // Op1: dump the frozen target in Pinscan snapshot format.
            std::string outDir = Narrow(opt.OutDir);
            std::string prefix = Narrow(opt.Prefix);
            wprintf(L"[*] Writing snapshot (this may take a moment)...\n");
            snapshotOk = WriteSnapshot(proc, pid, hitTid, rip, outDir, prefix,
                                       measuredFsBase, measuredGsBase, haveMeasuredBases,
                                       measuredCr0, measuredCr2, measuredCr3,
                                       measuredCr4, measuredEfer, haveMeasuredControl,
                                       measuredDr6, measuredDr7, measuredStar, measuredLStar,
                                       measuredCStar, measuredSfMask, measuredKernelGsBase,
                                       measuredSysenterCs, measuredSysenterEsp, measuredSysenterEip,
                                       measuredCpl, measuredGPat, measuredDbgCtl,
                                       measuredTscGuest, measuredTscAux, measuredCr8,
                                       haveMeasuredExtended, descriptorTables,
                                       !opt.NoExt3);
            wprintf(L"[%s] Snapshot %s.\n", snapshotOk ? L"+" : L"!", snapshotOk ? L"complete" : L"FAILED");
        }

        // Debugger hand-off: `debug` mode, or `snapshot --handoff` (dump THEN hand
        // off). Remove the NPT trap and restore the parked thread's RIP to the
        // target now (while suspended) so an attaching debugger shows the thread
        // sitting exactly at the target RIP -- not on the park stub.
        const bool doHandoff = debugMode || (snapshotMode && opt.Handoff);
        if (doHandoff)
        {
            const unsigned long long stubVa = reinterpret_cast<unsigned long long>(parkStub);
            if (g_CtrlLockReady) { EnterCriticalSection(&g_CtrlLock); }
            {
                DWORD ret = 0;
                if (DeviceIoControl(dev, HVSNAP_IOCTL_DISARM, nullptr, 0, nullptr, 0, &ret, nullptr))
                {
                    armed = false;
                }
                else
                {
                    wprintf(L"[!] DISARM failed (err %lu); cleanup will try again.\n", GetLastError());
                }
            }
            for (DWORD tid : EnumThreadIds(pid))
            {
                HANDLE th = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, tid);
                if (th == nullptr) { keepParkStub = true; continue; }
                alignas(16) CONTEXT ctx{};
                ctx.ContextFlags = CONTEXT_CONTROL;
                if (GetThreadContext(th, &ctx))
                {
                    if (ctx.Rip == stubVa)
                    {
                        ctx.Rip = rip;
                        if (!SetThreadContext(th, &ctx)) { keepParkStub = true; }
                    }
                }
                else
                {
                    keepParkStub = true;
                }
                CloseHandle(th);
            }
            if (keepParkStub) { g_CtrlKeepParkStub = true; }
            if (g_CtrlLockReady) { LeaveCriticalSection(&g_CtrlLock); }
            wprintf(L"\n");
            wprintf(L"[+] DEBUG HANDOFF READY\n");
            wprintf(L"    PID       : %lu\n", pid);
            wprintf(L"    Frozen at : 0x%llx (thread %lu suspended exactly here)\n", rip, hitTid);
            wprintf(L"    NPT trap  : removed (target bytes are pristine)\n");
            if (snapshotMode) { wprintf(L"    Snapshot  : written before hand-off\n"); }
            wprintf(L"\n");
            wprintf(L"    Now attach your debugger to PID %lu (x64dbg: File > Attach;\n", pid);
            wprintf(L"    WinDbg: -p %lu). All threads are suspended, so after attaching\n", pid);
            wprintf(L"    resume them in the debugger (x64dbg Threads panel, or just Run/F9)\n");
            wprintf(L"    -- the target thread will continue from 0x%llx.\n\n", rip);
            if (opt.HoldSec >= 0)
            {
                wprintf(L"    Holding frozen for %d s (--hold), then resuming...\n", opt.HoldSec);
                Sleep(static_cast<DWORD>(opt.HoldSec) * 1000);
            }
            else
            {
                wprintf(L"    Press Enter here to have hvctl resume the threads and exit\n");
                wprintf(L"    (do this if you are NOT letting the debugger own execution)...\n");
                (void)getchar();
            }
        }
        else if (snapshotMode)
        {
            // Snapshot without hand-off: stay frozen if asked (--keep-frozen /
            // --hold N) so you can take another snapshot / inspect; else the thaw
            // below auto-resumes. The target stays parked-on-stub, trap armed.
            if (opt.KeepFrozen || opt.HoldSec >= 0)
            {
                if (opt.HoldSec >= 0)
                {
                    wprintf(L"[*] Target held FROZEN for %d s (--hold) after snapshot...\n",
                            opt.HoldSec);
                    Sleep(static_cast<DWORD>(opt.HoldSec) * 1000);
                }
                else
                {
                    wprintf(L"[*] Target held FROZEN after snapshot. Press Enter to thaw...\n");
                    (void)getchar();
                }
            }
        }
        else
        {
            wprintf(L"    Target is frozen at 0x%llx.", rip);
            if (opt.HoldSec >= 0)
            {
                wprintf(L" Holding %d s (--hold)...\n", opt.HoldSec);
                Sleep(static_cast<DWORD>(opt.HoldSec) * 1000);
            }
            else
            {
                wprintf(L" Inspect it, then press Enter to thaw...\n");
                (void)getchar();
            }
        }
    }

    // --- restore & resume ---
    {
        if (g_CtrlLockReady) { EnterCriticalSection(&g_CtrlLock); }
        // 1) DISARM first (driver restores the NPT to the original large page,
        //    and releases its lock on the target's page).
        if (armed)
        {
            DWORD ret = 0;
            if (DeviceIoControl(dev, HVSNAP_IOCTL_DISARM, nullptr, 0, nullptr, 0, &ret, nullptr))
            {
                armed = false;
            }
            else
            {
                wprintf(L"[!] DISARM failed (err %lu).\n", GetLastError());
            }
        }

        // 2) fix any thread parked on the stub (RIP -> original rip), resume every
        //    thread we suspended (tracked in g_CtrlFrozenTids so we never double-resume).
        std::vector<DWORD> tids = EnumThreadIds(pid);
        const unsigned long long stubVa = reinterpret_cast<unsigned long long>(parkStub);
        size_t fixed = 0;
        size_t moveFailed = 0;
        for (DWORD tid : tids)
        {
            const bool wasFrozen = IsTidInList(g_CtrlFrozenTids, tid);
            HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT,
                                   FALSE, tid);
            if (th == nullptr) { ++moveFailed; continue; }

            bool tempSuspended = false;
            if (!wasFrozen)
            {
                if (SuspendThread(th) != (DWORD)-1) { tempSuspended = true; }
                else { ++moveFailed; CloseHandle(th); continue; }
            }

            alignas(16) CONTEXT ctx{};
            ctx.ContextFlags = CONTEXT_CONTROL;
            if (GetThreadContext(th, &ctx))
            {
                if (ctx.Rip == stubVa)
                {
                    ctx.Rip = rip;
                    if (SetThreadContext(th, &ctx)) { ++fixed; } else { ++moveFailed; }
                }
            }
            else
            {
                ++moveFailed;
            }
            if (tempSuspended) { ResumeThread(th); }
            if (wasFrozen)     { ResumeThread(th); }
            CloseHandle(th);
        }
        g_CtrlFrozenTids.clear();
        if (moveFailed != 0)
        {
            keepParkStub = true;
            g_CtrlKeepParkStub = true;
        }
        if (g_CtrlLockReady) { LeaveCriticalSection(&g_CtrlLock); }
        wprintf(L"[+] Thawed: fixed %zu parked thread(s), resumed threads.\n", fixed);
        if (opt.Cloak)
        {
            HVSNAP_STATE st{};
            DWORD qr = 0;
            if (DeviceIoControl(dev, HVSNAP_IOCTL_QUERY, nullptr, 0, &st, sizeof(st), &qr, nullptr))
            {
                wprintf(L"[+] TSC cloak: hid %llu cycles from the target so far "
                        L"(still active; run 'hvctl cloak-off' when done).\n", st.StolenTsc);
            }
        }
        rc = (snapshotMode && !snapshotOk) ? 1 : 0;
    }

    // --- optional termination after a clean thaw (--terminate-after) ---
    if (opt.TerminateAfter && proc != nullptr && !armed)
    {
        // The target is fully resumed at this point (trap disarmed, threads
        // fixed/resumed), so TerminateProcess is deliverable. Give it a brief
        // grace period, then kill and wait so nothing outlives the controller.
        if (TerminateProcess(proc, 0))
        {
            if (WaitForSingleObject(proc, 10000) == WAIT_OBJECT_0)
            {
                wprintf(L"[+] Terminated target (pid %lu) after snapshot (--terminate-after).\n", pid);
            }
            else
            {
                wprintf(L"[!] TerminateProcess issued but target did not exit within 10 s.\n");
            }
        }
        else
        {
            wprintf(L"[!] TerminateProcess failed (err %lu); target left running.\n", GetLastError());
        }
    }

cleanup:
    // The console control handler may be running on its own thread, on these
    // same handles and this same stub. Hold its lock from here to the last
    // close, so it never uses a handle about to close, or a stub being freed.
    if (g_CtrlLockReady) { EnterCriticalSection(&g_CtrlLock); }
    if (g_CtrlKeepParkStub) { keepParkStub = true; }
    if (armed)
    {
        // DISARM before anything else happens to the target, and it must
        // succeed first: it restores the page table entry, flushes, and
        // releases the driver's lock on the target's page. A target that
        // exits with that lock held bugchecks the host (PROCESS_HAS_LOCKED_PAGES),
        // and the park stub must not be freed under a parked thread.
        DWORD ret = 0;
        if (DeviceIoControl(dev, HVSNAP_IOCTL_DISARM, nullptr, 0, nullptr, 0, &ret, nullptr))
        {
            armed = false;
        }
        else
        {
            wprintf(L"[!] DISARM failed (err %lu): the driver still holds its lock on the target's page. "
                    L"The target is not terminated and the park stub is not freed; unload the driver while "
                    L"the target is still alive.\n", GetLastError());
        }
    }
    if (!armed && parkStub != nullptr && proc != nullptr && !keepParkStub) { VirtualFreeEx(proc, parkStub, 0, MEM_RELEASE); }
    if (keepParkStub)
    {
        wprintf(L"[!] The park stub is left in the target; it dies with the process.\n");
    }
    // If we launched the target and never reached a clean thaw (rc != 0), don't
    // leave a suspended/half-initialized process behind -- kill it.
    if (launched && rc != 0 && proc != nullptr && !armed)
    {
        wprintf(releasedWithoutHit ? L"[!] Terminating launched target (released without a snapshot).\n"
                : (rc == 3) ? L"[!] Terminating launched target (step-over refused).\n"
                : (snapshotMode && !snapshotOk) ? L"[!] Terminating launched target (snapshot write failed).\n"
                : L"[!] Terminating launched target (setup failed before freeze).\n");
        TerminateProcess(proc, 1);
    }
    if (hLaunchThread != nullptr) { CloseHandle(hLaunchThread); }
    // Cleanup has run: an interrupt from here on must not act on handles about to close.
    g_CtrlDevice = INVALID_HANDLE_VALUE;
    g_CtrlProcess = nullptr;
    g_CtrlParkStub = 0;
    g_CtrlFrozenTids.clear();
    if (proc != nullptr) { CloseHandle(proc); }
    if (dev != INVALID_HANDLE_VALUE) { CloseHandle(dev); }
    if (g_CtrlLockReady) { LeaveCriticalSection(&g_CtrlLock); }
    return rc;
}
