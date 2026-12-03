/*!
    @file   test_hvsnap.cpp

    @brief  Standalone C++ unit-test suite for hvsnap ABI, step-over decoder,
            and snapshot v2/v3 output integrity.

    @details
    Requires no loaded driver and no elevation. Exercises:
      1. HVSNAP_STATE / HVSNAP_RECHECK_REPLY ABI layout & tier boundaries.
      2. SvClassifyStepInstruction across 64-bit & 32-bit compat encodings,
         PUSHF/POPF variants, LOCK overrides, privilege/exception RFLAGS transfers,
         cross-page truncation, and ordinary instructions.
      3. Real cross-process WriteSnapshot() against a suspended child process:
         - Strict JSON syntax validation of hvtrace.json, snapshot.ext.json,
           and snapshot.ext3.json.
         - Correct CPUID leaf 0x15/0x16 gating & SDM field names.
         - Descriptor tables present vs. absent reporting.
         - Stale-file exclusion from snapshot.ext3.json integrity list.
         - --no-ext3 removal of pre-existing snapshot.ext3.json.
         - Fail-closed behavior when the output path cannot be created.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <intrin.h>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "..\\hvsnap\\hvsnap_ioctl.h"
#include "..\\hvsnap\\hvsnap_step_decode.h"
#include "snapshot.h"

namespace
{

int g_Passed = 0;
int g_Failed = 0;

void Check(bool cond, const char* expr, int line)
{
    if (cond)
    {
        ++g_Passed;
    }
    else
    {
        ++g_Failed;
        fprintf(stderr, "[FAIL] line %d: %s\n", line, expr);
    }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

// ---- Strict RFC 8259 JSON syntax validator ----
struct JsonValidator
{
    const char* s;
    size_t n;
    size_t i;

    void SkipWs()
    {
        while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) { ++i; }
    }

    bool ParseString()
    {
        if (i >= n || s[i] != '"') { return false; }
        ++i;
        while (i < n)
        {
            unsigned char c = static_cast<unsigned char>(s[i++]);
            if (c == '"') { return true; }
            if (c < 0x20) { return false; }
            if (c == '\\')
            {
                if (i >= n) { return false; }
                char e = s[i++];
                switch (e)
                {
                case '"': case '\\': case '/': case 'b':
                case 'f': case 'n':  case 'r': case 't':
                    break;
                case 'u':
                    for (int k = 0; k < 4; ++k)
                    {
                        if (i >= n) { return false; }
                        char h = s[i++];
                        bool isHex = (h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') || (h >= 'A' && h <= 'F');
                        if (!isHex) { return false; }
                    }
                    break;
                default:
                    return false;
                }
            }
        }
        return false;
    }

    bool ParseNumber()
    {
        if (i < n && s[i] == '-') { ++i; }
        if (i >= n) { return false; }
        if (s[i] == '0')
        {
            ++i;
        }
        else if (s[i] >= '1' && s[i] <= '9')
        {
            while (i < n && s[i] >= '0' && s[i] <= '9') { ++i; }
        }
        else
        {
            return false;
        }
        if (i < n && s[i] == '.')
        {
            ++i;
            if (i >= n || s[i] < '0' || s[i] > '9') { return false; }
            while (i < n && s[i] >= '0' && s[i] <= '9') { ++i; }
        }
        if (i < n && (s[i] == 'e' || s[i] == 'E'))
        {
            ++i;
            if (i < n && (s[i] == '+' || s[i] == '-')) { ++i; }
            if (i >= n || s[i] < '0' || s[i] > '9') { return false; }
            while (i < n && s[i] >= '0' && s[i] <= '9') { ++i; }
        }
        return true;
    }

    bool ParseObject()
    {
        if (i >= n || s[i] != '{') { return false; }
        ++i;
        SkipWs();
        if (i < n && s[i] == '}') { ++i; return true; }
        for (;;)
        {
            SkipWs();
            if (!ParseString()) { return false; }
            SkipWs();
            if (i >= n || s[i] != ':') { return false; }
            ++i;
            if (!ParseValue()) { return false; }
            SkipWs();
            if (i >= n) { return false; }
            if (s[i] == '}') { ++i; return true; }
            if (s[i] != ',') { return false; }
            ++i;
        }
    }

    bool ParseArray()
    {
        if (i >= n || s[i] != '[') { return false; }
        ++i;
        SkipWs();
        if (i < n && s[i] == ']') { ++i; return true; }
        for (;;)
        {
            if (!ParseValue()) { return false; }
            SkipWs();
            if (i >= n) { return false; }
            if (s[i] == ']') { ++i; return true; }
            if (s[i] != ',') { return false; }
            ++i;
        }
    }

    bool ParseLiteral(const char* lit)
    {
        size_t len = strlen(lit);
        if (i + len > n || memcmp(s + i, lit, len) != 0) { return false; }
        i += len;
        return true;
    }

    bool ParseValue()
    {
        SkipWs();
        if (i >= n) { return false; }
        switch (s[i])
        {
        case '{': return ParseObject();
        case '[': return ParseArray();
        case '"': return ParseString();
        case 't': return ParseLiteral("true");
        case 'f': return ParseLiteral("false");
        case 'n': return ParseLiteral("null");
        default:  return ParseNumber();
        }
    }
};

bool IsValidJson(const std::string& text)
{
    JsonValidator v{ text.data(), text.size(), 0 };
    if (!v.ParseValue()) { return false; }
    v.SkipWs();
    return v.i == v.n;
}

bool ReadWholeFile(const std::string& path, std::string& out)
{
    FILE* f = nullptr;
    if (fopen_s(&f, path.c_str(), "rb") != 0 || f == nullptr) { return false; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return false; }
    out.resize(static_cast<size_t>(sz));
    size_t got = (sz > 0) ? fread(&out[0], 1, static_cast<size_t>(sz), f) : 0;
    fclose(f);
    return got == static_cast<size_t>(sz);
}

bool FileExists(const std::string& path)
{
    DWORD attr = GetFileAttributesA(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

void RemoveDirectoryRecursive(const std::string& dir)
{
    WIN32_FIND_DATAA fd{};
    HANDLE h = FindFirstFileA((dir + "\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE)
    {
        do
        {
            if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) { continue; }
            std::string child = dir + "\\" + fd.cFileName;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            {
                RemoveDirectoryRecursive(child);
            }
            else
            {
                DeleteFileA(child.c_str());
            }
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryA(dir.c_str());
}

void TestAbiLayout()
{
    CHECK(HVSNAP_STATE_V1_SIZE == 56u);
    CHECK(HVSNAP_STATE_V1_SIZE == offsetof(HVSNAP_STATE, StolenTsc) + sizeof(UINT64));
    CHECK(HVSNAP_STATE_V1_SIZE == offsetof(HVSNAP_STATE, HitFsBase));

    CHECK(HVSNAP_STATE_V2_SIZE == 240u);
    CHECK(HVSNAP_STATE_V2_SIZE == offsetof(HVSNAP_STATE, HitCr8) + sizeof(UINT64));
    CHECK(HVSNAP_STATE_V2_SIZE == offsetof(HVSNAP_STATE, HitGdtrBase));

    CHECK(sizeof(HVSNAP_STATE) > HVSNAP_STATE_V2_SIZE);
    CHECK(sizeof(HVSNAP_STATE) == offsetof(HVSNAP_STATE, Reserved2) + sizeof(UINT32));
    CHECK(HVSNAP_RECHECK_STEP_REFUSED == 4u);
    CHECK(sizeof(HVSNAP_RECHECK_REPLY) == 24u);
}

void TestStepDecoder()
{
    unsigned int len = 0;

    // 64-bit PUSHF / POPF forms
    {
        const unsigned char b1[] = { 0x9C };
        CHECK(SvClassifyStepInstruction(b1, sizeof(b1), 1, &len) == HVSNAP_STEP_PUSHF && len == 1);
        const unsigned char b2[] = { 0x48, 0x9C };
        CHECK(SvClassifyStepInstruction(b2, sizeof(b2), 1, &len) == HVSNAP_STEP_PUSHF && len == 2);
        const unsigned char b3[] = { 0x66, 0x9C };
        CHECK(SvClassifyStepInstruction(b3, sizeof(b3), 1, &len) == HVSNAP_STEP_PUSHF && len == 2);
        const unsigned char b4[] = { 0x2E, 0x66, 0x40, 0x9C };
        CHECK(SvClassifyStepInstruction(b4, sizeof(b4), 1, &len) == HVSNAP_STEP_PUSHF && len == 4);
        const unsigned char b5[] = { 0x9D };
        CHECK(SvClassifyStepInstruction(b5, sizeof(b5), 1, &len) == HVSNAP_STEP_POPF && len == 1);
        const unsigned char b6[] = { 0x48, 0x9D };
        CHECK(SvClassifyStepInstruction(b6, sizeof(b6), 1, &len) == HVSNAP_STEP_POPF && len == 2);
        const unsigned char b7[] = { 0xF3, 0x66, 0x48, 0x9D };
        CHECK(SvClassifyStepInstruction(b7, sizeof(b7), 1, &len) == HVSNAP_STEP_POPF && len == 4);
    }

    // LOCK PUSHF / LOCK POPF (#UD) must be refused
    {
        const unsigned char b1[] = { 0xF0, 0x9C };
        CHECK(SvClassifyStepInstruction(b1, sizeof(b1), 1, &len) == HVSNAP_STEP_REFUSE);
        const unsigned char b2[] = { 0xF0, 0x9D };
        CHECK(SvClassifyStepInstruction(b2, sizeof(b2), 1, &len) == HVSNAP_STEP_REFUSE);
    }

    // 32-bit compatibility mode: 0x48 is DEC EAX (normal), 0x9C/0x66 0x9C are PUSHF
    {
        const unsigned char b1[] = { 0x48, 0x9C };
        CHECK(SvClassifyStepInstruction(b1, sizeof(b1), 0, &len) == HVSNAP_STEP_NORMAL);
        const unsigned char b2[] = { 0x66, 0x9C };
        CHECK(SvClassifyStepInstruction(b2, sizeof(b2), 0, &len) == HVSNAP_STEP_PUSHF && len == 2);
        const unsigned char b3[] = { 0x9D };
        CHECK(SvClassifyStepInstruction(b3, sizeof(b3), 0, &len) == HVSNAP_STEP_POPF && len == 1);
    }

    // Unsafe RFLAGS / privilege transfers must be refused
    {
        const unsigned char syscall1[]  = { 0x0F, 0x05 };
        const unsigned char syscall2[]  = { 0x48, 0x0F, 0x05 };
        const unsigned char sysret1[]   = { 0x0F, 0x07 };
        const unsigned char sysret2[]   = { 0x48, 0x0F, 0x07 };
        const unsigned char sysenter[]  = { 0x0F, 0x34 };
        const unsigned char sysexit[]   = { 0x0F, 0x35 };
        const unsigned char iret1[]     = { 0xCF };
        const unsigned char iretq[]     = { 0x48, 0xCF };
        const unsigned char int3[]      = { 0xCC };
        const unsigned char int2e[]     = { 0xCD, 0x2E };
        const unsigned char into_op[]   = { 0xCE };
        const unsigned char int1[]      = { 0xF1 };
        const unsigned char movSs[]     = { 0x8E, 0xD0 };       // mov ss, ax (ModRM.reg=2)
        const unsigned char movSsRex[]  = { 0x48, 0x8E, 0xD0 }; // rex.w mov ss, rax
        const unsigned char movSsTrunc[]= { 0x8E };             // truncated ModRM at page end
        const unsigned char movDs[]     = { 0x8E, 0xD8 };       // mov ds, ax (ModRM.reg=3 -> normal)
        const unsigned char popSs32[]   = { 0x17 };             // 32-bit compat pop ss -> refuse
        CHECK(SvClassifyStepInstruction(syscall1, sizeof(syscall1), 1, &len) == HVSNAP_STEP_REFUSE && len == 2);
        CHECK(SvClassifyStepInstruction(syscall2, sizeof(syscall2), 1, &len) == HVSNAP_STEP_REFUSE && len == 3);
        CHECK(SvClassifyStepInstruction(sysret1,  sizeof(sysret1),  1, &len) == HVSNAP_STEP_REFUSE && len == 2);
        CHECK(SvClassifyStepInstruction(sysret2,  sizeof(sysret2),  1, &len) == HVSNAP_STEP_REFUSE && len == 3);
        CHECK(SvClassifyStepInstruction(sysenter, sizeof(sysenter), 1, &len) == HVSNAP_STEP_REFUSE && len == 2);
        CHECK(SvClassifyStepInstruction(sysexit,  sizeof(sysexit),  1, &len) == HVSNAP_STEP_REFUSE && len == 2);
        CHECK(SvClassifyStepInstruction(iret1,    sizeof(iret1),    1, &len) == HVSNAP_STEP_REFUSE && len == 1);
        CHECK(SvClassifyStepInstruction(iretq,    sizeof(iretq),    1, &len) == HVSNAP_STEP_REFUSE && len == 2);
        CHECK(SvClassifyStepInstruction(int3,     sizeof(int3),     1, &len) == HVSNAP_STEP_REFUSE && len == 1);
        CHECK(SvClassifyStepInstruction(int2e,    sizeof(int2e),    1, &len) == HVSNAP_STEP_REFUSE && len == 2);
        CHECK(SvClassifyStepInstruction(into_op,  sizeof(into_op),  1, &len) == HVSNAP_STEP_REFUSE && len == 1);
        CHECK(SvClassifyStepInstruction(int1,     sizeof(int1),     1, &len) == HVSNAP_STEP_REFUSE && len == 1);
        CHECK(SvClassifyStepInstruction(movSs,     sizeof(movSs),     1, &len) == HVSNAP_STEP_REFUSE && len == 2);
        CHECK(SvClassifyStepInstruction(movSsRex,  sizeof(movSsRex),  1, &len) == HVSNAP_STEP_REFUSE && len == 3);
        CHECK(SvClassifyStepInstruction(movSsTrunc,sizeof(movSsTrunc),1, &len) == HVSNAP_STEP_REFUSE);
        CHECK(SvClassifyStepInstruction(movDs,     sizeof(movDs),     1, &len) == HVSNAP_STEP_NORMAL);
        CHECK(SvClassifyStepInstruction(popSs32,   sizeof(popSs32),   0, &len) == HVSNAP_STEP_REFUSE && len == 1);
        CHECK(SvClassifyStepInstruction(popSs32,   sizeof(popSs32),   1, &len) == HVSNAP_STEP_NORMAL);
    }

    // Cross-page truncation & invalid length bounds must be refused
    {
        const unsigned char truncEscape[] = { 0x0F, 0x05 };
        CHECK(SvClassifyStepInstruction(truncEscape, 1, 1, &len) == HVSNAP_STEP_REFUSE);
        const unsigned char truncRexEsc[] = { 0x48, 0x0F, 0x05 };
        CHECK(SvClassifyStepInstruction(truncRexEsc, 2, 1, &len) == HVSNAP_STEP_REFUSE);
        const unsigned char truncPref[]   = { 0x66, 0x9C };
        CHECK(SvClassifyStepInstruction(truncPref, 1, 1, &len) == HVSNAP_STEP_REFUSE);
        const unsigned char tooManyPref[16] = {
            0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,
            0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x9C
        };
        CHECK(SvClassifyStepInstruction(tooManyPref, sizeof(tooManyPref), 1, &len) == HVSNAP_STEP_REFUSE);
        CHECK(SvClassifyStepInstruction(nullptr, 4, 1, &len) == HVSNAP_STEP_REFUSE);
        CHECK(SvClassifyStepInstruction(truncPref, 0, 1, &len) == HVSNAP_STEP_REFUSE);
    }

    // Ordinary instructions must return HVSNAP_STEP_NORMAL
    {
        const unsigned char nop[]      = { 0x90 };
        const unsigned char movReg[]   = { 0x48, 0x89, 0xD8 };
        const unsigned char jmpRel32[] = { 0xE9, 0x10, 0x00, 0x00, 0x00 };
        const unsigned char multiNop[] = { 0x0F, 0x1F, 0x44, 0x00, 0x00 };
        const unsigned char jzRel32[]  = { 0x0F, 0x84, 0x20, 0x00, 0x00, 0x00 };
        const unsigned char sahf[]     = { 0x9E };
        const unsigned char lahf[]     = { 0x9F };
        CHECK(SvClassifyStepInstruction(nop,      sizeof(nop),      1, &len) == HVSNAP_STEP_NORMAL);
        CHECK(SvClassifyStepInstruction(movReg,   sizeof(movReg),   1, &len) == HVSNAP_STEP_NORMAL);
        CHECK(SvClassifyStepInstruction(jmpRel32, sizeof(jmpRel32), 1, &len) == HVSNAP_STEP_NORMAL);
        CHECK(SvClassifyStepInstruction(multiNop, sizeof(multiNop), 1, &len) == HVSNAP_STEP_NORMAL);
        CHECK(SvClassifyStepInstruction(jzRel32,  sizeof(jzRel32),  1, &len) == HVSNAP_STEP_NORMAL);
        CHECK(SvClassifyStepInstruction(sahf,     sizeof(sahf),     1, &len) == HVSNAP_STEP_NORMAL);
        CHECK(SvClassifyStepInstruction(lahf,     sizeof(lahf),     1, &len) == HVSNAP_STEP_NORMAL);
    }
}

void TestSnapshotOutput()
{
    char selfPath[MAX_PATH] = {};
    CHECK(GetModuleFileNameA(nullptr, selfPath, MAX_PATH) != 0);

    std::string cmd = std::string("\"") + selfPath + "\" --child";
    std::vector<char> cmdBuf(cmd.begin(), cmd.end());
    cmdBuf.push_back('\0');

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    BOOL created = CreateProcessA(selfPath, cmdBuf.data(), nullptr, nullptr, FALSE,
                                  CREATE_SUSPENDED, nullptr, nullptr, &si, &pi);
    CHECK(created != FALSE);
    if (!created) { return; }

    char tempBase[MAX_PATH] = {};
    CHECK(GetTempPathA(MAX_PATH, tempBase) != 0);
    char outDirBuf[MAX_PATH] = {};
    _snprintf_s(outDirBuf, sizeof(outDirBuf), _TRUNCATE, "%shvsnap_ut_%lu", tempBase, GetCurrentProcessId());
    std::string outDir(outDirBuf);
    RemoveDirectoryRecursive(outDir);

    const unsigned long long fakeRip = 0x140001234ULL;
    const std::string snapDir = outDir + "\\snapshot_full_ut_000_rip140001234";

    // 1) Full v2 + v3 capture with descriptor tables present
    Ext3DescriptorTables dt{};
    dt.present = true;
    dt.gdtr_base = 0xfffff80011223000ULL;
    dt.gdtr_limit = 0x57;
    dt.idtr_base = 0xfffff80044556000ULL;
    dt.idtr_limit = 0xfff;
    dt.ldtr_selector = 0x0;
    dt.ldtr_base = 0x0;
    dt.ldtr_limit = 0x0;
    dt.ldtr_attrib = 0x0;
    dt.tr_selector = 0x40;
    dt.tr_base = 0xfffff80077889000ULL;
    dt.tr_limit = 0x67;
    dt.tr_attrib = 0x8b;

    bool ok1 = WriteSnapshot(pi.hProcess, pi.dwProcessId, pi.dwThreadId, fakeRip,
                             outDir, "ut",
                             0x0, 0x123000, true,
                             0x80050031ULL, 0x0, 0x1a0000ULL, 0x406f8ULL, 0xd01ULL, true,
                             0xffff0ff0ULL, 0x400ULL, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0,
                             0x12345678ULL, 0, 0, true,
                             dt, true);
    CHECK(ok1);

    std::string hvtraceJson, extJson, ext3Json;
    CHECK(ReadWholeFile(snapDir + "\\hvtrace.json", hvtraceJson));
    CHECK(ReadWholeFile(snapDir + "\\snapshot.ext.json", extJson));
    CHECK(ReadWholeFile(snapDir + "\\snapshot.ext3.json", ext3Json));
    CHECK(FileExists(snapDir + "\\manifest.txt"));
    CHECK(FileExists(snapDir + "\\ut_000_rip140001234_regs.txt"));

    CHECK(IsValidJson(hvtraceJson));
    CHECK(IsValidJson(extJson));
    CHECK(IsValidJson(ext3Json));

    // Verify one shared created_utc timestamp across hvtrace.json, snapshot.ext.json, and snapshot.ext3.json
    auto extractCreatedUtc = [](const std::string& json) -> std::string {
        const std::string key = "\"created_utc\": \"";
        size_t pos = json.find(key);
        if (pos == std::string::npos) { return std::string(); }
        pos += key.size();
        size_t end = json.find('"', pos);
        if (end == std::string::npos) { return std::string(); }
        return json.substr(pos, end - pos);
    };
    std::string tsHvtrace = extractCreatedUtc(hvtraceJson);
    std::string tsExt     = extractCreatedUtc(extJson);
    std::string tsExt3    = extractCreatedUtc(ext3Json);
    CHECK(!tsHvtrace.empty());
    CHECK(tsHvtrace == tsExt);
    CHECK(tsHvtrace == tsExt3);

    // Verify schema IDs, descriptor table fields, and corrected leaf15 names
    CHECK(extJson.find("\"slf.hvtrace.snapshot-ext.v2\"") != std::string::npos);
    CHECK(extJson.find("\"xcr0\": null") == std::string::npos);
    CHECK(ext3Json.find("\"slf.hvtrace.snapshot-ext.v3\"") != std::string::npos);
    CHECK(ext3Json.find("\"0xfffff80011223000\"") != std::string::npos);
    CHECK(ext3Json.find("\"0x8b\"") != std::string::npos);
    CHECK(ext3Json.find("leaf15_core_clock_numerator") == std::string::npos);
    CHECK(ext3Json.find("leaf15_ref_clock_denominator") == std::string::npos);
    CHECK(ext3Json.find("leaf15_nominal_tsc_hz") == std::string::npos);
    CHECK(ext3Json.find("\"name\": \"hvtrace.json\"") != std::string::npos);
    CHECK(ext3Json.find("\"name\": \"manifest.txt\"") != std::string::npos);
    CHECK(ext3Json.find("\"name\": \"snapshot.ext.json\"") != std::string::npos);
    CHECK(ext3Json.find("\"name\": \"snapshot.ext3.json\"") == std::string::npos);

    int l0[4] = {};
    __cpuid(l0, 0);
    if ((unsigned)l0[0] < 0x15u)
    {
        CHECK(ext3Json.find("\"leaf15_tsc_crystal_ratio_denominator\"") == std::string::npos);
        CHECK(ext3Json.find("\"leaf16_base_mhz\"") == std::string::npos);
        CHECK(ext3Json.find("\"CPUID 0x15/0x16 not enumerated by this CPU\"") != std::string::npos);
    }

    // 2) Stale-file exclusion + descriptor_tables absent check in reused dir
    {
        FILE* stale = nullptr;
        CHECK(fopen_s(&stale, (snapDir + "\\stale_unrelated_file.bin").c_str(), "wb") == 0 && stale != nullptr);
        if (stale != nullptr)
        {
            const char msg[] = "stale";
            fwrite(msg, 1, sizeof(msg) - 1, stale);
            fclose(stale);
        }
        Ext3DescriptorTables absentDt{};
        bool ok2 = WriteSnapshot(pi.hProcess, pi.dwProcessId, pi.dwThreadId, fakeRip,
                                 outDir, "ut",
                                 0, 0, false, 0, 0, 0, 0, 0, false,
                                 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, false,
                                 absentDt, true);
        CHECK(ok2);
        std::string ext3Json2;
        CHECK(ReadWholeFile(snapDir + "\\snapshot.ext3.json", ext3Json2));
        CHECK(IsValidJson(ext3Json2));
        CHECK(ext3Json2.find("stale_unrelated_file.bin") == std::string::npos);
        CHECK(ext3Json2.find("\"driver without descriptor-table capture (pre-v3 tier)") != std::string::npos);
    }

    // 3) --no-ext3 deletes any pre-existing snapshot.ext3.json in a reused directory
    {
        CHECK(FileExists(snapDir + "\\snapshot.ext3.json"));
        Ext3DescriptorTables absentDt{};
        bool ok3 = WriteSnapshot(pi.hProcess, pi.dwProcessId, pi.dwThreadId, fakeRip,
                                 outDir, "ut",
                                 0, 0, false, 0, 0, 0, 0, 0, false,
                                 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, false,
                                 absentDt, false);
        CHECK(ok3);
        CHECK(!FileExists(snapDir + "\\snapshot.ext3.json"));
        CHECK(FileExists(snapDir + "\\snapshot.ext.json"));
    }

    // 4) Fail-closed when output directory cannot be created (regular file used as parent dir)
    {
        std::string blockingFile = outDir + "\\not_a_dir";
        FILE* bf = nullptr;
        CHECK(fopen_s(&bf, blockingFile.c_str(), "wb") == 0 && bf != nullptr);
        if (bf != nullptr) { fclose(bf); }
        Ext3DescriptorTables absentDt{};
        bool okFail = WriteSnapshot(pi.hProcess, pi.dwProcessId, pi.dwThreadId, fakeRip,
                                    blockingFile, "ut",
                                    0, 0, false, 0, 0, 0, 0, 0, false,
                                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, false,
                                    absentDt, true);
        CHECK(!okFail);
    }

    // 5) When control_state has CR4.OSXSAVE=0, v2 cpuid must OMIT xcr0 (never emit null)
    {
        Ext3DescriptorTables absentDt{};
        bool okNoXcr0 = WriteSnapshot(pi.hProcess, pi.dwProcessId, pi.dwThreadId, fakeRip,
                                      outDir, "noxcr0",
                                      0x0, 0x123000, true,
                                      0x80050031ULL, 0x0, 0x1a0000ULL, 0x006f8ULL /* OSXSAVE bit 18 = 0 */,
                                      0xd01ULL, true,
                                      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, false,
                                      absentDt, false);
        CHECK(okNoXcr0);
        std::string noXcr0Dir = outDir + "\\snapshot_full_noxcr0_000_rip140001234";
        std::string noXcr0Ext;
        CHECK(ReadWholeFile(noXcr0Dir + "\\snapshot.ext.json", noXcr0Ext));
        CHECK(IsValidJson(noXcr0Ext));
        CHECK(noXcr0Ext.find("\"xcr0\"") == std::string::npos);
    }

    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    RemoveDirectoryRecursive(outDir);
}

} // namespace

int main(int argc, char** argv)
{
    if (argc > 1 && strcmp(argv[1], "--child") == 0)
    {
        return 0;
    }

    TestAbiLayout();
    TestStepDecoder();
    TestSnapshotOutput();

    printf("[*] hvsnap unit tests: %d passed, %d failed\n", g_Passed, g_Failed);
    return (g_Failed == 0) ? 0 : 1;
}
