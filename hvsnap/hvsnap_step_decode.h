#pragma once

//
// Pure, dependency-free x86-64 / compat-mode step-over instruction classifier
// for hvsnap's NPT single-step-over path. Shared by the kernel driver
// (hvsnap.cpp, GIF == 0, reading the pinned page's non-paged kernel mapping)
// and user-mode unit tests.
//
// Purpose (Z's 2026-12-01 hardware finding + F's RE-Z-HVSNAP-TF-LEAK design):
// On AMD-V (no Intel MTF), stepping a non-target instruction on the trapped
// 4 KB page uses RFLAGS.TF. If the stepped instruction saves RFLAGS (PUSHF*),
// the hypervisor's TF leaks into guest memory and a later POPF* crashes the
// guest with STATUS_SINGLE_STEP (0x80000004). Likewise POPF* overwrites TF,
// and SYSCALL/SYSRET/SYSENTER/SYSEXIT/IRET/INT* transfer RFLAGS across
// privilege or exception frames (e.g. Windows IA32_FMASK clears TF on SYSCALL
// while saving TF=1 into R11).
//
// Classification:
//   - HVSNAP_STEP_PUSHF / HVSNAP_STEP_POPF: non-branching, exact length known;
//     stepped using a DR0 execute breakpoint at (RIP + instrLen) with
//     RFLAGS.TF untouched so the guest never observes a phantom TF bit.
//   - HVSNAP_STEP_REFUSE: privilege/exception RFLAGS transfer or truncated
//     cross-page prefix/escape; refuse cleanly rather than leak TF or hang.
//   - HVSNAP_STEP_NORMAL: ordinary instruction; stepped with RFLAGS.TF +
//     interrupt shadow as before.
//

#ifdef __cplusplus
extern "C" {
#endif

typedef enum _HVSNAP_STEP_KIND
{
    HVSNAP_STEP_NORMAL = 0,
    HVSNAP_STEP_PUSHF  = 1,
    HVSNAP_STEP_POPF   = 2,
    HVSNAP_STEP_REFUSE = 3
} HVSNAP_STEP_KIND;

static __inline
HVSNAP_STEP_KIND
SvClassifyStepInstruction (
    const unsigned char* Bytes,
    unsigned long long AvailableBytes,
    int Is64BitMode,
    unsigned int* OutInstrLen
    )
{
    unsigned int maxLen;
    unsigned int pos;
    int hasLock;
    unsigned char op;
    unsigned char op2;

    if (OutInstrLen != 0)
    {
        *OutInstrLen = 0;
    }
    if (Bytes == 0 || AvailableBytes == 0)
    {
        return HVSNAP_STEP_REFUSE;
    }

    maxLen = (AvailableBytes > 15ULL) ? 15u : (unsigned int)AvailableBytes;
    pos = 0;
    hasLock = 0;

    //
    // Consume legacy prefixes and optional REX (64-bit mode only).
    //
    while (pos < maxLen)
    {
        unsigned char b = Bytes[pos];
        if (b == 0xF0u)
        {
            hasLock = 1;
            ++pos;
            continue;
        }
        if (b == 0xF2u || b == 0xF3u ||
            b == 0x26u || b == 0x2Eu || b == 0x36u || b == 0x3Eu ||
            b == 0x64u || b == 0x65u || b == 0x66u || b == 0x67u)
        {
            ++pos;
            continue;
        }
        if (Is64BitMode != 0 && (b >= 0x40u && b <= 0x4Fu))
        {
            ++pos;
            continue;
        }
        break;
    }

    if (pos >= maxLen)
    {
        //
        // Either >15 prefix bytes (invalid / #UD) or the opcode lies past the
        // end of this 4 KB page; refuse safely rather than guess.
        //
        return HVSNAP_STEP_REFUSE;
    }

    op = Bytes[pos];
    if (op == 0x9Cu)
    {
        if (OutInstrLen != 0) { *OutInstrLen = pos + 1u; }
        return (hasLock != 0) ? HVSNAP_STEP_REFUSE : HVSNAP_STEP_PUSHF;
    }
    if (op == 0x9Du)
    {
        if (OutInstrLen != 0) { *OutInstrLen = pos + 1u; }
        return (hasLock != 0) ? HVSNAP_STEP_REFUSE : HVSNAP_STEP_POPF;
    }
    if (op == 0xCFu || op == 0xCCu || op == 0xCEu || op == 0xF1u)
    {
        if (OutInstrLen != 0) { *OutInstrLen = pos + 1u; }
        return HVSNAP_STEP_REFUSE;
    }
    if (op == 0x17u && Is64BitMode == 0)
    {
        // 32-bit compatibility mode POP SS creates an interrupt/TF shadow that
        // suppresses #DB across the following instruction.
        if (OutInstrLen != 0) { *OutInstrLen = pos + 1u; }
        return HVSNAP_STEP_REFUSE;
    }
    if (op == 0x8Eu)
    {
        // MOV Sreg, r/m16: refuse MOV SS (ModRM.reg == 2) or truncated ModRM
        // at page end because MOV SS suppresses #DB across the next instruction.
        if (pos + 1u >= maxLen)
        {
            return HVSNAP_STEP_REFUSE;
        }
        if (((Bytes[pos + 1u] >> 3) & 0x7u) == 2u)
        {
            if (OutInstrLen != 0) { *OutInstrLen = pos + 2u; }
            return HVSNAP_STEP_REFUSE;
        }
        return HVSNAP_STEP_NORMAL;
    }
    if (op == 0xCDu)
    {
        if (OutInstrLen != 0) { *OutInstrLen = (pos + 2u <= maxLen) ? (pos + 2u) : maxLen; }
        return HVSNAP_STEP_REFUSE;
    }
    if (op == 0x0Fu)
    {
        if (pos + 1u >= maxLen)
        {
            //
            // Second opcode byte lies on the next 4 KB page (or exceeds 15B);
            // refuse safely so SYSCALL/SYSENTER/SYSRET/SYSEXIT at page end
            // cannot slip through.
            //
            return HVSNAP_STEP_REFUSE;
        }
        op2 = Bytes[pos + 1u];
        if (op2 == 0x05u || op2 == 0x07u || op2 == 0x34u || op2 == 0x35u)
        {
            if (OutInstrLen != 0) { *OutInstrLen = pos + 2u; }
            return HVSNAP_STEP_REFUSE;
        }
        return HVSNAP_STEP_NORMAL;
    }

    return HVSNAP_STEP_NORMAL;
}

#ifdef __cplusplus
}
#endif
