# hvsnap

Guest-invisible, point-in-time capture of protected / packed / self-checking
Windows x64 targets, built on an **AMD-V (SVM) hypervisor** whose trap lives in
the **nested page tables (NPT)**: no target byte is modified, no guest-visible
register reveals it, and code-integrity checksums read pristine bytes. A
user-mode controller (`hvctl`) drives it.

*(Renamed from `hvtrace`, 2026-11-11 — tool, binary, driver, service and device
names. File and schema names keep the `hvtrace` prefix for compatibility; a
format rename would be a separate, versioned change: snapshots still write
provenance to `hvtrace.json` and the sidecar schema ID
`slf.hvtrace.snapshot-ext.v2`, because the engine and every existing capture
read exactly those.)*

## Capabilities

- **Freeze at an exact RIP** — NPT no-execute on the covering 4 KB leaf;
  non-target instructions on the page are stepped over (self-correcting), so
  the target always parks *at* the requested instruction.
- **Full snapshot** (`hvctl snapshot`) — the whole address space in
  Pinscan-compatible format (`regs.txt`, TEB/PEB, full stack, TLS blocks,
  per-region dumps, `manifest.txt` page walk), taken with **every thread
  suspended** — a coherent point-in-time image.
- **Extended-state sidecar** (`snapshot.ext.json`, schema
  `slf.hvtrace.snapshot-ext.v2`) — same-hit guest state (FS/GS bases, CR0/2/3/4,
  EFER, DR6/7, SYSCALL/SYSENTER MSRs, CPL, PAT, DBGCTL, guest-visible TSC,
  TSC_AUX, CR8), full parked x87/SSE state, and CPUID/xcr0 host facts — every
  field provenance-labeled; absent is reported, never zero-filled.
- **v3 sidecar** (`snapshot.ext3.json`, schema
  `slf.hvtrace.snapshot-ext.v3`; **see `V3.md`**) — measured CPU identity
  (leaf-0 vendor string), TSC calibration leaves, descriptor tables
  (GDTR/IDTR/LDTR/TR at the park event — SGDT/SIDT/SLDT/STR ground truth),
  XSAVE upper state (YMM halves, k-masks, ZMM), and a sha256 integrity list
  of every file emitted by this capture. The v2 schema ID is unchanged; `--no-ext3`
  skips it. Hardware-validated on AMD Ryzen 9 5950X since 2026-11-13 (`V3.md`).
- **Debugger hand-off** (`debug` / `--handoff`) — leaves the thread suspended
  exactly at the RIP with the trap removed, for x64dbg/WinDbg attach.
- **Register trace** (`trace`) — per-hit GPR/RIP/RFLAGS/CR3/segment records on
  every hit of a RIP (loop/dispatcher observation), ring-buffered with honest
  overrun counting.
- **Conditional freeze** (`--when rcx==0x5`, `--skip N`) — arm on hot addresses.
- **TSC cloak** (`--cloak`) — subtracts the frozen interval from the target's
  RDTSC/RDTSCP so cross-freeze timing checks see no gap (~67× reduction
  measured).
- **One-shot flows** — `--launch`/`--args` (catch init code race-free),
  `--keep-frozen`, `--hold`, `--terminate-after` (clean thaw then terminate).
- **`probe.exe`** — standalone "when does this VA become mapped/executable"
  diagnostic for picking workable freeze RIPs.

## Status

Hardware-validated on AMD (Ryzen 9 5950X): load/unload cycles, freeze, full
snapshot + v2/v3 sidecars (`fp_state` verified byte-identical to `regs.txt`,
v3 descriptor tables / XSTATE / SHA-256 verified live since 2026-11-13 — see
`V3.md` and `DOCUMENTATION.md` §9), Stage A COW `RECHECK` tracking (live
2026-11-25), trace, debug hand-off, TSC cloak. The 2026-12-03 update (ABI
prefix-size fix, zero-TF-leak `PUSHF*`/`POPF*` DRn step-over, driver/controller
hardening, and `snapshot.cpp` output-integrity fixes) is build- and
unit-test-verified (0 warnings across all targets; ready for the next signed
driver load window).

**Intel hosts:** not supported today — the driver is SVM/AMD-V only. An Intel
VT-x + EPT variant is a recorded future item.

## Build (verified 2026-12-03)

Toolchain: VS2026 (18.10.3) + WDK `WindowsKernelModeDriver10.0`. From the repo
root:

```
hvctl\build-hvctl.cmd     # hvctl.exe  (cl /EHsc /W4, x64)
hvctl\build-probe.cmd     # probe.exe  (cl /EHsc /W3, x64)
hvctl\build-tests.cmd     # test_hvsnap.exe (C++ unit tests)
"C:\Program Files\Microsoft Visual Studio\18\Community\MSBuild\Current\Bin\MSBuild.exe" ^
  hvsnap.sln /p:Configuration=Release /p:Platform=x64 /p:SignMode=Off
```

- `hvctl.exe` — clean, 0 warnings (`/W4`).
- `probe.exe` — clean, 0 warnings.
- `hvsnap.sys` — clean, 0 warnings (`/W4 /WX`); output `x64\Release\hvsnap.sys`;
  `Inf2Cat`/`DrvCat` skipped (no inf/catalog by design). Loading requires
  elevation + test-signing; see `tools/README.md`.

## Feeding the snapshots into Semantic Lifting Framework

Snapshots are consumed by the product as `--input-kind=hvtrace-snapshot` and
read from `hvtrace.json` / `snapshot.ext.json` (`slf.hvtrace.snapshot-ext.*`),
with `snapshot.ext3.json` written alongside as a supplemental v3 sidecar. None
of those format names changed with the tool rename — captures from hvsnap and
from the pre-rename hvtrace builds are interchangeable.

## Building & running

Requires WDK for VS2026, admin for sign/load, VBS/Hyper-V off, test-signing on.
Quick start: `DOCUMENTATION.md` §3–§7 (full manual: architecture, build, host
prep, every `hvctl` option, output formats, design notes). Host prep and
sign/load/unload scripts: `tools/README.md`. Consuming captures:
**`OUTPUT-FORMAT.md`** — the complete parser-oriented reference for every
emitted file (row/field lists, filename grammars, provenance rules, examples).

## Provenance & license

MIT — see `LICENSE` (Copyright (c) 2026 SLF Labs).

Fork of [tandasat/SimpleSvm](https://github.com/tandasat/SimpleSvm) (MIT), with
the NPT execute-trap machinery adapted from
[tandasat/SimpleSvmHook](https://github.com/tandasat/SimpleSvmHook) (MIT) —
verbatim MIT notices in `THIRD_PARTY/`, derivation record in `LINEAGE.md`;
they apply to the derived portions (see `LINEAGE.md` for the file map).
