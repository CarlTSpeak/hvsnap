# Changelog

## 2026-11-25 — Stage A VA-traps (branch z/va-traps-20261125)

**Defect (owner: "basic unpacking")**: an NPT execute-trap armed at launch on
a page the loader later rewrites never fires. `SvArmNptTrap` resolved the
target VA once (MmGetPhysicalAddress), pinned that frame with an MDL and
NXed its 4 KB leaf — after the loader's in-place decryption copy-on-writes
the RWX image page, the VA executes a NEW private frame while the trap
watches the OLD pinned one. Seen at 0x142b16d78 (vmp_init_decrypt_vm_entry)
and 0x142b6ceaa (_isindst_nolock); untouched RWX regions trap fine.

**Fix (Stage A)**: new `HVSNAP_IOCTL_RECHECK` — re-resolve the trapped VA
and MOVE the trap when its backing frame changed. The move never repoints a
live leaf's PFN (that would alias old-GPA accesses onto the new frame):
(1) restore the old 2 MB PDE + nested-TLB flush, free the old split table,
unlock the old MDL (NptArmed stays 1 so an in-flight #NPF handler always
sees a valid g_Target); (2) pin the new frame and install a fresh split
table + NX leaf for the NEW GPA — its own 2 MB region, its own saved PDE;
(3) flush. Mid-move failure finishes a full disarm (no half-armed state).
Serialized by `g_RecheckBusy`; no-op success when unchanged/not armed/
already parked. `hvctl` polls RECHECK in the wait-for-hit loop
(`--recheck-ms=N`, default 250, 0 = off), prints every move, and does one
final re-resolve before reporting no-hit (with a 1 s grace wait after a
final move).

**Compatibility**: ARM/DISARM/QUERY unchanged; RECHECK is additive; old
hvctl against new driver simply never rechecks (same behavior as before
the fix). No record-format or output change.

**Not yet done**: Stage B (guest page-table watch: write-trap the PTE
chain so the move is event-driven instead of polled) and the on-machine
regression (load window required; regression cases 0x142b16d78 and
0x142b6ceaa must fire from --launch, untouched-page traps unchanged).

**Re-split fix (pre-review, same branch)**: `SvFillSplitTableFromPde` — the
identity-fill now handles BOTH PDE shapes: a 2MB large page (base = PFN<<9)
and an ALREADY-SPLIT table pointer (the existing 512 leaves are copied via
MmGetVirtualForPhysical, so a second COW move re-splits the same region
without building leaves from a table pointer misread as a frame). Used by
both ARM and RECHECK. Gap found by self-review during F's independent
kernel-safety review; flagged to F before the review landed.

**Review fixes (F's kernel-safety review of b738052 + 8403e90)**:
(1) BLOCKING — RECHECK now tracks a `newLocked` flag: an MDL whose
`MmProbeAndLockPages` raised is freed without unlocking (no bugcheck /
refcount corruption when the target exits or unmaps between polls), and
the error propagates instead of returning SUCCESS. (2) The new split
table is allocated AND filled BEFORE any teardown, so `SplitTable` is
never null while `NptArmed` is 1; the #DB handler null+arm checks before
touching the table. (3) The >1 TB check and the table allocation moved
before the swap — every failure path now leaves the old trap fully armed.
(4) gpa comes from the locked MDL's PFN (`MmGetMdlPfnArray[0]`), not a
second lookup — in both RECHECK and ARM. (5) PDE writes build the entry
in a local and publish with ONE 64-bit store — no concurrent walk can
observe a not-present or frame-0 PDE — in RECHECK and ARM. (8) hvctl
surfaces RECHECK DeviceIoControl failures instead of silently reporting
'no hit'. Non-blocking (6)/(7) accepted as-is per the review.

**Review-2 fixes** (second kernel-safety review):
(1) BLOCKING — `SvFillSplitTableFromPde` now fills ONLY from a 2MB
large-page PDE and refuses anything else (the already-split copy path
misread a table pointer through the 2MB view — wrong frame, unchecked
copy, and it would have carried the OLD NX leaf into the new table,
bugchecking the #NPF handler). A same-region RECHECK move fills from
`g_Target.SavedPde` (the original large page) instead; the copy and
`MmGetVirtualForPhysical` are gone.
(2) BLOCKING — the swap retires the OLD leaf FIRST (restore original PDE
+ flush) and only then publishes the new state and repoints, so an
old-frame fetch on another core always matches the still-live
`TargetGpa` (no :1095 bugcheck window, no half-published handler state).
(3) The #DB handler clears our TF on the bail-out path too and reads
the table through one local.
(4) All three PDE publications are `InterlockedExchange64` stores (the
single 64-bit write is guaranteed by the language, not just by intent).
(5) hvctl stops RECHECK polling after the first failure (a target that
exits would otherwise print the error every 250 ms).

## 2026-11-29 — RECHECK follow-ups (branch z/recheck-followups-20261129)

**hvctl: polling no longer stops at the first failed RECHECK** (replaces
(5) above). The on-machine regression of 2026-11-25 showed why: one
RECHECK call failed with error 998 while the game unpacked, polling
stopped, and the trap was lost; a retry hit. `--recheck-failures=N`
(default 5, 0 = never) stops polling only after N failed calls in a row,
and a success restarts the count. The first failure of a run and then
every 16th are printed. A driver with no RECHECK is recognised at the
first poll and reported once (see the follow-ups below: error 1 only).

**hvctl: the last QUERY always runs.** The final QUERY before "Timed
out with no hit" ran only while RECHECK was on, so with `--recheck-ms 0`
(or after polling had stopped) a hit landing between the loop's last
poll and its deadline was reported as no hit. It now always runs; the
final RECHECK and its one-second grace wait run whenever RECHECK is
still usable.

**hvctl: every hit path takes the measured state.** Only the poll loop
read the extended state (segment bases, control registers, descriptor
tables); a hit found by the final QUERY or by the grace wait left those
zero. All three paths now share one reader. Found by review of the
three paths; not seen on the machine.

**Driver: DISARM's PDE restore is one atomic 64-bit store**
(`InterlockedExchange64`), like ARM and the two publications in
RECHECK. No behavioural change.

**Not changed, and why (corrected the same day, after F's review).** The
#DB step-over handler re-reads the table and the index instead of a pair
recorded at #NPF time. The commit text of e039a64 and the first version of
this paragraph said the index survives a move because it is fixed by the
trapped page. That was wrong: `PtIndex` is `(GPA >> 12) & 0x1FF` of the
frame, and RECHECK publishes a new one on every move (it matches the old
one by 1 in 512). The re-read is still right, for another reason: a
stepped instruction that faults into Windows leaves the core stepping, so
the #DB can arrive after a whole move. Re-reading then acts on the live
table and its current leaf, which is harmless; a pair saved at #NPF time
would write into the freed old table.

**Review follow-ups (F's kernel-safety review of e039a64: safe to load for
a test, no blocking finding, no regression).**
- Driver (a): the #NPF and #DB handlers read the split table once (a
  locked read) and touch it only through an entry whose frame is the target
  page's; TargetGpa and PtIndex are read after it, with acquire reads.
  RECHECK publishes the table last, in one locked store, after `TargetGpa`
  and `PtIndex` (plain stores, a barrier, the locked publish; MSVC treats
  the Interlocked intrinsics as compiler barriers). What rules out a new
  table under an old pair is that publish order, with the reader's locked
  read first. The frame test itself rejects only a pair that disagrees with
  the table it was read with: a same-region old table under a new pair
  passes it and is written into, which is harmless because that table is
  retired (see the next bullet). Before, a compiler reorder could pair the
  new table with the old index and put NX on an unrelated leaf, which the
  #NPF handler refuses, and bugchecks on.
- Driver (b): DISARM keeps a second nested-TLB flush between clearing
  `NptArmed` and freeing the table, as RECHECK does: a #DB that passed
  the armed check just before the exchange is through before the table
  goes away.
- Driver (c), target only: a re-fault on a core that is already stepping
  no longer overwrites `GuestTfWasSet` with our own TF (the #DB would then
  have left TF set: EXCEPTION_SINGLE_STEP in the target). Not fixed: a
  faulting step can migrate cores, and the #DB then lands where `Stepping`
  is FALSE and is reflected to the guest.
- Driver: `HVSNAP_RECHECK_REPLY.Reserved` is now `State` (0 unchanged,
  1 moved, 2 not armed, 3 parked). Same size and offset; a driver built
  before it zeroed the word, which reads as 0.
- hvctl: only error 1 (STATUS_INVALID_DEVICE_REQUEST) means "this driver
  has no RECHECK". Error 50 (STATUS_NOT_SUPPORTED) is this driver refusing
  a frame above its 1 TB map and gets its own line, saying the trap stays
  on the old frame; it counts toward `--recheck-failures` like the other
  real failures (21, 87, 170, 998, 1450). A failed RECHECK no longer says
  "stale or disarmed" (nothing is disarmed: the trap stays armed on the
  old frame). A success after failures prints a line. "Not armed" and
  "already parked" replies print a line and stop the polling. "Timed out
  with no hit" says when polling had stopped, or was off.
- Answered by F (re-review of 529cadf): the flush is `KeIpiGenericCall`,
  and it does retire every handler. GIF stays 0 for the whole of a #NPF or
  #DB handler (the loop in x64.asm has no STGI), INTR is not intercepted,
  and nothing waits or loops between a handler's read of the table and its
  write, so a core takes the flush IPI only back in guest mode, after its
  handler has returned. Free-after-flush in RECHECK and DISARM is sound.
  The rule is written above `g_StepState` in hvsnap.cpp, so that a change
  adding STGI, a wait or a loop to those paths cannot break it silently.

**Re-review follow-ups (F on 529cadf: safe to load for a test, no blocking
finding, no regression).**
- hvctl: the final RECHECK runs whenever RECHECK can help (not only while
  polling was still on), and waits for the hit on "parked" as well as on
  "moved". A park landing after the final QUERY used to be reported as no
  hit, and cleanup then disarmed and freed the park stub under the parked
  thread. "Parked" and "hit" are two flags: the park claims `Hit`, writes
  the register payload, publishes `HitTid`, and only then sets `HitReady`,
  which is what QUERY reports; the gap is a few dozen instructions, so the
  retry on "parked" is 5 s. If the record is still not read, the target is
  released the way the hit path ends: disarm first (that releases the
  driver's lock on the target's page), then any thread parked on the stub
  is moved back to the target address and resumed, and cleanup proceeds.
  A first version of this (e77c701) left the trap armed instead and could
  then have terminated the target with the page lock held, which bugchecks
  the host (PROCESS_HAS_LOCKED_PAGES); F rejected it, and it is gone.
- hvctl: DISARM's result is checked, in cleanup and before the thaw. If it
  fails, the target is not terminated and the park stub (target memory,
  allocated by hvctl with VirtualAllocEx) is not freed, and the output says
  the driver still holds its lock.
- hvctl: one failure no longer prints both "polling goes on" and "Polling
  stopped" (`--recheck-failures 1`, or a multiple of 16). The timeout line
  says why polling stopped, and blames an old frame only after failed calls.
- Driver: TargetGpa and PtIndex are acquire reads, taken after the locked
  read of the table. The scope of the frame test is as stated under (a)
  above. The rule that makes free-after-flush sound (GIF 0 for the whole of
  a handler, no STGI, no waiting on the #NPF/#DB paths) is written above
  `g_StepState`.
- Left on F's list, not done: a park racing in after the resolve reports
  State 0 instead of PARKED (harmless); a stale `Stepping` flag keeps that
  step's `GuestTfWasSet` (target only); ARM, DISARM and RECHECK are not
  serialized against each other (older than this PR; a mutex around the
  three IOCTLs would close it).

**Round 3 (F on bc2f2cd): not yet, for one blocking item that is older
than this PR and is in the PR 6 driver too.** The target can exit while
the trap's page lock is held, and hvctl cannot prevent it: the lock is
taken in the target's context (ARM, RECHECK); only DISARM or unload
releases it; the driver has no process-exit callback and no
IRP_MJ_CLEANUP; hvctl has no console control handler. It happens when the
target exits, crashes or is killed while armed (a step-over fault
included), or when hvctl is killed, interrupted at the Enter prompts, or
loses its console, so that cleanup never runs. Whether that bugchecks
with PROCESS_HAS_LOCKED_PAGES was not settled by reading. The 2026-11-25
window report does not settle it either: the first run moved the trap
once, stopped polling on error 998, timed out with no hit, and no game
process remained, but whether the game had left by itself before hvctl's
cleanup was not recorded and that run's console log was not kept. The
durable fix is driver-side and is not written: disarm from a
process-exit callback for the target (PsSetCreateProcessNotifyRoutineEx),
which makes DISARM concurrent with RECHECK and so needs the
ARM/DISARM/RECHECK mutex; optionally disarm in IRP_MJ_CLEANUP when the
controller's handle closes, and a console control handler in hvctl.
F also raised the alternative of dropping the pin, now that RECHECK
follows frame changes.

**Round 3, non-blocking, done.**
- The release path goes straight to cleanup after the release. It fell
  through into the hit path: the target was frozen a second time, the exit
  code was 0 instead of 2, and a launched target was left running (J's
  regression: 11 failing checks, one cause).
- The release path suspends each thread, reads and sets its context, and
  resumes it; the park stub is kept unless as many threads were moved off
  it as the driver counted parked.
- The DISARM-failure lines say to unload the driver while the target is
  still alive (they said to wait for the target to exit, which
  contradicts the premise).
- Trace mode and the debugger hand-off check DISARM's result and keep
  `armed` on failure; `--terminate-after` terminates only when the trap is
  not armed.
- The #DB handler reads TargetGpa and PtIndex with acquire reads too (only
  the #NPF handler had them; the changelog had said both).
- Said in the driver: the DISARM IOCTL is idempotent and has no failure
  path once the request has reached it, so hvctl's check of its result
  catches the request not arriving, not a disarm the driver declined.

**Round 3, the blocking item: the target's exit now disarms (F's brief).**
The trap's page lock is charged to the target process, and only DISARM
released it, so a target that exited while armed, or a controller that
died before its cleanup, could leave it held (PROCESS_HAS_LOCKED_PAGES).
Four covers, any one of them sufficient:

1. **Driver: process-exit callback.** `PsSetCreateProcessNotifyRoutine`
   (the plain routine: the Ex variant needs an integrity-checked image).
   On the exit of the armed target, by PID, the WHOLE disarm runs there
   and then, synchronously: it runs before the address space is cleaned,
   so the unlock is in time; a queued worker could be after. The callback
   runs at PASSIVE_LEVEL with normal kernel APCs disabled.
2. **Driver: a fast mutex around ARM, DISARM and RECHECK**, which the exit
   callback makes concurrent. It raises IRQL to APC_LEVEL and disables
   normal kernel APCs, the callback's own state. Everything under it is
   legal there: non-paged pool, the MDL routines, `KeStackAttachProcess`,
   the inter-processor flush, object dereference. RECHECK waits on nothing
   the target's threads hold: its attach and probe on a target that is
   exiting either succeed before the exit callback or wait for the mutex
   until it has run.
3. **Driver: IRP_MJ_CLEANUP of the last open file object disarms**, which
   is what happens when the controller is killed. It also frees a trace
   ring a killed controller left behind. The TSC cloak is left alone on
   purpose: it is meant to outlive the controller.
4. **hvctl: a console control handler** (Ctrl+C, close, logoff, shutdown):
   disarms by IOCTL, moves threads off the park stub, resumes the threads,
   ends a launched target, then lets hvctl terminate.

Two details F's brief asked for and how they were met:

- **Unload unregisters the callback first**, before anything it could
  touch is torn down, and checks the result. The callback is counted on
  entry, so unload then waits (bounded, 100 ms) for any invocation still
  inside the driver. A flag is cleared before the unregister, so a late
  invocation does nothing.
- **ARM on a target already past its exit callback.** The callback found
  no target then and did nothing, and pages locked afterwards would stay
  locked. `PsIsProcessTerminating` is the obvious test and is not
  exported (checked against this kernel's export table, as was every
  routine the driver now imports). Instead every process exit the callback
  sees goes on record, PID and system time, under the mutex; ARM, before
  it locks anything and under the same mutex, refuses a target whose PID
  has an exit record dated at or after the target's creation time
  (`PsGetProcessCreateTimeQuadPart`): a PID is reused only after the
  earlier process is gone, so an earlier instance's exit time is before
  this one's creation. With both under the mutex, either the callback is
  done (ARM refuses, nothing locked) or it has not run (it waits for the
  mutex and disarms what ARM arms).

**Not verified.** Built only (driver /W4 /WX, 0 warnings; hvctl with its
three existing C4100s). Not signed, not loaded, not run. Points a reviewer
should weigh:
- `MmProbeAndLockPages` at APC_LEVEL, with a fast mutex held, in ARM and
  RECHECK. Common practice, and the pages of a target may need paging in.
- The exit records compare system times. A wall clock that jumps backwards
  between an exit and a later process's creation with the same PID makes
  ARM refuse a live target (STATUS_PROCESS_IS_TERMINATING): it fails
  closed, and hvctl shows the error.
- The plain `PsSetCreateProcessNotifyRoutine` unregister's own waiting is
  not relied on; the count is.
- IRP_MJ_CLEANUP counts file objects under the mutex, and CREATE counts
  under it too, so a controller that opens again right after a cleanup and
  arms is not disarmed by it. Two controllers open at once keep the count
  above one, and the exit of either does not disarm: only the last close
  does, and the target's exit callback remains.
- hvctl's console handler resumes every thread of the target, including
  threads the target itself had suspended. The ordinary thaw does the
  same.

**Also.** `--recheck-ms` was undocumented; it and `--recheck-failures`
are in the usage text. The "Not yet done" list of 2026-11-25 is out of
date: the on-machine regression passed that day (0x142b16d78 fired from
launch after two RECHECK moves, the control 0x141d22151 fired at once,
the driver was unloaded, the machine stayed stable). Stage B remains
not started.

**Verification.** Built: hvctl (its three warnings are the existing
C4100s in snapshot.cpp) and the driver (/W4 /WX, 0 warnings). Not yet
run on the machine: the driver change is one store; the hvctl changes
want one regression run in an announced load window.

**Verification of the follow-ups.** Both rebuilt from the branch head
(driver /W4 /WX, 0 warnings; hvctl with its three existing C4100s).
Not signed, not loaded, not run. The driver that was in x64/Release at
16:04 predates e039a64 and pin-current is from 25 Nov: whatever is loaded
must be rebuilt and signed from the branch head after F re-reviews these
changes.

**Round 4 (F on 2c876f2): safe to load for a test, no blocking findings in the
new code. Conditions and follow-ups, in this commit.**
- (C) hvctl: the console handler was never live. `SetConsoleCtrlHandler(Console
  ControlHandler, FALSE)` REMOVES a handler; FALSE never registered one. J's
  regression on 2c876f2: 26 of 221 checks failing, one cause; with TRUE, all
  221 pass. Now TRUE, the result checked and a failure printed. The globals
  are set before the handler is registered (the comment had said "registered
  last" of a handler that was registered first). The handler runs on a thread
  of its own: it now holds a critical section for its whole release, cleanup
  holds the same one from its first use of the handles to the last close, and
  the handler clears the globals once it has acted, so a later event or a
  cleanup arriving after it sends no IOCTL and touches no handle.
- The covers, said correctly (the earlier "four covers, any one of them
  sufficient" was wrong). A target that exits while hvctl is alive is covered
  by the driver's process-exit callback only. hvctl dying without its cleanup
  is covered by IRP_MJ_CLEANUP on its last handle. Neither moves a parked
  thread or ends a launched target: only the console handler does, and only
  for an interrupt hvctl sees.
- Non-blocking, driver. (1) Unload: the guarantee is the unregister's own
  waiting, a Windows premise; the flag and the count are a weaker second
  line (said above and in the code). (2) Every process exit on the machine
  now takes `g_TargetMutex`. Its holders are bounded, but a target whose
  pages sit on a slow or hung network share can stall every process exit
  until that I/O completes. (3) Exit records: the ring is 256 exits, not 32,
  and the count is ULONG; said in the code that a wall clock stepping
  BACKWARDS between a process's creation and its exit fails OPEN, and that
  the ring can drop the record. (4) TRACE_DRAIN and TRACE_STOP take the
  mutex like every other user of the ring, which cleanup and unload free
  (`SvTraceDrain` now runs at APC_LEVEL; it touches non-paged memory only).
  (5) Cloak (`--cloak` only): the gating CR3 is cleared when the armed
  target exits, so a reused page-directory frame does not read the reduced
  TSC.
- (A) Power-state callback (older bug, the reason for F's condition "sleep
  and hibernate disabled for the load window"). On leaving S0 it devirtualized
  with the trap armed, so a later exit, close or unload disarmed against a
  freed split table, and its flush faulted with virtualization off. Now, on
  leaving S0, the trap is disarmed and the ring is stopped under the mutex
  first. Guarded by `KeGetCurrentIrql() <= APC_LEVEL`. The resume branch of
  the same callback already relies on running at APC_LEVEL or below
  (`SvVirtualizeAllProcessors` is annotated for APC_LEVEL at most), but
  nothing in this repo shows the IRQL the power manager calls it at, and
  acquiring a fast mutex from above APC_LEVEL would corrupt the IRQL; above
  it, the old behaviour stands. Not exercised:
  no machine has slept or resumed with this driver loaded.
  The condition for the window stays until this has been reviewed and run.

**Not verified.** Built only (driver /W4 /WX, 0 warnings; hvctl with its
three existing C4100s). Not signed, not loaded, not run. J's 221 checks were
run on 2c876f2 with the one word changed locally, not on this commit: the
critical section changes what the handler does around cleanup and wants that
regression again on this head.

**Round 5 (F on adce659): safe to load for a test, no blocking findings; J's T2
on adce659: 40 scenarios, 246 checks, 0 failed.** One new race was in (A), and
is closed here: the power-state callback released `g_TargetMutex` before
devirtualizing, and `g_SharedVpData` goes null only after the last processor is
devirtualized (and is published before the first is virtualized on resume), so
an ARM or RECHECK in that gap armed against nested page tables that were being
freed, or not live yet, and flushed on a devirtualized core. The callback now
holds the mutex across the whole of both `SvDevirtualizeAllProcessors` and
`SvVirtualizeAllProcessors`; ARM and RECHECK then wait, and find
`g_SharedVpData` null and refuse, or the tables live. Also in this commit:
- DISARM no longer writes through `g_Target.Pde` or flushes when
  `g_SharedVpData` is null. That state is reachable only by the callback's way
  out above APC_LEVEL, which F judges unreachable; before, a DISARM then would
  have written into freed tables and flushed without a hypervisor. RECHECK
  already refuses on a null `g_SharedVpData`.
- On leaving S0 the TSC cloak is stopped, while its disable call can still run.
  It was not carried into the VMCBs built on resume, so the intercept was gone
  while QUERY still reported the cloak active.
- Wording: what `g_Target.Pde` points into is the nested page tables, which
  devirtualization frees; "a freed split table" was wrong.
**Not fixed, said by F, target only, non-blocking.** A step-over interrupted by
sleep can swallow one guest #DB. hvctl's console handler suspends and resumes
each thread once, so it does not undo a freeze hvctl had in progress (the
comment says it does), and the main thread's thaw and release loops do not take
`g_CtrlLock`, so an interrupt during them resumes twice. The handler does not
keep the park stub when moving a parked thread fails. A large TRACE_DRAIN holds
the mutex and every process exit waits behind it. `TargetCr3` is cleared only
when the target exits while armed; after a DISARM the usual way, a later exit
of the target does not match and the value stays (it wants a cloak PID that
DISARM keeps).
On the power callback's way out above APC_LEVEL, which F judges
unreachable: it devirtualizes without disarming, and after the resume
`g_SharedVpData` is not null again, so a later DISARM finds `tablesLive` true and
writes `SavedPde` through `g_Target.Pde` into freed memory; the null check covers
only the time while devirtualized. Open (F on 6cad164): an NPT generation counter
built into ARM and RECHECK and compared at DISARM.
**Conditions for the window (F, unchanged).** Sleep, hibernate AND fast-startup
shutdown off for the whole window (a fast-startup shutdown is a hibernate);
the first kill-while-armed run only where a bugcheck costs nothing.
**Verification.** Built only (driver /W4 /WX, 0 warnings). Not signed, not
loaded, not run; no machine has slept or resumed with this driver.

## 2026-12-03 — Complete hardening, ABI fix, zero-TF-leak step-over, and output fixes

**Driver & IOCTL ABI (`hvsnap_ioctl.h`, `hvsnap_step_decode.h`, `hvsnap.cpp`, `hvsnap.hpp`):**
- **IOCTL ABI OOB-write fix (CRITICAL):** `HVSNAP_STATE_V1_SIZE` (was 48, now
  `offsetof(HVSNAP_STATE, StolenTsc) + sizeof(UINT64)` = 56) and
  `HVSNAP_STATE_V2_SIZE` (was 232, now `offsetof(HVSNAP_STATE, HitCr8) + sizeof(UINT64)`
  = 240) are now derived via `offsetof` and compile-time `static_assert`ed in
  both driver and `hvctl`, eliminating 8-byte kernel out-of-bounds writes on
  exact-size v1/v2 caller buffers and short `Information` byte counts.
  `HVSNAP_IOCTL_QUERY` also zeroes `state->Reserved1`.
- **Zero-TF-leak `PUSHF*`/`POPF*` step-over + unsafe-transfer refusal:**
  Added dependency-free `SvClassifyStepInstruction` (`hvsnap_step_decode.h`)
  reading the pinned page via a non-executable system MDL mapping
  (`MmGetSystemAddressForMdlSafe(..., MdlMappingNoExecute)` published before
  `SplitTable`). On `#NPF` (`GIF == 0`):
  - `PUSHF*`/`POPF*` step using a free `DR0..DR3` execute breakpoint at
    `RIP + instrLen` with `RFLAGS.TF` completely untouched (zero guest memory
    access, zero phantom `TF` leak), guarded by temporary `INTR`/`NMI` and
    `#UD`/`#SS`/`#GP`/`#PF`/`#AC` intercepts so a pending interrupt or stack
    guard fault cleanly restores `DRn`/`DR6`/`DR7`/intercepts and re-arms NX.
  - Privilege/exception `RFLAGS` transfers (`SYSCALL`, `SYSRET`, `SYSENTER`,
    `SYSEXIT`, `IRET*`, `INT*`), `LOCK PUSHF/POPF`, and cross-page truncated
    prefixes/escapes are refused cleanly (`HVSNAP_RECHECK_STEP_REFUSED = 4`,
    `NewGpa` = refused RIP), clearing NX and dropping `Active` without
    crashing the guest.
- **Closed PR #7 Round 5 residuals & lifecycle audit findings:**
  - Monotonic `g_NptGeneration` counter incremented on virtualize/devirtualize,
    recorded on `ARM`/`RECHECK`, and verified in `SvDisarmNptTrap`.
  - `g_Target.CloakPid` preserved across normal `DISARM` so process-exit
    clears `TargetCr3` on target exit even after disarm.
  - Post-resolve `Hit`/`StepRefused` checks in `SvRecheckNptTrap` return
    `HVSNAP_RECHECK_PARKED` / `HVSNAP_RECHECK_STEP_REFUSED`.
  - `g_StepState` zeroed on S0 exit and driver unload.
  - `DriverEntry` initializes `g_TargetMutex` before creating the device/symlink
    and unwinds failures in reverse registration order; `SvDriverUnload`
    unregisters the power callback and removes the symlink/device before
    teardown under `g_TargetMutex`; `HVSNAP_IOCTL_CLOAK_OFF` holds
    `g_TargetMutex` and gates `SvDisableTscCloakAllProcessors` on
    `g_SharedVpData != nullptr`; `SvArmNptTrap` publishes `SplitTable` last via
    `InterlockedExchangePointer`.
  - Fixed LDTR/TR attribute bit-layout comment in `hvsnap_ioctl.h` to the
    actual AMD SVM VMCB 12-bit compacted encoding (`AVL[8], L[9], D/B[10], G[11]`).

**Controller & Snapshot Output (`hvctl.cpp`, `snapshot.cpp`):**
- **Snapshot write & integrity hardening:** `WriteTextFile` and
  `DumpMemoryToBinary` verify `fwrite` and `fclose` return values; `WriteSnapshot`
  propagates failures to `hvctl`'s exit code (removing partial
  `snapshot.ext3.json` on failure); pre-existing `snapshot.ext3.json` is deleted
  at capture start so `--no-ext3` never leaves stale ext3 in a reused directory.
  `WriteExt3Sidecar` `integrity` hashes **only** the sorted, deduplicated files
  emitted by this capture (no directory-wide stale-file sweep), fails closed on
  SHA-256 or `GetFileSizeEx` error, and constructs JSON arrays without risk of
  trailing commas.
- **CPUID & XSTATE correctness:** `WriteExt3Sidecar` guards leaf `0x15` with
  `maxLeaf >= 0x15`, leaf `0x16` with `maxLeaf >= 0x16` (low 16-bit masked),
  and emits accurate SDM leaf-`0x15` field names
  (`leaf15_tsc_crystal_ratio_denominator`, `leaf15_tsc_crystal_ratio_numerator`,
  `leaf15_core_crystal_clock_hz`). All `_xgetbv(0)` calls in v2 and v3 are
  guarded by `CPUID.1:ECX.OSXSAVE[27]`; `ReadXsaveFeature` validates both
  `GetEnabledXStateFeatures()` and post-read `GetXStateFeaturesMask()`.
  Eliminated all 3 `C4100` warnings in `WriteExtendedSidecar`.
- **Controller reliability:** Replaced 32-bit `GetTickCount()` with
  `GetTickCount64()`; added fast-exit when the target process exits before hit
  or on `HVSNAP_RECHECK_STEP_REFUSED`; synchronized freeze/handoff/thaw/release
  and `ReleaseTargetForInterrupt()` under `g_CtrlLock` with exact per-TID
  suspend tracking (`g_CtrlFrozenTids`) and `g_CtrlKeepParkStub` propagation.
- **Unit tests & docs:** Added standalone C++ unit test suite
  (`hvctl/test_hvsnap.cpp`, `hvctl/build-tests.cmd`) covering ABI layout,
  `SvClassifyStepInstruction`, and real `WriteSnapshot` v2/v3 output & integrity
  verification; updated `README.md`, `DOCUMENTATION.md`, `OUTPUT-FORMAT.md`,
  and `V3.md`.

**Verification:** `hvsnap.sys` (`/W4 /WX`, `/SignMode=Off`), `hvctl.exe` (`/W4`),
`probe.exe`, and `test_hvsnap.exe` (`/W4 /WX`) all build with 0 warnings and 0
errors; all C++ unit tests pass. Driver not signed or loaded in this step.

**Passive v2 SLF-reader contract alignment (C's review of `094fbec`):**
- Sample `created_utc` once in `WriteSnapshot` and write the identical
  timestamp to `hvtrace.json`, `snapshot.ext.json`, and `snapshot.ext3.json`
  (eliminating 1-second split rejections by SLF v2 readers).
- Omit `cpuid.xcr0` when unavailable instead of emitting `"xcr0": null`, and
  omit optional v2 `cpuid` leaf fields (`brand`, `leaf1_*`, `leaf7_*`,
  `leafD_eax`) when `maxLeaf`/`maxExtLeaf` prevents enumerating them while
  preserving genuine all-zero enumerated results.
- Use exact `dumped(unlocked)` spelling in `OUTPUT-FORMAT.md`.
