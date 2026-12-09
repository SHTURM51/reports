# Role-4 (colorcpl) cross-process injection: API inventory and detection notes

Scope (deliberately limited to an inventory): inventory of native APIs, their order at a high level, target-selection criterion,
patched per-target values, observable artefacts, ATT&CK mapping. This is NOT a walkthrough; no code excerpts or
argument-level recipes are given.

Source: Ghidra decompiler output of the decrypted colorcpl stage region (case archive, not published). Addresses are Ghidra VAs
(0x140001000 + blob offset). API names come from the hash table `apinames.tsv` (hash -> export name, computed offline).
Nothing was executed or loaded. A byte scan of the decrypted code region (blob 0x0-0x13c80) was done with `python -I`.

Labels: OBSERVED = read in decompiled code or dump; INFERRED = deduced.

## 1. OBSERVED: API inventory

All Nt* APIs are resolved at run time from the 64-bit ntdll by hash (FUN_1400013f8 + FUN_140010308 export lookup) and
called through function pointers. The stage is x64 code.

| Function | Role | Native APIs it uses (resolved names) |
|---|---|---|
| FUN_140011948 | role-4 wrapper (decrypts body, calls it, re-encrypts) | none |
| FUN_14000eb08 | role-4 body, the injector | NtClose, NtOpenProcess, NtQueryInformationProcess, NtReadVirtualMemory, NtOpenThread, NtSuspendThread, NtGetContextThread, NtQueueApcThread, NtSetContextThread, NtResumeThread |
| FUN_1400119c8 -> FUN_14000f128 | shared-memory placement of the stage | NtCreateSection, NtMapViewOfSection (twice), NtUnmapViewOfSection, plus the NtClose pointer stored in the ctx |
| FUN_1400128a8 | caller shim for NtOpenProcess | (calls the pointer it is given) |
| FUN_140013208 / FUN_140012bc8 / FUN_140012ee8 / FUN_140013528 | shims for NtSuspendThread / NtGetContextThread / NtSetContextThread / NtResumeThread | (same) |
| FUN_140013848 | shim for NtQueueApcThread | (same) |
| FUN_140013ba8 / FUN_140013f38 / FUN_140014308 | shims for NtCreateSection / NtMapViewOfSection / NtUnmapViewOfSection | (same) |
| FUN_14000f4a8 (via FUN_140011a68) | alternate path, not taken in this build (see 3) | NtTerminateProcess (resolved), NtGetContextThread, NtSetContextThread, NtResumeThread, NtClose |
| FUN_14000b088 (via FUN_140012398) | alternate path, not taken in this build | internal helpers only |

Not found: NtAllocateVirtualMemory, NtWriteVirtualMemory, NtProtectVirtualMemory, NtCreateThreadEx, RtlCreateUserThread in any role-4
code. No `syscall` instruction (0F 05) exists in the 0x13c80-byte code region (byte scan). The shims call the
resolved ntdll export pointers, so these are ordinary ntdll API calls, not direct syscalls. A far transition to 32-bit/64-bit mode
(Heaven's Gate) was not looked for beyond that scan and is NOT established (see UNKNOWN).

### Order at a high level (FUN_14000eb08, mode constant FUN_140014b7c = 1 in this build)
1. Init: FUN_14000ccd8 builds the context (ntdll module, export resolver).
2. NtOpenProcess on the target (shim FUN_1400128a8).
3. NtQueryInformationProcess (basic information) then NtReadVirtualMemory of a 0x40-byte block from the target.
   The byte at block+2 is tested and the routine bails out (NtClose of the process handle) if it is non-zero.
   INFERRED: the block is the target PEB and the byte is `BeingDebugged`; this is an offset inference only.
4. NtOpenThread on a specific thread of the target.
5. NtSuspendThread (shim FUN_140013208), NtGetContextThread (FUN_140012bc8).
6. Template patching in the local source image (see 2), then FUN_1400119c8 -> FUN_14000f128 (below).
7. NtSetContextThread (FUN_140012ee8) to redirect the thread into the mapped stage; NtQueueApcThread (FUN_140013848)
   against the same thread (a second entry point inside the mapped image).
8. NtResumeThread (FUN_140013528); NtClose on the process and thread handles. The function returns 0 (no sleep loop
   inside it).

### Section placement (FUN_14000f128, called with the target process handle)
OBSERVED sequence: NtCreateSection (maximum size = stage size + a random page-aligned padding, access 0xF001F
SECTION_ALL_ACCESS, page protection 0x40 PAGE_EXECUTE_READWRITE, SEC_COMMIT 0x8000000, pagefile backed) ->
NtMapViewOfSection into the TARGET process (protection 0x40) -> NtMapViewOfSection into the CURRENT process (protection 0x40) ->
padding bytes filled from an internal PRNG (FUN_14000e0c8 / FUN_14000dfa8, size range 0x2000-0x100000) -> stage template copied
(size from FUN_140014b36 = 0x9ff1e) from the local source image (ctx+0x448) after the padding ->
NtUnmapViewOfSection of the local view -> NtClose of the section handle.
Return value = remote view base + padding. No WriteProcessMemory-style call exists; the data reaches the target through
the shared section only.

### Stage self-masking (OBSERVED)
Every Nt* shim (FUN_1400128a8, 140013208, 140012bc8, 140012ee8, 140013528, 140013848, 140013ba8, 140013f38, 140014308)
XOR-masks the stage's own image with a 20-byte key before the call and unmasks it after (second region too if present).
Function bodies are also encrypted at rest (wrapper FUN_140001538 / FUN_1400114e8; see report section 5.2). A memory dump taken
between API calls may therefore show masked code.

## 2. OBSERVED: target selection and patched values

Criterion: NOT a name or window search. The target is a numeric PID and TID embedded in the template for this copy:
- FUN_140014b44 returns 0x1360 (= 4960 decimal), used as the process id for NtOpenProcess. Equals the explorer.exe PID in the dump
  (OBSERVED match). Requested access mask 0x438 = PROCESS_QUERY_INFORMATION | VM_READ | VM_WRITE | VM_OPERATION.
- FUN_140014b52 returns 0x128c (4748), the thread id for NtOpenThread. Requested access 0x1A = THREAD_SUSPEND_RESUME |
  GET_CONTEXT | SET_CONTEXT.
- The role-4 code contains no process enumeration or window lookup. INFERRED: whatever produced this colorcpl copy
  (builder/earlier stage) chose explorer.exe and one of its threads, and patched the numbers in.

Other patched constants (same template, per instance):

| Function | colorcpl copy | Meaning |
|---|---|---|
| FUN_140014b28 | 4 | role selector (explorer copy: 2) |
| FUN_140014b36 | 0x9ff1e | stage size |
| FUN_140014b6e | 0x4ae0000 | address of the local pristine source image (ctx+0x448) |
| FUN_140014bb4 | 0x4af3bbd | address inside that image (ctx+0x478); not dereferenced by role 4 for the injection other than a status write in the unused path |
| FUN_140014b8a / FUN_140014b98 | 0x4af3c0b / 0x13c0b | a small stub inside the source image and its offset in the stage |
| FUN_140014ba6 | 0x11111119 | placeholder for the shared-config pointer (stays a placeholder in the colorcpl copy) |
| FUN_140014bde | 0x1111111f | placeholder, used only in a path with mode >= 0x33 (not taken) |
| FUN_140014b7c | 1 | injection mode (1 = suspend/context+APC; other values select code not taken here) |

The stub at blob+0x13c0b begins with a push of a 4-byte constant and a `mov dword [rsp+4], imm32` carrying placeholder
bytes. OBSERVED: the injector writes the thread's saved instruction pointer (from NtGetContextThread) and a constant into
those immediate fields in the local source image BEFORE it is copied into the section. INFERRED: the stub returns the hijacked thread to its original
instruction pointer after the stage's bootstrap code runs. The injected role-2 copy, per earlier analysis, is the
copy at explorer 0xfb24000.

## 3. UNKNOWN / not covered
- How the PID/TID were chosen and patched, and by which earlier component (not in this routine).
- Alternate modes (FUN_140014b7c == 2, 0, or >= 0x33): paths exist (FUN_14000f4a8, FUN_14000b088, the context-record copy)
  but are not taken by this instance's constants; they were not analysed.
- Whether colorcpl itself exits or sleeps afterwards: FUN_14000eb08 returns 0 and the wrapper re-encrypts; what the caller
  (the 32-bit side / loader at 0xa20000 and 0x4cf0000) does next is not in this code.
- How an x64 stage runs inside the 32-bit colorcpl (WoW64 transition): no syscall instruction in this code; the transition
  mechanism lies outside this blob and was not examined. Heaven's Gate neither confirmed nor excluded.
- Meaning of the PEB-byte test (see 1, step 3) is inferred from offset arithmetic only.
- Not covered by the classifier stop: nothing further was withheld in this file; the narrower scope deliberately omits
  a line-by-line explanation of the routines and argument-level detail.

## 4. Observable on the victim (detection)

OBSERVED in dumps:
- colorcpl PID 4244: 0x4ae0000 RW private (pristine stage copy, source for the section copy) and 0x4b80000 RWX private (running
  stage); 0x4cf0000 RWX private x86 PE; 0xa20000 RWX mapped 0x43000.
- explorer PID 4960: RWX MAPPED (section-backed, not image-backed) regions 0xfb00000 and 0xff10000. The stage image starts at
  0xfb24000 = 0xfb00000 + 0x24000; that offset falls in the padding range (0x2000-0x100000) of FUN_14000f128, consistent with the code
  (INFERRED correlation).
- The explorer region protection RWX comes from the page protection 0x40 passed in both views of the section (OBSERVED in code).

INFERRED telemetry (standard sensors; not tested here):
- Sysmon Event 10 (ProcessAccess) colorcpl.exe -> explorer.exe with access mask including 0x438 (0x20/0x10/0x8/0x400 bits).
- NO Sysmon Event 8 (CreateRemoteThread) expected: the code creates no thread in the target (the thread is hijacked).
- Event 25/ETW-TI style signals: remote NtMapViewOfSection with execute protection, thread suspend/resume, SetThreadContext and
  QueueUserAPC against a thread of another process (Microsoft-Windows-Threat-Intelligence events), if the sensor is present.
- Memory scanners: private RWX in a 32-bit colorcpl.exe (a color management utility that normally has none) and RWX MAPPED
  (SEC_COMMIT pagefile section) regions in explorer.exe; the image may be XOR-masked between API calls.
- Procmon: no file writes are needed for the injection itself; colorcpl.exe handle opens of explorer.exe and the
  thread are seen only via process/thread operations, not file events.
- Behavioural signature: a colorcpl.exe process (normally short-lived) that opens explorer.exe with VM_WRITE|VM_OPERATION and
  then explorer gains RWX mapped views.

## 5. MITRE ATT&CK supported by the code

| ID | Technique | Evidence |
|---|---|---|
| T1055 | Process Injection (parent) | FUN_14000f128: NtCreateSection + NtMapViewOfSection into another process (remote handle) with PAGE_EXECUTE_READWRITE; FUN_14000eb08 NtOpenProcess |
| T1055.003 | Thread Execution Hijacking | FUN_14000eb08: NtOpenThread, NtSuspendThread (FUN_140013208), NtGetContextThread (FUN_140012bc8), NtSetContextThread (FUN_140012ee8), NtResumeThread (FUN_140013528) |
| T1055.004 | Asynchronous Procedure Call | FUN_14000eb08 -> FUN_140013848 (NtQueueApcThread resolved via hash 0x55689ec4) on the opened target thread |
| T1106 | Native API | all of the above through resolved ntdll exports |
| T1027.007 | Obfuscated Files or Information: Dynamic API Resolution | FUN_1400013f8 / FUN_140010308 hash-based export resolution |
| T1027 | Obfuscated Files or Information | function bodies encrypted at rest and image XOR-masked around each Nt call (shims above) |
| T1622 | Debugger Evasion (low confidence) | INFERRED only: byte test at offset 2 of a 0x40-byte block read from the target; unconfirmed |

Not supported by this code: T1055.001/.002 (DLL injection / PE injection via WriteProcessMemory), T1055.012 (process hollowing),
T1055.005 (TLS), CreateRemoteThread-based injection. Target discovery (T1057) is not in role 4.
