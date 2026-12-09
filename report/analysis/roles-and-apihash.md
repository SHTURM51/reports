# aXUm stage: per-process role and API resolution (static, Ghidra only)

Programs: the stage region carved from colorcpl at 0x4b80000 (C) and from explorer at 0xfb24000 (E), each wrapped as PE64 for Ghidra (case archive).
Ghidra address = 0x140001000 + blob offset. Functions are unnamed; referred to by address.
Helper: `apihash.py` in this folder (pure computation, run with `python -I`).

Legend: OBSERVED = read in decompiled code. INFERRED = the author's interpretation.

## 1. Role selection

OBSERVED
- `FUN_140014b28` @0x140014b28 contains no logic: it is `return <const>`.
  - C: returns **4**.
  - E: returns **2**.
- `dispatch` @0x140010b88 calls it up to three times and branches: 4 -> `FUN_140011948(a1,a2,a3)`, then returns 0; 6 -> `return FUN_140009168()`; 2 -> main body (below).
- No process name, image path, command line or PEB check takes part in the choice. The decompiled `dispatch` is otherwise identical in C and E.

INFERRED
- The role is a constant patched into the stub by the injector when it writes the stage into each target. colorcpl.exe gets role 4, explorer.exe gets role 2. Role 6 is present in the code but is not selected in either dump.

### Shared plumbing

OBSERVED
- The config/context block is located without any import: `FUN_14000ce38` and `FUN_14000ccd8` take the return address (`thunk_FUN_140014ae9`), walk it backwards in 1-byte steps until 16 bytes match a signature built by `FUN_140001018`, then use the context at `sig + 0x1ff1d` (`FUN_14000ce38`) or `sig + 0x19f4b` (field `ctx+0x488`).
- `FUN_14000ccd8` finds **ntdll** by walking the PEB: `FUN_140010a88` reads `gs:[0x30] -> TEB+0x60 (PEB) -> +0x18 (Ldr) -> +0x10 (InLoadOrderModuleList)` and compares each entry's BaseDllName (entry+0x60) against the module name; it returns DllBase (entry+0x30).
- The module name is decrypted at run time (`FUN_140007f78` -> `FUN_14000a438` -> `FUN_1400092a8`). A re-implementation of the decryption gives `ntdll.dll`.
- Using the ntdll base, `FUN_14000ccd8` resolves **LdrLoadDll** (const 0x56e50bd3 with xor byte 0xeb, see section 2) into `ctx+0x10`. Later modules (kernel32 at `ctx+0x2f60`, user32 at `ctx+0x2848`, kernel32-like at `ctx+0x428`) are loaded and resolved through the same mechanism.

### Encrypted-at-rest code (important for everyone)

OBSERVED
- Most bodies of the role code are NOT readable in either dump. `FUN_14000eb08`, `FUN_140004998`, `FUN_140005658`, `FUN_14000c9a8`, `FUN_140004008`, `FUN_14000b9b8`, `FUN_140004fd8`, `FUN_140007268` decompile as garbage or `halt_baddata()` in both C and E.
- Each is reached through a tiny wrapper that does: `FUN_140001858` -> `FUN_140001538` (find two 6-byte markers in the blob, overwrite them with 0x90, decrypt the bytes between them in place), call the real body, then `FUN_1400114e8` (re-encrypt, restore markers).
- Cipher (`FUN_140004538`): 4-step "T" pass (backwards then forwards byte-subtract chain), RC4 with a 20-byte key, then T again. For re-encryption the 'S' flag (0x53) turns subtract into add (`FUN_1400114e8`).
- Region key = base key `7c dc 92 e3 c2 21 c3 91 39 79 be d0 29 e0 22 15 45 0d 5d 69` (the same one used by `FUN_1400012f8`, set in `FUN_1400010a8`), each dword XORed with `(p2 ^ p3) ^ 0x6dc57eb0`. p2 is a constant in the wrapper (`local_80`), p3 comes from a local variable of the caller (`local_7c`).
- `apihash.py` has `region_key`, `region_markers` and `region_crypt`, so the bodies can be decrypted once the marker bytes are located in the raw blob (I did not read the raw blobs; markers are computed from wrapper constants only):

| wrapper | guarded body | p2 | p3 (source) | start marker | end marker |
|---|---|---|---|---|---|
| FUN_140011948 (role 4) | FUN_14000eb08 | 0x54fa31ed | 0x9dcd9604 (own frame) | dd3ecd3e0026 | 65c7b45efe78 |
| FUN_1400116c8 | FUN_140004998 | 0x012d2832 | 0x264721e6 (`dispatch` local_78) | 779988ed96bf | c563eadd5d04 |
| FUN_1400121d8 | FUN_140005658 | 0x05dd7254 | 0x4b7b3fec (`dispatch` local_2c) | 949ad3fa00ad | dc58bc3a30aa |
| FUN_140011d48 | FUN_14000c9a8 | 0xa7a6e1f4 | 0x49644ee8 (`dispatch` local_4c) | ff6f985f3275 | e97fd8ac033b |
| FUN_140012748 | FUN_140004fd8 | 0xc969db7c | 0xe4a64d4b (`dispatch` local_60) | 47e0c91b6e4c | 208a0affb212 |
| FUN_140011de8 (from FUN_14000bb98) | FUN_140007268 | 0xaa747012 | 0x10a658ea (FUN_14000bb98 local_1c) | 828fc57dfd7b | 36d341195ba4 |
| FUN_1400125b8 (role 6) | FUN_140004008 | 0x4bbd5ae9 | 0x06c42888 (FUN_140009168 local_32c) | 8627313cd067 | 5f32b2b5d4f2 |
| FUN_140011f68 (role 6) | FUN_14000b9b8 | 0x8102e8d4 | read from caller stack arg, unresolved | not computed | not computed |

Marker bytes come from a model of the code, not from the blobs, and are UNVERIFIED against them (compare case-insensitively for letters, as `FUN_140001538` does).

### Role 4 (colorcpl.exe dump) - `FUN_140011948`

OBSERVED: builds a stack struct (marker constants above), calls `FUN_140001858` to decrypt the region, then `FUN_14000eb08(param_1,param_2,param_3)` (the real work), `FUN_1400114e8` to re-encrypt. Returns the result. The body `FUN_14000eb08` is still ciphertext in the dump.
INFERRED: the colorcpl-side payload runs entirely in this encrypted body. Its function (C2 client or other) cannot be confirmed statically until it is decrypted. I could not verify that colorcpl is the C2 client.

### Role 2 (explorer.exe dump) - body of `dispatch`

OBSERVED, in order:
1. `ctx = FUN_14000ce38()`; require `ctx[0x740] != 7` (single-instance flag), zero 0x2ce48 bytes, set `ctx[0x740]=7`.
2. `FUN_14000ccd8(ctx)`: find ntdll in the PEB, resolve LdrLoadDll.
3. `FUN_1400116c8` (decrypts `FUN_140004998`); then if `ctx+0x45d8 == 1`:
   - `FUN_1400121d8` (decrypts `FUN_140005658`),
   - `FUN_14000f688`: resolves **user32 ToUnicode, GetKeyState, GetWindowTextW** into `ctx+0x29e0/0x45f8/0x2800`, sets `ctx+0x29c8=1` (keylogger-type APIs),
   - `FUN_14000bb98` -> `FUN_140011de8` (decrypts `FUN_140007268`),
   - `FUN_140005598`: sets `ctx+0x434` (0x100, or 0x200 if a PID-matching field is set), resolves **CreateThread** and calls `CreateThread(0,0,<stage entry+2>,ctx,0,0)`. This starts a worker thread inside the stage.
4. If `ctx+0x420 != 0` (an inherited/parent block, `FUN_140014ba6` returns the placeholder 0x11111119): if the current PID (`TEB+0x40`, `FUN_140010b68`) equals `parent[0x23e8]`, call `FUN_140011d48` (decrypts `FUN_14000c9a8`) then **ExitProcess(0)**. If `parent[0x22cc] != 0` and `parent[0x2a1c]` is 1..0xfff, call `FUN_140012748` (decrypts `FUN_140004fd8`) then **ExitProcess(0)**.

INFERRED: role 2 is the long-lived resident implant in explorer.exe (worker thread plus keylogging helpers). The 16-domain C2 loop is expected to live in the encrypted bodies started by the CreateThread worker; not confirmed. The ExitProcess branches look like a short-lived "bootstrap" copy terminating itself after handing over.

### Role 6 (not selected in either dump) - `FUN_140009168`

OBSERVED: builds a ctx (`FUN_14000ce38`, zeroed), `FUN_14000ccd8`; if `shared[0x5a00c]==0` (shared = `*(ctx+0x458)`) and `FUN_140011f68` (decrypts `FUN_14000b9b8`) returns non-zero: copies a 0x300-byte struct (field `[+0x2fc]=1`) to `shared+0x5a000`, calls `FUN_1400125b8` (decrypts `FUN_140004008`) on `shared+0x5ac00`, then `FUN_1400042f8(ctx, shared+0x5ac00, handle)`.
`FUN_1400042f8`: resolves **Sleep** (0x6d312c09), then up to 6 iterations of `Sleep(1000)` waiting for `*state == 1`; then resolves **NtResumeThread** (const 0x27a01f27, xor 0xdc) and calls `NtResumeThread(param_3, 0)`; sets `*state` = 2 on success, -1 on failure.
INFERRED: role 6 is a "launcher/hand-off" role: it prepares a payload block in shared memory, waits until another party flags it ready, then resumes a (probably suspended) thread. Calls `FUN_1400042f8` is also the only place with an explicit thread resume.

## 2. API resolution

### Layer A: hash of an export name (OBSERVED, `FUN_140010298` @0x140010298)
`FUN_140010298(hash, name)`: copies the name, lowercases ASCII A-Z (`FUN_140011018`), takes its length (`FUN_140010f68`) and computes `FUN_14000d418` = **CRC-32, polynomial 0x04C11DB7, MSB-first (not reflected), init 0xFFFFFFFF, final NOT** (CRC-32/BZIP2) of the lowercase name. No rotate/add loop; it is a table CRC with the table built on the fly.

### Layer B: the constant in the code is an encrypted CRC (OBSERVED)
`FUN_1400012f8(c)` and `FUN_1400013f8(c, b)` decrypt a 32-bit constant `c` with `FUN_140004538`: T pass, RC4 (20-byte key), T pass, over the 4 little-endian bytes. Result = the CRC from layer A.
- `FUN_1400012f8`: fixed key `7c dc 92 e3 c2 21 c3 91 39 79 be d0 29 e0 22 15 45 0d 5d 69`.
- `FUN_1400013f8`: key = (fixed 20-byte blob ^ 0x51) ^ b, b = second argument (call-site specific).
- The scheme changes the visible constant, so hash constants cannot be looked up with a plain CRC table; use `apihash.py decode 0x<const> [xorbyte]`.

### Layer C: export walk (OBSERVED, `FUN_140010308` @0x140010308)
`FUN_140010308(fwdCtx, moduleBase, name_or_ordinal, ?, hash)`:
- Reads PE headers at `moduleBase` (e_lfanew at +0x3c, export directory RVA at optional header +0x88, size at +0x8c).
- With `hash != 0`: loops over AddressOfNames, calls `FUN_140010298(hash, name)` per entry; on match takes ordinal from AddressOfNameOrdinals and the RVA from AddressOfFunctions.
- With a name or ordinal (`hash == 0`): string compare `FUN_140011488` or ordinal index.
- If the resulting RVA is inside the export directory range (forwarder string) it calls `FUN_1400108e8`, which resolves **LdrGetProcedureAddress** (const 0xcb1ece11) from `*fwdCtx` (ntdll) and uses it, after `FUN_1400120c8` (module lookup by forwarded DLL), to follow the forward.
- Module bases come from: PEB InLoadOrderModuleList walk by decrypted name (ntdll.dll, `FUN_140010a88`) or LdrLoadDll for additional DLLs.

### Constant -> API table

All values validated by decrypt plus lookup against the exports of the host's own system DLLs (approx. 15k exported names; lookup used the CRC only, so a name match is strong given the 32-bit space; no collisions were seen).

| Constant | xor byte | CRC32(lower name) | API | Used in |
|---|---|---|---|---|
| 0x9eb542a8 | - | 0xf5d02cd8 | kernel32!ExitProcess | dispatch @0x140010ccc, @0x140010d35 |
| 0xd2c8b2cb | - | 0xb975084f | kernel32!CreateThread | FUN_140005598 @0x1400055eb |
| 0x6d312c09 | - | 0x0688eae1 | kernel32!Sleep | FUN_1400042f8 @0x140004319 |
| 0x27a01f27 | 0xdc | 0x207c50ff | ntdll!NtResumeThread | FUN_1400042f8 @0x140004394 |
| 0x56e50bd3 | 0xeb | 0xbf0a5e41 | ntdll!LdrLoadDll | FUN_14000ccd8 @0x14000cdcc |
| 0xcb1ece11 | - | 0xa00b3435 | ntdll!LdrGetProcedureAddress | FUN_1400108e8 @0x140010976 |
| 0x9df9d4ed | 0x1e | 0x32ffc9f8 | user32!ToUnicode | FUN_14000f688 @0x14000f6b3 |
| 0xad8d893d | 0x67 | 0xe4cfab72 | user32!GetKeyState | FUN_14000f688 @0x14000f6e3 |
| 0xcf7359ae | 0x0f | 0x66053660 | user32!GetWindowTextW | FUN_14000f688 @0x14000f713 |
| 0xf151051d | - | 0x9a78c391 | unresolved | FUN_14000c7b8 @0x14000c7eb (slot +0x08) |
| 0xa028291b | - | 0xcb95fb7b | unresolved | FUN_14000c7b8 @0x14000c80e (+0x10) |
| 0x3447b796 | - | 0x5f5eb9ba | unresolved | FUN_14000c7b8 @0x14000c831 (+0x18) |
| 0xb6cd868c | - | 0xdde870dc | unresolved | FUN_14000c7b8 @0x14000c854 (+0x20) |
| 0xf12bfa76 | - | 0x9a5644b6 | unresolved | FUN_14000c7b8 @0x14000c877 (+0x28) |
| 0xdee3e900 | - | 0xb57a1f34 | unresolved | FUN_14000c7b8 @0x14000c89a (+0x30) |
| 0x8fb4f672 | - | 0xe48d2cfe | unresolved | FUN_14000c7b8 @0x14000c8bd (+0x38) |
| 0x8a1286c8 | - | 0xe17b1c34 | unresolved | FUN_14000c7b8 @0x14000c8e0 (+0x40) |
| 0x428b3d27 | - | 0x2972d3fb | unresolved | FUN_14000c7b8 @0x14000c903 (+0x48) |
| 0xae3584d8 | - | 0xc5902a38 | unresolved | FUN_14000c7b8 @0x14000c926 (+0x50) |
| 0xe722c2ff | - | 0x8c7fd853 | unresolved | FUN_14000c7b8 @0x14000c949 (+0x58) |
| 0x65e485ed | - | 0x0ebd8f55 | unresolved | FUN_14000c7b8 @0x14000c96c (+0x60) |

Notes
- `FUN_14000c7b8(ctx, tbl)` has no xrefs: it is called from an encrypted body (likely). It resolves 12 functions from module `tbl[0]` into `tbl[1..12]`. Candidates not found among ~15k exports of the host DLLs (kernel32, kernelbase, ntdll, ws2_32, wininet, winhttp, user32, advapi32, shell32, ole32, crypt32, bcrypt, dnsapi, iphlpapi, urlmon, shlwapi, mswsock, sechost, msvcrt, rpcrt4, secur32, netapi32, wsock32, oleaut32, gdi32, psapi, version, nsi, ucrtbase). They probably belong to a DLL not on this host or to private names; INFERRED, unresolved.
- The other, non-hash dispatch is `FUN_140010308` with a name string (e.g. `FUN_1400042f8` @0x1400043ab, `FUN_14000ccd8` @0x14000cde1): these use clear names fed by encrypted strings; I did not decrypt them.

## 3. Injection-relevant APIs (for the colleague)

OBSERVED API constants and users
- **CreateThread**: `FUN_140005598` @0x140005598 (call at 0x140005608), start address = stage entry + 2 (`thunk_FUN_140014af0` + 2), parameter = ctx. Local thread creation inside the host process, not remote.
- **NtResumeThread**: `FUN_1400042f8` @0x1400042f8 (resolve at 0x140004394, call via `ctx+0xe8`). Handle comes from role-6 caller `FUN_140009168`. This is the only thread-resume primitive seen; combined with the shared-memory hand-off flag it suggests resuming a suspended thread/process created by someone else.
- **LdrLoadDll / LdrGetProcedureAddress**: `FUN_14000ccd8`, `FUN_1400108e8`. Library loading and forwarder handling, no injection by themselves.
- **ExitProcess**: `dispatch` @0x140010b88, after `FUN_140011d48` / `FUN_140012748`.
- No hash constant in the readable code resolves to process creation, section mapping (NtCreateSection / NtMapViewOfSection), NtWriteVirtualMemory, NtQueueApcThread, SetThreadContext or CreateRemoteThread. Not present in the 21 constants above; absence proves nothing about the encrypted bodies.

INFERRED
- The stage itself is the injected payload, not the injector. The injection mechanics (process creation, writing the stage, patching role byte at `FUN_140014b28`) lie in the NSIS/earlier stage. Candidates for in-stage injection code: the encrypted bodies `FUN_14000eb08` (role 4), `FUN_14000b9b8` / `FUN_140004008` (role 6) and the 12-API resolver `FUN_14000c7b8`. Decrypt them with `region_crypt` first.

## 4. Reproduction

```
python -I apihash.py                      # CRC table + encrypted constants for ~400 API names
python -I apihash.py decode 0xd2c8b2cb    # -> CreateThread
python -I apihash.py decode 0x27a01f27 0xdc   # -> NtResumeThread (FUN_1400013f8 variant)
```
Validated expected vs actual: constants for ExitProcess, CreateThread, Sleep, NtResumeThread, LdrLoadDll, LdrGetProcedureAddress, ToUnicode, GetKeyState, GetWindowTextW all decode to a name present in system DLLs; module string `ntdll.dll` reproduced from the 9 encrypted bytes (`80 45 92 11 24 51 4f 7f 61`). Not validated: marker bytes in section 1 (no blob access).
