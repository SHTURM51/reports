
# Malware analysis report: NSIS dropper and x64 "aXUm" stage (stealer / keylogger with decoy-domain C2)

| Field | Value |
|---|---|
| Author | sh |
| Date | 2026-12-09 |
| Version | 0.2 (draft, reviewed) |
| TLP | TLP:CLEAR (change before sharing if needed) |
| Sample | SHA256 `26bbe6772c0f6b8b3d865aba425812faf7df9687891950ca07a9eb3d24c96dd9` |

Labels: OBSERVED = seen in a log, capture, dump or decompiled code (evidence pointer in brackets). INFERRED = the author's interpretation of the evidence. "Resemblance only, not claimed" = similarity to a known family that is not proven.
Pointers that start with `analysis/`, `notes/`, `rules/` or `triage/` are files in this folder; "run-notes" = `notes/run-notes.md`. Other evidence names (logs, flows, dumps, Procmon CSVs) refer to raw files in the private case archive (Appendix B).

---

## 1. Executive summary

A 32-bit NSIS installer downloads an encrypted 64-bit stage from `x0.at/aXUm.bin` and runs it inside `colorcpl.exe`, which injects a copy into `explorer.exe` (section mapping plus thread-context/APC APIs, 5.3). The explorer copy steals Windows Credential Vault entries, browser data and the clipboard (keylogging APIs are present but no keystrokes were captured) and sends them over hand-written plain HTTP to a rotating, mostly decoy domain list (64 encrypted entries plus `www.nextworkflow.de`), sealed with two RC4 layers; all 237 captured C2 requests were decrypted offline. About 6-9 minutes after start the infection places a byte-identical copy of the dropper under `C:\Program Files (x86)\<folder>\<name>.exe` (name fixed per infection, checked by colorcpl from the first minute), runs it, and the stage is downloaded a second time; no autostart entry was created within the observed window (5.4). The lab replayed empty C2 replies, so tasking was never observed. Confidence: HIGH for the chain, the encryption and the wire format; MEDIUM for the division of work between colorcpl and explorer; LOW for the production C2 domain and tasking. Persistence across reboot or logoff was not tested.

---

## 2. Sample identity

Values were recomputed on the analysis host (`python -I hashlib` over the file as data) or taken from the triage text files.

| Item | Value | Source |
|---|---|---|
| SHA256 | `26bbe6772c0f6b8b3d865aba425812faf7df9687891950ca07a9eb3d24c96dd9` | `triage/Virus.exe.Hash.txt`; recomputed from the November sample copy (match) |
| MD5 | `73a0ac5576acfaa06a0b9ac06795f2f1` | `Virus.exe.Hash.txt`; recomputed (match) |
| SHA1 | `e2d683e21f8ff7071fa120c35eb6b1899c53de7c` | recomputed |
| Size | 1,191,456 B (0x122E20) | recomputed; equals overlay offset 0x27A00 + size 0xFB420 |
| Type | PE32, i386, GUI, ImageBase 0x400000, entry RVA 0x3373 | `Virus.exe.DiE.txt`, `.Memory map.txt`, `.Sections_Info.txt` |
| Installer | NSIS 3.02.1, zlib (DiE) | `Virus.exe.DiE.txt` |
| Compiler string | MS Linker 6.0 / MSVC 13.10 (the NSIS stub, not the author's toolchain) | DiE |
| Sections | .text raw 0x6600 (entropy 6.51), .rdata 0x1600 (5.01), .data raw 0x600 (4.04, virtual 0x2AA00), .ndata raw 0 (virtual 0x2A000), .rsrc 0x1F400 (6.45) | `.Entropy.txt`, `.Sections_Info.txt` |
| Overlay | offset 0x27A00, size 0xFB420, entropy 7.99852, NSIS data | `.Entropy.txt`, DiE |
| Imports | 7 DLLs: KERNEL32, USER32, GDI32, SHELL32, ADVAPI32, COMCTL32, ole32 (NSIS-typical) | `.Import_Info.txt` |
| Authenticode | DiE reports a PKCS#7 signature "after overlay". NOT parsed or validated. | DiE (heuristic) |
| Container | `sample.zip` (in this folder, password `infected`), 1,106,221 B, password-protected, one file of 1,191,456 B. Zip SHA256 `2379f11157ce696eefa7527937df4946437c52264db76b8360662e3fa7acf113` | recomputed |
| Name in lab | `Virus.exe` (runs 1-4), `malware.exe` (November) | notes/run-notes.md |
| Where obtained | NOT recorded in the evidence base | n/a |

Second-stage blob from `x0.at/aXUm.bin`: SHA256 `f4c9a7a78b443d2a0715bf7e4f60b9d8a6e76a176b9a649ab0f36647d11a21b0`, MD5 `ff049c0b12a3484021860d2a68c3e194`, 285,760 B (recomputed from the November capture of the blob). In the final runs the proxy served a replay of exactly this file: the canned reply `/var/lib/proxy/tasks/aXUm.bin` on REMnux hashes to the same SHA256 (checked 2026-12-09 01:05 UTC; the proxy serves only this file for `x0.at GET`). Flows show two 285,760 B responses in run 3 (ids `1a2572b1580-3bf881`, `1a25733c4c8-d05781`). Whether the live `x0.at` still serves this blob is not checked (no egress).
NSIS plug-in `System.dll`: SHA256 `c2f405d7402f815d0c3fadd9a50f0bbbb1bab9aa38fe347823478a2587299448`, 11,776 B (recomputed from the November copy). The final-run copy was not hashed.

---

## 3. Lab and method

| Item | Detail |
|---|---|
| Lab | VMware Workstation: Windows victim (10.66.0.10) and REMnux gateway (10.66.0.1), isolated host-only network. The victim is NOT hardened (stock VMware MAC, CPUID, SMBIOS), unlike the November lab. [run-notes] |
| Time | UTC everywhere. REMnux clock is the reference. Procmon CSV exports are host-local (UTC+1). |
| Network | mitmproxy stand-in on REMnux for ports 80/443 with canned replies. INetSim logs also exist. |
| Replay, no real C2 | **No real C2 response was received.** In run 3, 237 of 237 requests to C2 domains got `200` with length 0 [run-3 flows, recount]. Tasking and response handling are UNOBSERVED. |
| Stage download | `x0.at/aXUm.bin` was answered with a replay of the November stage. |
| Procmon | PML files have registry, file and profiling events but NO TCP/UDP events. Run 1 also lacks Process/Thread/Load Image events. Traffic cannot be tied to a PID from Procmon. The run-3 PML ends at about 19:41 UTC (file time), before the C2 resumption and the `Citymapper` event, so it says nothing about later activity. |
| Run 3 watcher | Guest PowerShell watcher, 500 ms polling (`conn.log`, `proc.log`, `dump.log`). Started late: 19:42:34, T0 = 19:42:35.495, when `colorcpl.exe` 4244 was already running. The dropper start and the injection are not in it. |
| Dumps | procdump `-ma` of `colorcpl` 4244 and `vmtoolsd` 3256 and 8132 at T0+60/150/300 s; one manual dump of `explorer` 4960 (started 19:51:45 per proc.log; file name says `195200`). |
| Evidence | `Logfile.PML` (3 runs), `20261208.jsonl`, `flows-run3.jsonl`, pcaps, `conn.log`, `proc.log`, `dump.log`, 10 dumps (9 watcher dumps + 1 manual explorer dump), carved regions, INetSim logs. Kept in the private case archive, not published (Appendix B). |
| Analysis | Ghidra decompiler on carved and decrypted regions, case Python scripts (`analysis/`). Nothing from the sample was executed on the host. |
| Runs | Run 1 17:56 UTC (no Process events in PML), run 2 18:21 UTC (full Procmon), run 3 19:39-20:00 UTC (watcher and dumps), all 2026-12-08; run 4 2026-12-09 01:16-01:33 UTC (targeted: Procmon 01:16:22-01:21:56, post-run state collection at 01:23:14). Run-4 summary: `notes/run4.md`. |

---

## 4. Execution chain

1. `Virus.exe` (32-bit, High integrity) is launched manually from Explorer, simulating a user double-click. [run-notes runs 1, 2]
2. The dropper writes `%TEMP%\tmaz.ini`, creates `%USERPROFILE%\paadmmes`, writes `nsXXXX.tmp\System.dll`, and writes a decoy tree `Sopsaisana58`.
3. It starts short-lived copies of itself (a 4-8 ms stub and a second copy living about 11-12 s). The longer copy loads winhttp/wininet/ws2_32 and downloads `https://x0.at/aXUm.bin`. [run-notes run 2]
4. `colorcpl.exe` (32-bit, SysWOW64) is created about 1 s later. Its recorded parent differs per run (Procmon64.exe, vmtoolsd.exe, PID 6396), consistent with parent-PID spoofing (INFERRED; Process Create events do not show the real creator).
5. The 64-bit stage runs in colorcpl as "role 4" and injects a second copy into `explorer.exe` ("role 2") (5.3).
6. About 17 s after colorcpl creation (runs 1, 2) the C2 loop starts. In run 3 the sockets are owned by `explorer.exe` 4960 [run-3 conn.log].
7. In runs 1 and 2, colorcpl starts an x64 `Firefox.exe` about 22.5 s after its own creation; Firefox exits cleanly. Purpose unknown.
8. No persistence from the dropper itself: registry writes are ZoneMap and BAM only; no Run keys, tasks or services (runs 1, 2 and 4; the run-3 PML was not checked).
9. Re-launch from a dropper copy (OBSERVED, runs 2-4): from its first minute colorcpl repeatedly checks for `C:\Program Files (x86)\Citymapper\<name>.exe` (PATH NOT FOUND). About 6-9 minutes after start that file appears as a byte-identical copy of the dropper (run 4: `Rchqd.exe`, SHA256 = dropper), it runs (run 3: started by explorer, spawns a second copy of itself) and `x0.at/aXUm.bin` is downloaded again within 4-12 s. No autostart entry pointed to it at the end of run 4.

### Timeline (UTC; runs 1-3 on 2026-12-08, run 4 on 2026-12-09)

| UTC | Event | Source |
|---|---|---|
| **Run 1** | | |
| 17:56:00.41 | `Virus.exe` 6328 started by Explorer | notes/run-notes.md |
| 17:56:03.69 | `tmaz.ini`, `paadmmes`, `nsdF668.tmp\System.dll`, `Sopsaisana58` written | notes/run-notes.md |
| 17:56:13.69 | HTTPS GET `x0.at/aXUm.bin`, 285,760 B, UA Firefox 160 | notes/run-notes.md |
| 17:56:14.63 | `colorcpl.exe` 6160 created (parent shown: Procmon64.exe) | notes/run-notes.md |
| 17:56:31.44 | first C2 request, POST 416 B to `www.zesk2rfq.lol/zx1v/` | notes/run-notes.md |
| 17:56:37.15 | colorcpl starts `Firefox.exe` 3180 | notes/run-notes.md |
| **Run 2** | | |
| 18:21:12.76 | `Virus.exe` 2932 started | notes/run-notes.md |
| 18:21:26.29 | GET `x0.at/aXUm.bin` | notes/run-notes.md |
| 18:21:27.12 | `colorcpl.exe` 6792 created (parent shown: vmtoolsd.exe 7860) | notes/run-notes.md |
| 18:21:43.98 | first C2 request (GET only to first domain) | notes/run-notes.md |
| 18:21:49.75 | colorcpl starts `Firefox.exe` 8052 | notes/run-notes.md |
| 18:21:57 on | colorcpl probes `C:\Program Files (x86)\Citymapper\Onprp.exe` and `J6zohk.exe`, PATH NOT FOUND (82 and 58 events) | run-2 Procmon CSV (grep) |
| **Run 3** | | |
| 19:39:31.07 | GET `x0.at/aXUm.bin`, 285,760 B | flows-run3.jsonl |
| 19:39:48.77 | first C2 request: POST 656 B to `www.zesk2rfq.lol/zx1v/`, body name `uqt` | flows-run3.jsonl |
| 19:41:21.85 | last request with name `uqt` (9 domains, last `yk-vip.com.cn`) | flows-run3.jsonl |
| 19:41:22-19:44:32 | no C2 traffic (cause unknown) | flows-run3.jsonl |
| 19:42:34.28 / 19:42:35.50 | watcher start / T0: colorcpl 4244 already running, parent 6396 | proc.log, dump.log |
| 19:43:35-37 | dumps T0+60 s | dump.log |
| 19:44:33.26 | C2 resumes with body name `yBP`; first socket seen at 19:44:33.416, owner `explorer.exe` 4960 | flows, conn.log |
| 19:45:06 | dumps T0+150 s | dump.log |
| 19:47:35-37 | dumps T0+300 s | dump.log |
| 19:48:48.08 | explorer 4960 starts `C:\Program Files (x86)\Citymapper\X0zj.exe` (PID 7416); 19:48:56.30 it starts a second copy (1764) and exits; 1764 exits 19:49:01.01 | proc.log |
| 19:49:00.23 | second GET `x0.at/aXUm.bin`, 4 s after `X0zj.exe` 1764 started (INFERRED: made by it) | flows-run3.jsonl |
| 19:50:17.44 | last socket in conn.log (explorer 4960) | conn.log |
| 19:51:45.9 | `sdiag.exe -ma 4960` (procdump copy), manual explorer dump | proc.log |
| 20:00:01.99 | last C2 request in the flows file | flows-run3.jsonl |
| **Run 4 (2026-12-09)** | | |
| 01:16:24.85 | `Virus.exe` 1952 started by Explorer 5056 | run4 procmon4.csv |
| 01:16:34.67 | children 5756 (exits after 4 ms) and 4640 | procmon4.csv |
| 01:16:39.28 | GET `x0.at/aXUm.bin` | run4 flows.jsonl |
| 01:16:39.99 | `colorcpl.exe` 3528 created (parent shown: vmtoolsd.exe 5608) | procmon4.csv |
| 01:16:56.87 | first C2 request | flows.jsonl |
| 01:17:02.56 | colorcpl starts `Firefox.exe` 5912 | procmon4.csv |
| 01:17:10.58 on | colorcpl opens `C:\Program Files (x86)\Citymapper\Rchqd.exe`, PATH NOT FOUND, 114 times until the PML ends | procmon4.csv |
| 01:21:56.42 | Procmon capture ends | procmon4.csv |
| 01:22:41.53 | `C:\Program Files (x86)\Citymapper\Rchqd.exe` created, 1,191,456 B, SHA256 = dropper | run4 collect.out.txt |
| 01:22:53.68 | second GET `x0.at/aXUm.bin` | flows.jsonl |
| 01:23:14 | state check: no Run/RunOnce, Winlogon, Startup, task or service entry from the sample; `Rchqd.exe` not running | collect.out.txt |
| 01:32:53.41 | last C2 request in the capture (217 requests: 58 POST of 900/208 B, 159 GET, 36 hosts) | flows.jsonl |

The second x0.at download follows the start of the dropper copy in both runs where it was observed (runs 3, 4). The two body-name tokens and the 3-minute gap of run 3 are not explained (section 9).

---

## 5. Technical analysis

### 5.1 Dropper (brief)

The dropper changes between builds; the stage and C2 are the stable part.
- OBSERVED: 32-bit NSIS 3.02.1 installer, overlay of 0xFB420 bytes, entropy 7.9985, NSIS-standard imports only. [`Virus.exe.*.txt`]
- OBSERVED (runs 1, 2): writes `tmaz.ini`, `paadmmes`, `nsXXXX.tmp\System.dll` and the decoy tree `Sopsaisana58` (about 960 WriteFile events in run 2); allocates about 870 MB and runs 8-9 s in run 2. Registry writes: ZoneMap and BAM only. [run-notes]
- OBSERVED: the second dropper copy (run 2: PID 4368) downloads the stage with a Firefox 160 User-Agent.
- INFERRED: `System.dll` with exports `Alloc, Call, Copy, Free, Get, Int64Op, Store, StrAlloc` is the stock NSIS System plug-in (run-notes calls it an NSIS plug-in). It was not compared with a stock copy. Use by the stage was not shown.
- Not analysed: the NSIS script, how the stage is decrypted and launched, how the target PID/TID were chosen.

### 5.2 Stage loader, per-function encryption, API hashing

The stage is an x64 position-independent blob of 0x9FF1E (655,134) bytes, carved as 655,360-byte regions. The code occupies only offsets 0x0-0x13C80; the rest is context data. [early C2 note, case archive]

Entry and self-location (OBSERVED, early injection note, case archive)
- A 16-byte trampoline `E8 00000000 58 48 03 40 0B 48 83 C0 13 FF E0` is at offset 0. Functions find the stage base by walking back from their return address until this signature matches (`FUN_14000ce38`, `FUN_14000ccd8`). The context struct is at base + 0x1FF1E.
- ntdll is found by a PEB module-list walk. The module name is stored encrypted; the re-implementation decrypts the 9 bytes `80 45 92 11 24 51 4f 7f 61` to `ntdll.dll`. `LdrLoadDll` is resolved from it. [analysis/roles-and-apihash.md s1]

Roles (OBSERVED)
- `dispatch` (`FUN_140010b88`, blob offset 0xFB88) calls a function that only returns a constant: 4 in the colorcpl copy, 2 in the explorer copy. Role 6 exists but was not selected in either dump. No process name or PEB check is used. The constant is patched per copy (INFERRED, at injection). [analysis/roles-and-apihash.md s1]

Per-function encryption (OBSERVED, reproduced in `analysis/c2cfg.py`)
Most function bodies are encrypted at rest and decrypted only while running. Each body sits between two 6-byte markers behind a plaintext wrapper (`FUN_140001858`/`FUN_140001538` decrypt, `FUN_1400114e8` re-encrypt). A dump taken between calls shows ciphertext for most code. To reproduce:
1. Base key C20 = dwords `0xe392dc7c 0x91c321c2 0xd0be7939 0x1522e029 0x695d0d45`, little-endian, 20 bytes (`7c dc 92 e3 c2 21 c3 91 39 79 be d0 29 e0 22 15 45 0d 5d 69`).
2. Per-wrapper key = C20 with byte i XORed with byte (i mod 4) of `seed = wrapper_const ^ ctx_dword ^ 0x6dc57eb0`. `wrapper_const` is in the wrapper; `ctx_dword` is a build-time constant from a per-caller struct. The `ctx_dword` values were recovered by brute force (2^32 per field): the right value is the one where both decrypted markers reappear in the code. All 30 wrappers are recovered (24 in pass 2, 6 more in `analysis/net/c2cfg2.py`).
3. Cipher "whiten, RC4, whiten". Whiten = running subtract, first from the end (`D[p-1] -= D[p]`, p = n-1..1), then from the front (`D[i-1] -= D[i]`, i = 1..n-1). RC4 is standard (256-byte state) with the 20-byte key (index i mod 20). Then whiten again. Encrypt mode ('S' flag) swaps subtract for add.
4. Check: all three carved blobs decrypt with matching begin and end markers and decompile cleanly. The colorcpl copy and both explorer copies have identical code; only the data region differs.

Note: the early injection note (written before decryption, case archive) describes the cipher as an RC4 variant with state size 243 and a 16-byte key. The later validated scripts use standard RC4 with a 20-byte key; this report follows those.

Strings (OBSERVED): same cipher through `FUN_1400092a8(buf, keybyte, len)`, key = a 20-byte chunk XOR `keybyte`. Decoded strings: `analysis/net/dec_strings.tsv`.

API hashing (OBSERVED)
- Layer A: export names are compared by CRC-32 of the lowercased name, polynomial 0x04C11DB7, MSB-first, init 0xFFFFFFFF, final NOT (CRC-32/BZIP2). [`FUN_140010298`, `FUN_14000d418`; `analysis/apihash.py crc_name`]
- Layer B: the constant in code is the CRC passed through the same cipher (4 LE bytes). `FUN_1400012f8` uses the fixed key C20; `FUN_1400013f8(c, b)` uses key = (blob ^ 0x51) ^ b. `python -I apihash.py decode 0x<const> [xorbyte]` gives the name.
- Layer C: the export walk `FUN_140010308` follows forwarders through `LdrGetProcedureAddress`.
- Winsock functions are NOT hashed: names are decoded at run time (`htons, socket, WSAStartup, send, connect, closesocket`, `recv`, `setsockopt`). [analysis/network-module.md s3]
- Confirmed names: ExitProcess, CreateThread, Sleep, NtResumeThread, LdrLoadDll, LdrGetProcedureAddress, ToUnicode, GetKeyState, GetWindowTextW. The Nt* injection APIs are in 5.3. 12 further hashes (`FUN_14000c7b8`) match no export on the host and stay unresolved. [analysis/roles-and-apihash.md s2]

### 5.3 Roles and injection: colorcpl.exe to explorer.exe (descriptive only)

Scope follows `analysis/injection-detail.md`: inventory and artefacts, not a walkthrough.

API inventory (OBSERVED, decrypted role-4 body `FUN_14000eb08`)

| Step | Native APIs |
|---|---|
| Open target | NtOpenProcess, NtQueryInformationProcess, NtReadVirtualMemory (0x40-byte block; a byte at +2 is tested, INFERRED PEB BeingDebugged from offset arithmetic only) |
| Thread control | NtOpenThread, NtSuspendThread, NtGetContextThread, NtSetContextThread, NtResumeThread, NtQueueApcThread |
| Section placement (`FUN_14000f128`) | NtCreateSection, NtMapViewOfSection (target and current process), NtUnmapViewOfSection, NtClose |

- OBSERVED: no NtWriteVirtualMemory, NtAllocateVirtualMemory, NtProtectVirtualMemory, NtCreateThreadEx, CreateRemoteThread or RtlCreateUserThread in the role-4 code. No `syscall` instruction in the 0x13C80-byte code region (byte scan); calls go through ordinary ntdll exports.
- OBSERVED: the stage data reaches the target only through the shared section (RWX in both views; size = stage + random padding of 0x2000-0x100000). In explorer the stage starts at region base + 0x24000 and + 0x5E000, inside that padding range.
- OBSERVED: each Nt* shim XOR-masks the stage's own image with a 20-byte key before the call and unmasks it after. A dump taken at the wrong moment shows masked code.
- INFERRED: the path is suspend a thread, patch its saved instruction pointer to a stub in the mapped stage, queue an APC on the same thread, resume. The stub returns the thread to its original instruction pointer. Not verified line by line.

Target selection (OBSERVED): not by name or window. The template carries a numeric PID and TID: PID 0x1360 = 4960 (the explorer PID in the dump) and TID 0x128C = 4748, with access masks 0x438 (process) and 0x1A (thread). TID 4748 is a live thread in the explorer 4960 dump (thread list, 65 threads). The role-4 code has no process enumeration. How the numbers were chosen and patched is UNKNOWN (an earlier component).

Patched values per copy (OBSERVED): role 4 or 2; stage size 0x9FF1E; injection mode 1 (suspend, context, APC; other modes exist but are not taken here); colorcpl copy points to a pristine source image at 0x4AE0000.

Role 2 in explorer (OBSERVED, `dispatch`): once-only guard (`ctx[0x740] = 7`), ntdll and `LdrLoadDll` setup, init chain, then `CreateThread` with start = stage entry + 2 and the context as parameter (a same-process worker thread). Two worker threads sleep in `Sleep` in the explorer dump (TIDs 7272, 5088). If the current PID equals a PID in the shared block, the bootstrap copy calls `ExitProcess`.

Memory artefacts (OBSERVED, run 3 dumps; addresses are run-specific)

| Process | Region | Notes |
|---|---|---|
| colorcpl 4244 | 0x4AE0000 RW private, 0xA0000 | pristine stage copy (source) |
| colorcpl 4244 | 0x4B80000 RWX private, 0xA0000 | running role-4 stage |
| colorcpl 4244 | 0x4CF0000 RWX private, 0x382000 | PE32 with `.mrdata`, looks like an x86 ntdll copy (unverified) |
| colorcpl 4244 | 0xA20000 RWX MAPPED, 0x43000 | 32-bit side, not analysed |
| explorer 4960 | 0xFB00000 and 0xFF10000, RWX MAPPED | section-backed; stage images at +0x24000 and +0x5E000 |
| both | MAP RW section 0x2710000 B (explorer 0x1AD70000, colorcpl 0x5080000) | shared block: session key, per-slot request/response buffers, a user string |

About 60 one-page RX private regions at 0x7df4a35c1000... in explorer were identified as JIT pixel-processing code, unrelated. [analysis/network-module.md s1]

Not covered: the WoW64 transition into 64-bit code (Heaven's Gate neither confirmed nor excluded), role 6, alternate injection modes, what colorcpl does after returning.

### 5.4 Stealer and keylogger capabilities

Decrypted POSTs, run 3 (77 POSTs, `analysis/net/netdec.py`; its output `post-decoded.tsv` is not published because it holds lab-host data):

| Record | Count | Content |
|---|---|---|
| `__Vault Recovery` | 38 (896-byte POSTs) | Credential Vault entries as Name / Id / Aut / Pass. Two entries, `SnapshotEncryptionKey` and `SnapshotEncryptionIV`, Id `MicrosoftStore-Installs`: Windows system entries of the lab OS, not user credentials. |
| `Chromium Recovery` | 38 (204-byte POSTs) | header only, empty (Edge, a Chromium browser, is installed but the lab profile holds no saved credentials) |
| `Clipboard` | 1 (656-byte first POST) | window title and clipboard text; the text was the lab watcher command line (lab noise). It shows the clipboard path works. |

- OBSERVED: the POST plaintext before sealing is `dat=<url-safe base64 of inner>&un=<base64 user>&br=9`. `un` decodes to `SH-Administrator` (lab host/user, not an IOC). [analysis/network-module.md s6]
- OBSERVED (code, API level): keylogging helper `FUN_14000f688` resolves `ToUnicode`, `GetKeyState`, `GetWindowTextW` by hash. Other names reported in the decompiled code: `GetForegroundWindow`, `GetWindowTextA`, clipboard functions, `winsqlite3` prepare/step/column, Firefox `logins.json` and `profiles.ini` strings, `CryptStringToBinaryA`. [early C2 note, case archive] Identified at API/string level only; field formats not documented.
- NOT observed: no keystroke record in any decrypted POST. Keylogging is a capability, not a demonstrated behaviour: "capable of".
- OBSERVED (Procmon, runs 1-2): colorcpl touched browser data paths (run 1: Firefox 43, vault 31, cookies 21, Chrome 6, Opera 5; run 2: sqlite 60, Firefox 52, vault 36, cookies 29, Chrome 12, Opera 10). It loaded `winsqlite3`, `vaultcli`, `wininet`, `crypt32`, `ws2_32` and wrote no files.
- CONFLICT (open): in the decrypted code the colorcpl copy runs role 4, which only injects (5.3). Yet in runs 1-2 Procmon attributes the credential and browser access to colorcpl. The code that did this collection inside colorcpl is not identified: candidates are the unanalysed 32-bit regions (0xA20000, 0x4CF0000), role 6, or a different role assignment in runs 1-2 (no dumps exist for those runs). Run 3 shows sending only from explorer.
- OBSERVED (function identification only): an "execute-file command" (`FUN_140005f08`) and an `IFileOperation` self-delete (`FUN_140005918`). Neither was exercised.
- Dropper copy and re-launch (OBSERVED, runs 2-4):
  - Check: colorcpl opens `C:\Program Files (x86)\Citymapper\<name>.exe` repeatedly from its first minute and gets PATH NOT FOUND (run 2: `Onprp.exe`, `J6zohk.exe`; run 4: `Rchqd.exe`, 114 opens from 01:17:10 until the PML ended). The file name is fixed before the copy exists and changes per infection; the folder name `Citymapper` was the same in runs 2-4.
  - Copy: run 4, `Rchqd.exe` created at 01:22:41.53 UTC, about 6 minutes after colorcpl started; 1,191,456 B, SHA256 `26bbe677...dd9`, byte-identical to the dropper. The writing process was not captured (the PML ended at 01:21:56).
  - Run: run 3, explorer 4960 (role-2 host) starts `Citymapper\X0zj.exe` at 19:48:48.08, about 9 minutes after start; it starts a second copy of itself and exits, as the dropper does.
  - Second stage download: 19:49:00.23 (run 3) and 01:22:53.68 (run 4), 4-12 s after the copy appeared or started.
  - No autostart: at 01:23:14 (run 4) HKCU/HKLM Run and RunOnce (including WOW6432Node), Winlogon Shell/Userinit, both Startup folders, non-Microsoft scheduled tasks and new services held nothing from the sample. `Rchqd.exe` was no longer running.
  - INFERRED: the copy serves re-execution (a fresh dropper instance, a new stage download and, in run 3, a second C2 body-name token) rather than boot persistence. An autostart written later, for example at logoff or shutdown, is not excluded: no reboot or logoff was tested.

### 5.5 C2 communication

Client (OBSERVED): hand-written HTTP/1.x over a plain Winsock TCP socket (`FUN_140006748` driver, `FUN_140008348` request builder, `FUN_140008ce8`/`8d18` GET/POST assembly). No WinINet or WinHTTP in the stage. [analysis/network-module.md s3] The earlier note "no HTTP client" was wrong (6 of 30 wrappers had been missed) and is superseded.

Socket owner (OBSERVED): every TCP connection to 10.66.0.1:80 in `conn.log` (59 distinct local sockets, first 19:44:33.416, last 19:50:17.436) belongs to `explorer.exe` 4960. colorcpl and vmtoolsd own none. [run-3 conn.log] The 500 ms watcher missed short sockets: 58 sockets up to 19:49:41 against 90 C2 requests in the flows for that window.

Wire format (OBSERVED, run-3 flows: 237 C2 requests = 77 POST + 160 GET, 40 distinct hosts)

| Part | Value |
|---|---|
| Transport | HTTP/1.1, TCP port 80 (plain), `Connection: close` |
| Host / path | `www.<domain>`, one fixed 4-character path per domain, `[a-z0-9]` (e.g. `/zx1v/`, `/8ele/`, `/2xxr/`) |
| User-Agent | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/42.0.2311.135 Safari/537.36 Edge/12.10532` (all 237) |
| POST headers, in order | Host, Accept `text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8`, Accept-Encoding `gzip, deflate, br`, Accept-Language `en-US,en;q=0.5`, Cache-Control `max-age=0`, Content-Type `application/x-www-form-urlencoded`, Content-Length, Connection `close`, Origin `http://<host>`, Referer `http://<host>/<path>/`, User-Agent. No Cookie. |
| GET headers, in order | Host, Accept, Accept-Language, Connection `close`, User-Agent. No Accept-Encoding. |
| POST body | `<name>=<standard base64>`. `<name>` is a random token fixed per process (`uqt`, `yBP` in run 3; 8 chars in run 2). 896 B = 892 base64 chars = 669 raw bytes (vault report). 204 B = 200 chars = 149 raw bytes (Chromium report). The first POST of a run varies (656 B here, 416 B in run 1) because it carries the clipboard record. |
| GET | `/<path>/?<name>=<132-char base64 ending "==", unencoded + / =>&<token>=<value>`, or the two parameters in the other order (fixed per domain). The extra token changes per phase (`sE`, `s28f`, `ZlcFo`, `0X`, `SkPX`, `YaS7K`, `Ml`, `CZz`, `7XISN`, `wyFrG`). |
| Reply | `200`, length 0, always (237 of 237) |

Sealing (OBSERVED, `analysis/net/netdec.py`): `sealed = RC4( RC4(data, entry_key), session_key_derived )`, symmetric. `entry_key` = the five SHA-1 state words (little-endian dwords, not the digest bytes) of the string `host + path` (e.g. `www.zesk2rfq.lol/zx1v/`). `session_key_derived` = whiten-RC4-whiten of `shared_block+0x48` with the entry key. The shared session key in run 3 was `d2f4481a9288daa08c4b111681b6c6e7689ebfbb` (read from the explorer dump by `netdec.py`). All 160 GET payloads decrypt to one 97-byte string `PKT2:<base64 of 67 bytes>` (5 + 92 characters, matching the 97 raw bytes of the GET parameter); the inner structure of the 67 bytes is UNKNOWN. Because the key depends on the domain, one plaintext gives a different ciphertext per domain, but the same ciphertext for a given domain every time.

Domain table (OBSERVED, `analysis/net/out/c2-table.tsv`): 64 candidate domains with 4-character paths, encrypted in two layers (layer 1 key = `ctx+0x69c` ^ index, layer 2 key = `ctx+0x2f3e`). The table builder (`FUN_140007268`, `FUN_140006298`) creates 16 slots. INFERRED: 15 slots come from the table and slot 15 is `www.nextworkflow.de`, stored separately (two-layer string `FUN_140009368`). Random 3-16 character names and values (`FUN_140011148`) come from the same builder.

Decoy logic (OBSERVED in flows; intent INFERRED)
- Pass structure: 16 core domains in a fixed order, about 10 s apart in early passes and 5 s later. After each core pass, 5 extra domains get a GET only, with a new extra token. Run 3 shows 8 such groups. Extras come from the 64-entry table and sometimes repeat core domains (`z1p8t.com`, `koshka.co.za`, `siilu.com`, `hitamed.id`, `yapeto-hospitality.fr`).
- POSTs (the stolen-data reports) occur only in the first two passes after start, including the first two extra groups. From 19:49:47 on, every request is a GET only.
- The first process (`uqt`) reached 9 domains (19:39:48-19:41:21). The second (`yBP`) made a full 16-domain pass from 19:44:33, a second pass from 19:47:21, then GET-only passes to the end of the capture.
- INFERRED: the list is mostly decoys (legitimate third-party sites, e.g. `healthline.com`, `bungie.net`, `urbanladder.com`, `mouthshut.com`), so a passive observer sees many harmless names. Only one or a few slots would answer with tasking. All lab replies were empty, so the real slot is UNKNOWN.
- `www.nextworkflow.de`: the only domain stored separately and decrypted in memory next to its path in the heap (`/x271/`). INFERRED real C2 candidate, NOT proven. A manual check of the live site showed AI-generated filler content (decoy-like); this was not verified further. It does not settle which domain is production. `/x271/` is also the path of `www.qxgloyadavqvf.space` (table index 54).

Domains contacted in run 3 (40, from flows; path in brackets). Core 16 in pass order: www.zesk2rfq.lol [/zx1v/], www.z1p8t.com [/8ele/], www.jcim-worldwide.org [/ukks/], www.demojis.top [/xohn/], www.hotelsofaustria.com [/2xxr/], www.scovio.app [/rvix/], www.osmbilgisayar.com [/w7u4/], www.koshka.co.za [/2ewt/], www.yk-vip.com.cn [/g7t6/], www.notfunk-nord.de [/pw6b/], www.grupoacquabella.com.br [/qa3r/], www.siilu.com [/nuk6/], www.hitamed.id [/ndva/], www.ex4tomq4.com [/7bko/], www.yapeto-hospitality.fr [/7sus/], www.nextworkflow.de [/x271/]. 24 extras: aiiiia.cn, zenliving.xyz, qxgloyadavqvf.space, tapepause.com, company.technology, healthline.com, matlasnote.com, 3dbangbang.be, genro.dev, what-4u.com, junitoto.health, wugu.com.cn, eveagent.store, gnmuchiriadvocates.com, vipshop.love, 9966ks.com, vernalcarbon.ee, otto88.site, ilrisveglio.eu, dangbei.com, energycyclingclub.ca, siteindays.ru, dvor32.ru, 681723.com. The 64-entry table is in `iocs.csv`.

Number check: 16 + 24 = 40; 39 of the 40 are in the 64-entry table (all except nextworkflow.de). 77 POSTs = 38 x (896 + 204) + 1 x 656. 160 GETs.

Family comparison (resemblance only, not claimed): per-function encryption between markers, RC4 with 20-byte keys, a long list of unrelated legitimate domains with random 4-character paths and `www.`, `name=<base64>` form bodies, an old Chrome/Edge UA and form-grabber leftovers (`email`, `token`, `signin`, `persistent`) resemble the Formbook/XLoader lineage as described in the early C2 note (case archive). No comparison against reference samples or reports was made; the sample is not attributed. The name "aXUm" comes from the file name `aXUm.bin`, not from a vendor.

---

## 6. Indicators of compromise (full list in `iocs.csv`; domains defanged)

### 6.1 Hashes

| Type | Value | Context |
|---|---|---|
| SHA256 | `26bbe6772c0f6b8b3d865aba425812faf7df9687891950ca07a9eb3d24c96dd9` | NSIS dropper (volatile) |
| MD5 | `73a0ac5576acfaa06a0b9ac06795f2f1` | dropper |
| SHA1 | `e2d683e21f8ff7071fa120c35eb6b1899c53de7c` | dropper |
| SHA256 | `f4c9a7a78b443d2a0715bf7e4f60b9d8a6e76a176b9a649ab0f36647d11a21b0` | encrypted stage blob from x0[.]at, 285,760 B (November capture; the same file was served in the final runs) |
| SHA256 | `c2f405d7402f815d0c3fadd9a50f0bbbb1bab9aa38fe347823478a2587299448` | `System.dll` NSIS plug-in, 11,776 B (November); likely stock, do not use alone |

Memory regions carved from dumps are not listed as hashes: they contain per-run data and runtime state and will not match across infections. The November "raw/decoded stage region" hashes were not re-verified and were removed from the YARA metadata and the IOC list.

### 6.2 Domains (all `www.` on the wire)
Core 16: zesk2rfq[.]lol, z1p8t[.]com, jcim-worldwide[.]org, demojis[.]top, hotelsofaustria[.]com, scovio[.]app, osmbilgisayar[.]com, koshka[.]co[.]za, yk-vip[.]com[.]cn, notfunk-nord[.]de, grupoacquabella[.]com[.]br, siilu[.]com, hitamed[.]id, ex4tomq4[.]com, yapeto-hospitality[.]fr, nextworkflow[.]de. The other 49 table entries are in `iocs.csv`. Many are legitimate sites; block lists from this table will include benign names, so combine with path and User-Agent (6.3, 6.4).
Staging: x0[.]at (`hxxps://x0[.]at/aXUm.bin`).

### 6.3 URL and request patterns
- `hxxps://x0[.]at/aXUm.bin` (285,760 B).
- `POST http://www.<domain>/<[a-z0-9]{4}>/`, body `^[A-Za-z0-9]{3,8}=<base64>$`, length 896 or 204 (656 or 416 for the first POST).
- `GET http://www.<domain>/<[a-z0-9]{4}>/?<name>=<132-char base64>&<token>=<value>` (two parameters, `<name>` as in POSTs).
- One domain every 5-10 s; three requests (POST, POST, GET) or one GET per domain.
- Plain-HTTP POST with Accept-Encoding `gzip, deflate, br`, Origin and Referer.

### 6.4 User-Agent strings
- `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/42.0.2311.135 Safari/537.36 Edge/12.10532` (C2, all requests)
- `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0` (x0[.]at download only; common string, weak alone)

### 6.5 Host artefacts

| Artefact | Notes | Confidence |
|---|---|---|
| `%TEMP%\tmaz.ini` | dropper write seen in runs 1-2 (Procmon); size and content `[Access] Settings=Disabled` come from the earlier report and were not re-checked | low |
| `%USERPROFILE%\paadmmes` (empty folder) | marker | medium |
| `%USERPROFILE%\Sopsaisana58\` decoy tree | content differs per run | medium |
| `%TEMP%\ns*.tmp\System.dll` | NSIS plug-in; low value | low |
| `colorcpl.exe` (SysWOW64) with a non-standard parent | varies per run | medium |
| `colorcpl.exe` starting `Firefox.exe` about 22 s after start | runs 1, 2 | medium |
| `C:\Program Files (x86)\Citymapper\<random>.exe` (seen: `Rchqd.exe`, `X0zj.exe`; probed: `Onprp.exe`, `J6zohk.exe`) | byte-identical copy of the dropper (run 4, SHA256 match), created about 6-9 min after start, then executed (run 3: by explorer) and followed by a second `x0.at` download. File name random per infection; folder name identical in runs 2-4 but may be build-specific: hunt on "new folder under Program Files (x86) holding a copy of a recently run executable" | high (copy), medium (folder name) |
| No Run keys, RunOnce, Winlogon, Startup, tasks or services | negative finding, runs 1, 2 and 4, checked up to 01:23 UTC in run 4; no reboot tested | n/a |

### 6.6 Memory artefacts
- 16-byte pattern `E8 00 00 00 00 58 48 03 40 0B 48 83 C0 13 FF E0` at the start of a ~640 KiB region (YARA `$tr`).
- Private RWX region in a 32-bit `colorcpl.exe`, plus a second RW private copy of the same size (0xA0000).
- RWX MAPPED (pagefile section) regions of ~0x80000-0x100000 B in `explorer.exe` with the trampoline at an offset (+0x24000, +0x5E000 here).
- 64-bit code in explorer with two sleeping worker threads and sockets to port 80.
- Plain-text HTTP template fragments in the explorer heap (`POST /xxxx/ HTTP/1.1`, `Origin: http://`, `dat=`). [early C2 note, case archive]

### 6.7 Excluded (lab artefacts, not sample indicators)
- `C:\ProgramData\wlog\` (watcher, procdump copy `sdiag.exe`, dumps) and the `w.ps1` command line `powershell.exe -NoProfile -WindowStyle Hiden -ExecutionPolice Bypass -File C:\ProgramData\wlog\w.ps1` (as recorded in the Clipboard record, typos included); window title `Process Monitor - Sysinternals`.
- `C:\LabProvision\g2.ps1`, `g2.log`.
- `SH-Administrator` (lab host/user in `un=`; base64 `U0gtQWRtaW5pc3RyYXRvcg==` in the explorer heap).
- Vault entries `SnapshotEncryptionKey` / `SnapshotEncryptionIV`, Id `MicrosoftStore-Installs` (Windows OS entries).
- Lab IPs 10.66.0.1 and 10.66.0.10, `x.invalid`, Microsoft/Windows Update traffic in the flows, VMware Tools `vmtoolsd.exe` (no stage hits, see 8.1), Procmon, procdump, NCSI.

---

## 7. MITRE ATT&CK (only supported techniques)

| Technique | Evidence | Confidence |
|---|---|---|
| T1105 Ingress Tool Transfer | GET `x0.at/aXUm.bin`, 285,760 B (flows, runs 1-4) | High |
| T1055 Process Injection (section mapping into another process) | NtCreateSection + NtMapViewOfSection into a target handle (`FUN_14000f128`); RWX MAPPED regions in the explorer dump | High |
| T1055.003 Thread Execution Hijacking | NtSuspendThread, NtGetContextThread, NtSetContextThread, NtResumeThread in `FUN_14000eb08`; hijack not observed live | Medium-High |
| T1055.004 Asynchronous Procedure Call | NtQueueApcThread in `FUN_14000eb08` | Medium-High |
| T1106 Native API | Nt* calls through resolved ntdll exports | High |
| T1027 Obfuscated Files or Information | per-function encryption at rest, image masking around Nt calls, encrypted strings | High |
| T1027.007 Dynamic API Resolution | CRC-32 export hashing with encrypted constants | High |
| T1140 Deobfuscate/Decode Files or Information | in-memory function decryption (`FUN_140001538`) | High |
| T1555.004 Credentials from Windows Credential Manager | decrypted `__Vault Recovery` records; `vaultcli` loaded | High |
| T1555.003 Credentials from Web Browsers | Procmon browser-path touches, `winsqlite3`, empty `Chromium Recovery` record, Firefox file strings; no browser credentials captured in lab | Medium |
| T1115 Clipboard Data | `Clipboard` record in a POST | High |
| T1056.001 Keylogging | ToUnicode, GetKeyState, GetWindowTextW resolved; no keystrokes seen | Low-Medium (capability only) |
| T1033 System Owner/User Discovery | `un=` field carries a host/user string | Medium |
| T1071.001 Web Protocols | HTTP POST/GET to the domain list | High |
| T1573.001 Symmetric Cryptography | double RC4 seal | High |
| T1132.001 Standard Encoding | base64 bodies | High |
| T1041 Exfiltration Over C2 Channel | reports POSTed (to the lab proxy) | High |
| T1001.003 Protocol or Service Impersonation | browser-like headers, old Chrome/Edge UA, decoy domain list (intent INFERRED) | Low-Medium |
| T1134.004 Parent PID Spoofing | colorcpl parent differs per run (INFERRED; no creation call seen) | Low |
| T1070.004 File Deletion | an `IFileOperation` self-delete function exists, not exercised | Low |

Not claimed: persistence (the dropper copy under `Program Files (x86)` is re-executed, 5.4, but no autostart entry was seen in the state check about 30 s after it was written; reboot/logoff not tested), T1622 debugger evasion (PEB byte test inferred from offsets only), T1497 VM evasion (none seen in the unhardened lab), any command-based technique (no tasking observed).

---

## 8. Detection

### 8.1 YARA (existing)
File: `rules/aXUm_family.yar` (author sh, 2026-11-28). Rule `Stage_Core_aXUm`:
- `$tr` = `E8 00 00 00 00 58 48 03 40 0B 48 83 C0 13 FF E0` (trampoline at offset 0)
- `$ent` = `48 83 EC 10 55 48 8B EC 48 83 E4 F0 48 83 EC 10 E8` (entry stub; stage entry at blob offset 0x13AB8)
- `$disp` = `48 81 EC B8 00 00 00 E8 ?? ?? ?? ?? 83 F8 04 75 0F E8` (dispatcher at 0xFB88, role compare with 4)
- condition: `2 of them`, or (`$tr at 0` and filesize 600-700 KB).

OBSERVED on run-3 dumps (yara 4 on REMnux, `yara -s -r`, T0+300 dumps and the manual explorer dump; [run-notes]): HITS in `explorer_4960` (two copies, each of the three strings at two offsets) and `colorcpl_4244`; NO hits in `vmtoolsd` 3256 and 8132. Offsets are dump-file offsets, not virtual addresses. The anchors lie in the non-encrypted parts, which is why the encrypted bodies do not hide the stage. Other rules in the file: `Stage_Blob_aXUm` (size 285,760 plus header or SHA256), `Shim_System_dll_aXUm`, `Dropper_Stealer_aXUm` (marked VOLATILE).
Caveats (INFERRED): `Shim_System_dll_aXUm` probably matches stock NSIS System plug-ins (test against benign NSIS installers). The blob rule only matches the replayed November blob.

### 8.2 Network indicators
- Plain HTTP/1.1 POST with Origin and Referer, UA `Chrome/42.0.2311.135 ... Edge/12.10532` on Windows NT 10.0: stale and rare, a good hunting lead.
- `www.<domain>/<[a-z0-9]{4}>/` with POST body `name=<base64>` of 896 or 204 bytes, or a GET with a 132-character base64 parameter.
- Many unrelated domains from one host every 5-10 s with the same UA.
- The November Sigma drafts (case archive, not published) need correction before use (INFERRED from the rule text, not run on data): the path regex `^/[a-z]{4}/` misses digits (`/8ele/`, `/2xxr/`, `/7bko/`); the host list has 16 names while 40 were seen and 64 are stored; the UA test `Windows NT 10.0; Win64; x64` is too generic.

### 8.3 Host telemetry ideas (INFERRED, untested)
- Sysmon Event 10: `colorcpl.exe` opening `explorer.exe` with a mask including VM_READ, VM_WRITE, VM_OPERATION (the code requests 0x438).
- No Event 8 expected (the thread is hijacked, not created).
- ETW Threat-Intelligence events if available: remote section mapping with execute protection, SetThreadContext, QueueUserAPC into another process.
- A 32-bit `colorcpl.exe` with private RWX memory and a non-standard parent that later starts `Firefox.exe`.
- `explorer.exe` with RWX MAPPED regions and outbound port-80 connections to many different public IPs (Sysmon Event 3).
- `explorer.exe` creating a process from `C:\Program Files (x86)\<new folder>\<random>.exe` that immediately re-spawns itself (Sysmon Event 1), followed by a download from `x0.at` or another file host.

---

## 9. Open questions and limitations

### 9.1 Not observed (replay)
- Real C2 replies, the command set, response parsing (receive buffers were empty in the dump).
- Which of the 64 + 1 domains is the production C2. `nextworkflow.de` has the most structural support, but that is inference, and a manual check of the live site suggests filler content.
- The inner structure of the 67-byte `PKT2` beacon.

### 9.2 Analysis gaps
- How PID 4960 and TID 4748 were chosen and patched (earlier component).
- The WoW64 transition into the 64-bit stage; role 6; alternate injection modes; the 32-bit regions at 0xA20000 and 0x4CF0000.
- The purpose of the `Firefox.exe` launch.
- The dropper copy under `Program Files (x86)\Citymapper\`: which process writes it (both PMLs ended before the write), what triggers the copy after 6-9 minutes, and whether an autostart is added at logoff or shutdown (not tested). Identity with the dropper and absence of an immediate autostart are settled (run 4).
- Who performs the credential collection inside colorcpl in runs 1-2, given that role 4 only injects (see the conflict in 5.4).
- The two instances in run 3 (`uqt` until 19:41:21, `yBP` from 19:44:33), the 3-minute gap, and the second x0.at GET at 19:49:00. The PID owning the `uqt` traffic is unknown (before the watcher).
- 12 unresolved API hashes (`FUN_14000c7b8`); full keylogger and credential record formats; dropper internals.
- Persistence elsewhere in the stage is not excluded; the run-3 PML was not converted or checked.
- No Procmon network events; socket-to-PID mapping rests on the 500 ms watcher and covers 19:44:33-19:50:17 only.

### 9.3 Contradictions between sources
1. `conn.log`: run-notes says 57 connections, 19:44:33-19:49:40; a recount gives 59 distinct local sockets (58 up to 19:49:41), last at 19:50:17.436.
2. The early C2 note (case archive) says the stage has no HTTP client, that there are only 5 extra domains per group, and that the real C2 string could not be decoded. `analysis/network-module.md` (later) found the HTTP client, 64 domains and the decoded `www.nextworkflow.de`. This report follows the later file.
3. `analysis/network-module.md` lists body tokens "yBP, second instance 2wIrVXO/uqt"; the run-3 flows contain only `uqt` and `yBP`.
4. `analysis/net/out/c2-table.tsv` says `www.nextworkflow.de` replaces table index 54 (`qxgloyadavqvf.space`, `/x271/`) with "path pairing not verified". Flows show `nextworkflow.de/x271/` and `qxgloyadavqvf.space/x271/` both exist, so they share a path.
5. The run-2 note attributes DNS lookups to `vmtoolsd.exe`. Run 3 (sockets owned by explorer, no YARA hit in vmtoolsd) refutes this.
6. The early injection note (case archive) describes a different cipher (state 243, 16-byte key) than the validated scripts (256, 20 bytes). This report follows the scripts.
7. Run-2 POST sizes (901 + 209) differ from run 3 (896 + 204). The difference of 5 matches the longer parameter name (8 vs 3 chars): explained, not a conflict.
8. The first version of `analysis/network-module.md` gave the PKT2 plaintext as 72 bytes; it is 97 bytes (5.5). The published note is corrected.
9. The run-3 PML has no `Citymapper` string, but it ends at about 19:41 UTC, before the 19:48:48 event; absence there is not evidence.

---

## Appendix A. Corrections to the earlier report

Source: the earlier report and its summary card (case archive, not published). Used only to list claims the new evidence contradicts or cannot support.

| Old claim | New evidence | Status |
|---|---|---|
| Lab was hardened (SMBIOS/MAC/hypervisor) and an anti-VM/anti-debug check showed `MessageBoxW` "cannot be debugged or be in virtual machine" | Final lab is NOT hardened; the sample reached C2 beaconing in all four runs with no evasion seen. No such message in any final-run log. | Not supported; untested in final runs |
| Stage network I/O via WinHTTP (`WinHttpConnect`...) with WinINet fallback | Stage uses a hand-written HTTP client over plain Winsock; no WinHTTP/WinINet in the stage. The dropper copy loads WinHTTP/WinINet for the x0.at download. | Contradicted for the stage |
| Stage lives in `colorcpl.exe` and beacons from there | colorcpl holds the role-4 injector; in run 3 all C2 sockets belong to `explorer.exe` 4960 (role-2 copy). | Contradicted for networking |
| C2 pool is a fixed list of 16; two POSTs and a GET per domain every cycle | 40 domains in run 3 (16 core + 24 extra); 64 stored plus `nextworkflow.de`. POSTs only in the first two passes; later passes GET only; extra groups of 5 get GET only. | Incomplete, partly contradicted |
| Path is 4 lowercase letters | Paths contain digits (`/8ele/`, `/2xxr/`, `/7bko/`, `/x271/`, `/p85e/`). Old Sigma regex `[a-z]{4}` is wrong. | Contradicted |
| Both POST payloads constant (892 B and 200 B) and not decrypted | RC4-sealed with a per-domain key, so ciphertext differs per domain; all 77 POSTs decrypted (vault, Chromium, clipboard). | Superseded |
| Stealer enumerates "about 60 Chromium-family directories" | Procmon: run 1 Firefox 43, vault 31, cookies 21, Chrome 6, Opera 5; run 2 sqlite 60, Firefox 52, vault 36, cookies 29, Chrome 12, Opera 10. The 60 matches sqlite touches in run 2. | Misattributed number |
| Chain `explorer.exe -> malware.exe -> colorcpl.exe`, colorcpl parent `vmtoolsd.exe` | colorcpl parent varies (Procmon64.exe, vmtoolsd.exe, PID 6396); consistent with parent spoofing; creator not visible. | Unreliable as a chain |
| Loader builds a private ntdll copy, uses the `System.dll` shim, key `CA 71 88 3C...` with constants XOR 0x1A | Not found in the new analysis. The key that decrypts the stage is C20 `7c dc 92 e3...` with a per-wrapper seed. An x86 PE at 0x4CF0000 may be an ntdll copy (unverified). `System.dll` is written by the dropper as an NSIS plug-in; use by the stage not shown. | Not re-verified / unsupported |
| Marker probes `Public\Pictures\Parsee151.txt`, `...\baadevrfts\Imperforata.exe`, `HKLM\fwgr\...` | Not re-checked. In the new runs the probed path is the target of a real dropper copy: `Citymapper\Onprp.exe`, `J6zohk.exe` (run 2, probes), `X0zj.exe` (run 3, executed), `Rchqd.exe` (run 4, probed then created, SHA256 = dropper). The old `...\baadevrfts\Imperforata.exe` probe is probably the same mechanism in an older build (INFERRED). | Reinterpreted: not a marker, a copy target |
| colorcpl starts `Firefox.exe` about 22 s after injection | Runs 1 and 2: 22.5 s and 22.6 s after colorcpl creation, clean exit. | Confirmed (purpose unknown) |
| Strictly sequential rotation of 16 domains, one per tick | Order of the 16 core domains is the same in every pass; 10 s steps early, 5 s later. | Confirmed (order, cadence) |
| No persistence | No Run keys, tasks, services or Startup entries in runs 1, 2 and 4 (in run 4 checked about 30 s after the copy was written). The infection does copy the dropper to `Program Files (x86)\Citymapper\<random>.exe` and re-runs it (5.4); the old report listed similar paths only as "marker probes". | Confirmed within the tested window; copy/re-launch was missed |
| Size 1,191,456 B, SHA256/MD5, PE32 i386, entry 0x3373, `.ndata` 0x2A000 | Match the triage files and the recomputed hashes. The "entropy 7.93" figure is not in the triage files (overlay is 7.99852). | Confirmed (entropy figure unverified) |

## Appendix B. Files and reproduction

Paths are relative to this folder. All scripts are static: they parse files and never run sample code. Run them with `python -I`. Raw evidence (PML, pcaps, flows, memory dumps, carved and decrypted regions, the sample itself) is kept in the private case archive and is NOT published here; the scripts that need it say so.

| What | Where / command |
|---|---|
| Sample | `sample.zip`, AES ZIP, password `infected` |
| Run notes (timelines of runs 1-4) | `notes/run-notes.md`, `notes/run4.md` |
| Dropper triage | `triage/Virus.exe.*.txt` (DiE, hashes, entropy, imports, sections, memory map) |
| IOCs | `iocs.csv` |
| YARA | `rules/aXUm_family.yar`; `yara -s -r rules/aXUm_family.yar <dump>` (on REMnux, ASCII paths) |
| Roles, API hashing | `analysis/roles-and-apihash.md`; `python -I analysis/apihash.py` (table); `python -I analysis/apihash.py decode 0xd2c8b2cb` (CreateThread); `python -I analysis/apihash.py decode 0x27a01f27 0xdc` (NtResumeThread) |
| API hash resolution over decompiler output | `analysis/apiresolve.py`, names in `analysis/apinames.tsv` |
| Function decryption (needs a carved region) | `python -I analysis/c2cfg.py <colorcpl_4b80000.bin> <decrypted.bin>`; six more wrappers: `python -I analysis/net/c2cfg2.py <decrypted.bin> <decrypted2.bin>`; seed search `analysis/bruteforce_ctx.cs` |
| Wrap a blob as PE64 for Ghidra | `python -I analysis/wrap_pe.py <blob> <out.bin>` |
| Injection inventory | `analysis/injection-detail.md` (decompiler output kept in the case archive) |
| C2 and network module | `analysis/network-module.md` |
| Domain table | `analysis/net/out/c2-table.tsv` |
| String decoding | `python -I analysis/net/strdec.py <dir with f_*.c> <out.tsv>`; result `analysis/net/dec_strings.tsv` |
| Traffic decryption (needs run-3 flows) | `python -I analysis/net/netdec.py <run-3 folder with flows-run3.jsonl> analysis/net/out`, then `python -I analysis/net/test_netdec.py`. Writes `post-decoded.tsv`, `get-decoded.txt` and `keys.txt` (git-ignored: they hold lab-host data) and refreshes `c2-table.tsv` |
| Dump parsing | `analysis/net/minidump.py` |
| Run-4 parsing | `python -I notes/pm4.py <procmon CSV>`, `python -I notes/flows_summary.py <flows.jsonl>` |
| Flow counts used | over `flows-run3.jsonl`: `kind == request`, `client == 10.66.0.10`, UA contains `Chrome/42` gives 237 requests (77 POST, 160 GET, 40 hosts); all responses `200`, length 0 |
