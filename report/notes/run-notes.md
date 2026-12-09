# Runs 1-4: working notes (chronological)

Working notes written during the analysis, in chronological order. Some early conclusions were later refuted; they are marked below. `../report.md` is the authoritative document. Files named here (PML, CSV, flows, pcaps, dumps) are in the private case archive, not in this repository.

## Run 1, 2026-12-08 17:56 UTC

Sources: `Logfile.PML` (Procmon, victim), `20261208.jsonl` (mitmproxy flows), pcap, INetSim logs.
Method: Procmon64 on the host converted the PML (`/OpenLog <pml> /SaveAs procmon.csv|procmon.xml`, copies in
the case archive). Process table (parents, create/finish times) comes from the XML process list.
All times UTC. Procmon CSV shows host-local time (CET, UTC+1): 18:56 local = 17:56 UTC.

Limits: the PML has no Process Start/Create/Exit, Thread Create, Load Image or TCP/UDP events (only registry, file
and profiling classes), so who created which process is read from the process table, and no network events can be
tied to a PID. Lab is NOT hardened (stock VMware MAC/CPUID/SMBIOS), unlike the November lab.

| UTC | Event |
|---|---|
| 17:56:00.41 | `Virus.exe` (6328, 32-bit, High) started by Explorer |
| 17:56:00.85 | ZoneMap registry writes (WinINet settings, no autorun) |
| 17:56:03.69 | `%TEMP%\tmaz.ini` written, `%USERPROFILE%\paadmmes` created, `nsdF668.tmp\System.dll` (NSIS plugin) written, decoy tree `Sopsaisana58` written |
| 17:56:08.99 | stub 1828 (lives 8 ms) and 4344 (to 17:56:20.67) both children of 6328; 6328 exits 17:56:09.27 |
| 17:56:13.39 | stub 5372 (8 ms), child of 4344 |
| 17:56:13.69 | flows: HTTPS GET `x0.at/aXUm.bin` (UA Firefox 160), 285760 B served from the lab (replayed Nov stage) |
| 17:56:14.63 | `colorcpl.exe` (6160, SysWOW64, 32-bit) created; process table parent = **Procmon64.exe (796)**, not the dropper |
| 17:56:31.44 | first C2 request (POST www.zesk2rfq.lol/zx1v/, 416 B), 16 domains in the November order, ~10 s each, then 2nd cycle |
| 17:56:37.15 | `colorcpl.exe` starts x64 `Firefox.exe` (3180), exits 17:56:42.45; touches profiles `o6e3aawi.default` / `88n84ou5.default`; no web requests in flows |
| 17:59:05 | Procmon capture ends; `colorcpl.exe` still alive |
| 17:59:39 | `simstop` removed the redirects: network log ends mid-cycle (jcim-worldwide.org) |

Observations:
- colorcpl parent differs per run (Nov: x32dbg, vmtoolsd; now Procmon64.exe): consistent with parent spoofing; the real
  creator is not visible without Process Create events.
- colorcpl touched browser data paths (firefox 43, vault 31, cookies 21, chrome 6, opera 5, others 2 each) and wrote only
  WinINet CachePrefix values and BAM; no files written. Modules: winsqlite3, vaultcli, wininet, crypt32, ws2_32.
- Dropper registry writes: ZoneMap + BAM only. No Run keys, tasks or services.
- C2 POST sizes this run: 416 (first contact), then 896 + 204 per domain; param name `ibE` (random per run).

---
# Run 2 (full Procmon capture), 2026-12-08 18:21-18:26 UTC

Sources: `run2\Logfile.PML` (1.03 GB, converted on the host to CSV, 1.49 M events, 249 MB), flows, pcap.
Procmon CSV time = host local (UTC+1): 19:21 local = 18:21 UTC. Network class events (TCP/UDP) are still absent from
the PML (Process/Thread/Load Image are present now), so traffic cannot be tied to a PID directly.

| UTC | Event |
|---|---|
| 18:21:12.76 | `Virus.exe` 2932 (Explorer 3320 as creator), allocates ~870 MB, 1.7 s user + 5.1 s kernel CPU, exits 18:21:21.84 |
| 18:21:16.29-.37 | `tmaz.ini`, `paadmmes`, `System.dll` (NSIS temp dir) created; decoy tree `Sopsaisana58` written (~960 WriteFile) |
| 18:21:21.57 | children of 2932: stub 3192 (4 ms) and 4368 (to 18:21:33.20, ~897 MB private) |
| 18:21:25.97 | stub 5508 (4 ms) created by 4368; 4368 loads winhttp, wininet, ws2_32, mswsock, dnsapi |
| 18:21:26.29 | HTTPS GET `x0.at/aXUm.bin` (from 4368; replayed stage) |
| 18:21:27.12 | `colorcpl.exe` 6792 (SysWOW64) created; Process Create event is attributed to **vmtoolsd.exe 7860** (run 1: Procmon64.exe) |
| 18:21:31.18 | colorcpl image/ntdll/wow64 loaded ~4 s after creation (created suspended, then resumed); 3 threads at once; ws2_32 18:21:33.45, wininet 18:21:33.84 |
| 18:21:43.97 | **vmtoolsd.exe** (not colorcpl) first-time loads mswsock, dnsapi, dsparse, nsi, FWPUCLNT, rasadhlp and starts 3 threads |
| 18:21:43.98 | first C2 request (GET www.zesk2rfq.lol), 18 ms after the vmtoolsd loads; 17 s after colorcpl creation (run 1: 17 s) |
| 18:21:49.08-.62 | colorcpl loads vaultcli, winsqlite3; 18:21:49.75 it starts Firefox 8052 (22.6 s after its creation; run 1: 22.5 s); Firefox exits cleanly (status 0) 18:21:55.07 |
| 18:25:18 | capture ends; 18:26:02 last C2 request (notfunk-nord.de, 2nd cycle) when `proxystop` ran |

C2 (flows): x0.at 18:21:26, then 16 domains in the same order and paths as run 1 and November, ~10 s apart (cycle 1
18:21:44-18:24:20), 2nd cycle from 18:24:32. First domain gets GET only (no 416 B POST this time); every other domain
POST 901 + POST 209 + GET (param name 8 chars). Replies were empty 200.

Open lead (not confirmed): colorcpl never loaded mswsock.dll or dnsapi.dll in either run (no sockets/DNS possible from
it), while vmtoolsd.exe did exactly at the first C2 request. Candidates: stage code running inside vmtoolsd.exe (also
the parent shown for colorcpl), or an unrelated VMware Tools DNS lookup. Check: thread start address/stack of the 3 new
vmtoolsd threads (18:21:43.968-.969) in the Procmon GUI, or re-run with network events/ETW on.
Dropper behaviour matches run 1: no Run keys/tasks/services; RegSetValue only ZoneMap + BAM; colorcpl wrote only WinINet
CachePrefix + BAM, no files. colorcpl browser-path touches: sqlite 60, firefox 52, vault 36, cookies 29, chrome 12, opera 10.

## Run 2: who does the C2 networking (checked against Procmon + flows)

Method: for each C2 domain visit (first request per domain in `20261208.jsonl`, UTC+1h to match the Procmon CSV clock)
look for `RegOpenKey ...\Services\Dnscache\Parameters` (done by dnsapi in the process that resolves a name).
- All 16 domains of cycle 1 (18:21:43.98-18:24:20) have such an open from **vmtoolsd.exe PID 7860** 11-21 ms before the
  first request to that domain (5 of them also from the Dnscache svchost 2136, the service answering). No such open from
  colorcpl.exe (6792) at any time. x0.at: opened by the dropper copy 4368 itself.
- Cycle 2 (9 visits from 18:24:32) has no DnsCache opens from any process (names already cached), so it cannot be attributed this way.
- vmtoolsd 7860 first loaded mswsock/dnsapi/dsparse/nsi/FWPUCLNT/rasadhlp and created 3 threads at 18:21:43.966-.969, i.e.
  just before the first C2 request; in the same capture its Process Create attribution is the parent of colorcpl.
- Run 1 cross-check (weak): Procmon64 (shown as colorcpl parent) has dnsapi/dsparse/nsi/ws2_32 in its module list.
**REFUTED by run 3 (below): the C2 client runs in explorer.exe.** Original conclusion (supported, not proven at the time): the DNS+TCP client of the C2 loop runs inside the process shown as colorcpl's parent
(vmtoolsd.exe here), not in colorcpl. The November memory dump had the stage and its thread inside colorcpl, so the
sample probably uses both (loader in colorcpl, network part in another host process) or colorcpl proxies through it.
To prove: procdump -ma of vmtoolsd.exe and colorcpl.exe ~60 s after start, scan with Stage_Core_aXUm (yara-x in REMnux),
look for RWX/unbacked regions and thread start addresses; add a `Get-NetTCPConnection` loop (OwningProcess) as a
substitute for Procmon network events, which were empty even though capture was enabled.

## Run 3 (watcher, 2026-12-08, UTC)
- Inputs: Logfile.PML (Procmon, no TCP/UDP events), conn.log / proc.log / dump.log (guest watcher, 500 ms poll),
  dumps (procdump -ma) of colorcpl 4244, vmtoolsd 3256 and 8132 at T0+60/150/300 s, manual dump of explorer 4960 at 19:52,
  flows-run3.jsonl (mitmproxy, filtered >= 18:52:04Z), 20261208T185204Z-proxy.pcap, inetsim logs.
- Watcher was started late (T0 = 19:42:35, colorcpl 4244 already alive; parent PID 6396). x0.at GET /aXUm.bin seen at 19:39:31 and again at 19:49:00.
- OBSERVED: every TCP connection to 10.66.0.1:80 in conn.log is owned by **explorer.exe PID 4960** (57 connections 19:44:33-19:49:40,
  3 per C2 domain cycle: POST 896 B, POST 204 B, GET /xxxx/?yBP=...). Timestamps match flows (e.g. 19:44:33.257 flow vs 19:44:33.416 conn).
  colorcpl and vmtoolsd own no connections to the proxy. This contradicts the earlier vmtoolsd DNS attribution (run 2) -> C2 client in explorer.exe in this run.
- At this point NOT yet done: explorer dump scan, injection path, PML conversion (the first two were done later, see below).
- YARA (yara 4 on REMnux, `../rules/aXUm_family.yar`, `yara -s -r` on T0+300 dumps / explorer manual dump):
  Stage_Core_aXUm HITS in explorer_4960 (2 copies: $tr, $ent, $disp each at two offsets, 0x84e692d/0x860992d...) and colorcpl_4244 (0x7b58b8/0x8558b8...);
  NO hits in vmtoolsd 3256 / 8132. Offsets are dump-file offsets, not VAs. Two copies per process (likely image + mapped/relocated or staged copy) - unverified.
  => vmtoolsd DNS attribution from run 2 is refuted for this run; stage core present in both colorcpl and explorer, network owner = explorer.
- Minidump region map (own parser, dumps T0+300 / explorer manual; VA = virtual address in target process):
  colorcpl 4244: stage core at 0x4ae0000 (RW, private, 0xA0000) and 0x4b80000 (RWX, private, 0xA0000), both start with trampoline `E8 00000000 58 48 03 40 0B 48 83 C0 13 FF E0`;
  also 0x4cf0000 (RWX private, 0x382000) = a PE32 image with `.mrdata` (looks like a second copy of x86 ntdll - unverified) and 0xa20000 (RWX MAPPED, 0x43000).
  explorer 4960: stage hits in RWX **MAPPED** regions 0xfb00000 (hit at +0x24000) and 0xff10000 (hit at +0x5e000), 0xA0000 bytes each from the hit; first 4 KB identical to the colorcpl stage.
  Executable non-image regions in explorer also include ~60 one-page RX private regions at 0x7df4a35c1000.. (not examined).
  RWX mapped section in the victim of injection is consistent with section-based injection; the injecting call itself is NOT observed.
- Carved regions (+ PE64-wrapped copies for Ghidra, static only) are in the case archive.

## Analysis status after run 3 (static, host) - details in `../analysis/`
- Stage = x64 stealer, per-function encrypted bodies (running-subtract + RC4/20-byte key + subtract; key = C20 ^ per-wrapper seed), API by CRC-32 hash (and some Winsock by decoded name). Same code in colorcpl and explorer copies.
- Injection (colorcpl role 4 -> explorer role 2): target PID/TID hardcoded in the template (4960/4748 in this build); thread-hijack + APC via RWX section mapped into both processes. See `injection-detail.md`.
- C2 client is inside the stage (earlier "no HTTP client" note was wrong: 6 of 30 wrappers had been missed). Protocol, double-RC4 seal, 64 encrypted domains + extra `www.nextworkflow.de`: see `network-module.md`. 77 captured POSTs decrypted ("__Vault Recovery", "Chromium Recovery", "Clipboard").
- The "Clipboard" record shows lab artefacts (watcher command line) - lab noise, not sample behaviour.
- Manual check: www.nextworkflow.de real site looks like AI-generated filler (decoy-like); not verified further here. Which domain is production remains UNKNOWN.
- Out of scope / UNKNOWN (accepted for this report): response parsing and command set, PKT2 inner structure, Heaven's Gate in WoW64 path, how PID/TID were chosen, dropper internals.

## Run 4 (2026-12-09 01:16-01:33 UTC, targeted) - summary in `run4.md`
- `C:\Program Files (x86)\Citymapper\Rchqd.exe` created 01:22:41 UTC = byte-identical dropper copy (SHA256 26bbe677...). colorcpl probed exactly this path from 01:17:10 (114x, PATH NOT FOUND). Second x0.at GET 01:22:53.
- No autostart at 01:23 (Run/RunOnce incl. WOW64, Winlogon, Startup, tasks, services). PML ended 01:21:56, so the writer is not captured.
- Report updated (4 steps 8-9, timeline run 4, 5.4, 6.5, 7 note, 9.2, Appendix A).
