# Run 4 (2026-12-09, UTC) - targeted run for the `Program Files (x86)\<random>\<random>.exe` question

Goal: who creates the dropper copy, is there an autostart. Clean victim snapshot, mitmproxy branch, Procmon started manually, no watcher.

Raw files (PML, Procmon CSV, flows, pcap, INetSim log, guest collection output) are in the private case archive.
Parsers published here: `pm4.py` (Procmon CSV), `flows_summary.py` (mitmproxy flows). Procmon CSV times are host-local (UTC+1).

Results:
- 01:16:24.85 Explorer starts `Desktop\Virus.exe` 1952 -> children 5756 (4 ms), 4640 (11 s), 4640 -> 4048 (4 ms); 01:16:39.99 `colorcpl.exe` 3528 created (parent shown: vmtoolsd 5608); 01:17:02.56 colorcpl starts Firefox.exe.
- x0.at/aXUm.bin GET 01:16:39.28 and 01:22:53.68; C2 01:16:56.87-01:32:53.41 (217 requests: 58 POST 900/208 B, 159 GET, 36 hosts).
- colorcpl 3528 opens `C:\Program Files (x86)\Citymapper\Rchqd.exe` from 01:17:10.58, 114 times, PATH NOT FOUND (until PML end).
- Folder `C:\Program Files (x86)\Citymapper` and `Rchqd.exe` created 01:22:41.53 UTC; size 1,191,456 B, SHA256 = dropper
  `26bbe6772c0f6b8b3d865aba425812faf7df9687891950ca07a9eb3d24c96dd9` (byte-identical copy). Writer not captured (PML ended 01:21:56).
- No autostart at 01:23 UTC: HKCU/HKLM Run/RunOnce (incl. WOW6432Node), Winlogon Shell/Userinit, Startup folders, non-Microsoft
  scheduled tasks and new services (7045) contain nothing from the sample. `Rchqd.exe` not running at 01:23.
Reproduce: `python -I pm4.py procmon4.csv`, `python -I flows_summary.py flows.jsonl`.
