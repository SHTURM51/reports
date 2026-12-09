# reports

Personal collection of malware analysis reports.

Each folder is one case: a single report (`report.md`) plus everything it relies on:
IOCs, YARA rules, analysis notes, static scripts and the sample itself.

| Case | Date | Summary |
|---|---|---|
| [report](report/) | 2026-12 | NSIS dropper → x64 "aXUm" stage injected into explorer.exe; credential/browser/clipboard stealer with an RC4-sealed HTTP C2 hidden in a list of decoy domains |

## Samples

Where a sample is included it is a ZIP archive with the password **`infected`**.
These are live malware. Open them only inside an isolated analysis VM, never on a machine you care about.

## Use

Use anything here however you want: reports, IOCs, rules, scripts. No permission or attribution needed.
Everything is provided as is, without any warranty. Findings are marked OBSERVED or INFERRED in each report; check them before relying on them.
Licensed under CC0 1.0 (public domain), see LICENSE.

## Author

sh
