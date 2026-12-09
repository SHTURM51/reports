# aXUm: NSIS dropper and x64 stealer stage with decoy-domain C2

Sample SHA256 `26bbe6772c0f6b8b3d865aba425812faf7df9687891950ca07a9eb3d24c96dd9`.

Start with [`report.md`](report.md). It is the only report in this folder and the authoritative one; everything else supports it.

| Path | Contents |
|---|---|
| `report.md` | Full analysis report (execution chain, stage internals, injection inventory, C2 protocol, IOCs, ATT&CK, detection, open questions) |
| `iocs.csv` | Indicators: `type,value,context,confidence`; domains defanged |
| `rules/aXUm_family.yar` | YARA rule for the stage core (memory and carved regions) |
| `analysis/` | Technical notes and static scripts: API hashing, function-body decryption, injection inventory, network module and traffic decryption |
| `notes/` | Run timelines (runs 1-4) and the run-4 parsers |
| `triage/` | Dropper triage output (DiE, hashes, entropy, imports, sections) |
| `sample.zip` | The dropper, password `infected` (see below) |

## Sample

`sample.zip` holds the dropper. **Password: `infected`.**

| | |
|---|---|
| Archive | AES-128 encrypted ZIP, 1,106,221 B, SHA256 `2379f11157ce696eefa7527937df4946437c52264db76b8360662e3fa7acf113` |
| Content | `26bbe6772c0f6b8b3d865aba425812faf7df9687891950ca07a9eb3d24c96dd9.exe`, 1,191,456 B, SHA256 `26bbe6772c0f6b8b3d865aba425812faf7df9687891950ca07a9eb3d24c96dd9` |

**This is live Windows malware (credential stealer).** Extract it only inside an isolated analysis VM with no access to real networks or accounts. Do not run it on a host you care about.

## Not included

The second-stage blob, memory dumps, carved regions, Procmon logs, packet captures and decrypted traffic stay in the private case archive. The decrypted traffic holds data from the lab host.

Every script is static: it parses files and never executes sample code. Run the scripts with `python -I`; see report Appendix B for the commands.
