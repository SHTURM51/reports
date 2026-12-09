import "hash"
import "pe"

/*
  Core first: the stage survives dropper swaps. Scan both the raw downloaded blob
  (encrypted) and the injected/decoded region (memory dumps, region extracts).
*/

rule Stage_Core_aXUm
{
    meta:
        description = "x64 PIC stage (0xA0000 region, base varies per run): trampoline at offset 0, entry stub at 0x13AB8, mode-4 dispatcher at 0xFB88. Match on memory/region dumps or extracted sc.bin"
        author = "sh"
        date = "2026-11-28"
        tlp = "CLEAR"
    strings:
        $tr   = { E8 00 00 00 00 58 48 03 40 0B 48 83 C0 13 FF E0 }
        $ent  = { 48 83 EC 10 55 48 8B EC 48 83 E4 F0 48 83 EC 10 E8 }
        $disp = { 48 81 EC B8 00 00 00 E8 ?? ?? ?? ?? 83 F8 04 75 0F E8 }
    condition:
        ( 2 of them ) or
        ( $tr at 0 and filesize > 600KB and filesize < 700KB )
}

rule Stage_Blob_aXUm
{
    meta:
        description = "Encrypted 285760-byte stage served from x0.at/aXUm.bin (outer blob before decode)"
        author = "sh"
        date = "2026-11-28"
        sha256 = "f4c9a7a78b443d2a0715bf7e4f60b9d8a6e76a176b9a649ab0f36647d11a21b0"
        md5 = "ff049c0b12a3484021860d2a68c3e194"
        tlp = "CLEAR"
    strings:
        $hdr = { EE 0E EE 56 21 2D 0C 6F DA EF C7 1C 74 A7 0F 70 }
    condition:
        filesize == 285760 and
        (
            $hdr at 0 or
            hash.sha256(0, filesize) == "f4c9a7a78b443d2a0715bf7e4f60b9d8a6e76a176b9a649ab0f36647d11a21b0"
        )
}

rule Shim_System_dll_aXUm
{
    meta:
        description = "Tiny 32-bit shim dropped as System.dll (%TEMP%\\ns*.tmp); exports Alloc/Call/Copy/Free/Get/Int64Op/Store/StrAlloc; stable core component"
        author = "sh"
        date = "2026-11-28"
        sha256 = "c2f405d7402f815d0c3fadd9a50f0bbbb1bab9aa38fe347823478a2587299448"
        tlp = "CLEAR"
    strings:
        $i64 = "Int64Op"
        $str = "StrAlloc"
        $k32 = "KERNEL32.dll"
        $g1 = "GlobalFree"
    condition:
        uint16(0) == 0x5A4D and
        uint32(uint32(0x3C)) == 0x00004550 and
        pe.machine == 0x14c and
        (pe.characteristics & 0x2000) and
        filesize > 8KB and filesize < 24KB and
        $i64 and $str and $k32 and $g1
}

rule Dropper_Stealer_aXUm
{
    meta:
        description = "VOLATILE: current dropper build only. Use Stage_Core/Shim rules for the family; this one dies with a re-packed dropper"
        author = "sh"
        date = "2026-11-28"
        sha256 = "26bbe6772c0f6b8b3d865aba425812faf7df9687891950ca07a9eb3d24c96dd9"
        md5 = "73a0ac5576acfaa06a0b9ac06795f2f1"
        tlp = "CLEAR"
    strings:
        $ep = { 81 EC D4 02 00 00 53 56 57 6A 20 5F 33 DB 68 01 80 00 00 89 5C 24 14 }
    condition:
        uint16(0) == 0x5A4D and
        uint32(uint32(0x3C)) == 0x00004550 and
        (
            hash.sha256(0, filesize) == "26bbe6772c0f6b8b3d865aba425812faf7df9687891950ca07a9eb3d24c96dd9"
            or
            (
                $ep at pe.entry_point and
                for any i in (0..pe.number_of_sections - 1) : ( pe.sections[i].name == ".ndata" ) and
                filesize > 1MB and filesize < 1400KB
            )
        )
}
