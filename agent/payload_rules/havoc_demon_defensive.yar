import "pe"

rule Havoc_Demon_x64_Command_Table
{
    meta:
        description = "Detects an x64 Havoc Demon command table with supporting stable features"
        author = "Defensive research rule generated for the Havoc Demon investigation"
        date = "2026-09-27"
        reference = "https://github.com/HavocFramework/Havoc"
        scope = "static file triage"
        confidence = "high when command table and two supporting features are present"

    strings:
        /* Ten ordered 16-byte entries from the beginning of the 22-entry table.
           The 12 wildcards are padding plus a build-dependent handler pointer. */
        $command_table = {
            0B 00 00 00 [12]
            64 00 00 00 [12]
            15 00 00 00 [12]
            10 10 00 00 [12]
            0C 00 00 00 [12]
            0F 00 00 00 [12]
            14 00 00 00 [12]
            01 20 00 00 [12]
            03 20 00 00 [12]
            C4 09 00 00
        }

        $export_name = "demon.x64.exe" ascii
        $spawn64 = "C:\\Windows\\System32\\notepad.exe" wide
        $spawn32 = "C:\\Windows\\SysWOW64\\notepad.exe" wide
        $aes_sbox_prefix = {
            63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76
            CA 82 C9 7D FA 59 47 F0 AD D4 A2 AF 9C A4 72 C0
        }

    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.machine == pe.MACHINE_AMD64 and
        $command_table and
        2 of ($export_name, $spawn64, $spawn32, $aes_sbox_prefix)
}

