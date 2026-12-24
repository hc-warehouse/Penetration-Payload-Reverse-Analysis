import "pe"

rule Sliver_Implant_Go_Windows_x64
{
    meta:
        description = "Detects Windows x64 Go Sliver implant binaries"
        author = "Defensive research rule generated for the Sliver implant investigation"
        date = "2026-12-24"
        reference = "https://github.com/BishopFox/sliver"
        scope = "static file triage"
        confidence = "family candidate; fixed samples should also be checked by SHA-256"

    strings:
        $go_buildinfo = { FF 20 47 6F 20 62 75 69 6C 64 69 6E 66 3A }
        $sliver_implant = "github.com/bishopfox/sliver/implant/sliver" ascii
        $tls_keylog = "crypto/tls.(*Config).writeKeyLog" ascii
        $tls_conn_write = "crypto/tls.(*Conn).Write" ascii

    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        pe.machine == pe.MACHINE_AMD64 and
        $go_buildinfo and
        $sliver_implant and
        1 of ($tls_keylog, $tls_conn_write)
}