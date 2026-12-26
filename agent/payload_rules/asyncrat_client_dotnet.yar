import "pe"

rule AsyncRAT_Client_DotNet
{
    meta:
        description = "Detects AsyncRAT .NET client family markers from the fixed 0.5.8 sample"
        author = "Defensive research rule generated for the AsyncRAT investigation"
        date = "2026-12-26"
        reference = "https://github.com/NYAN-x-CAT/AsyncRAT-C-Sharp commit 0f0cba4ec3985c38082c6abb3e1e01895120ffb6"
        scope = "static file triage"
        confidence = "high when several AsyncRAT client markers are present; version-specific behavior still requires hash validation"

    strings:
        $client_connection = "Client.Connection" ascii
        $client_algorithm = "Client.Algorithm" ascii
        $initialize_settings = "InitializeSettings" ascii
        $validate_cert = "ValidateServerCertificate" ascii
        $payload_name = "AsyncRAT-payload.exe" wide
        $handle_packet = "Client.Handle_Packet" ascii
        $read_servert_data = "ReadServertData" ascii
        $sslstream = "SslStream" ascii

    condition:
        uint16(0) == 0x5A4D and
        pe.is_pe and
        4 of ($client_connection, $client_algorithm, $initialize_settings,
              $validate_cert, $payload_name, $handle_packet,
              $read_servert_data, $sslstream)
}
