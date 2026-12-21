/*
  FileGuard AI — generic signature rules applicable to any format.
*/

rule EICAR_Test_File
{
    meta:
        description = "EICAR anti-malware test string (harmless industry-standard test file)"
        severity = "critical"
        format = "any"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell command that downloads and executes remote code"
        severity = "high"
        format = "any"
    strings:
        $p = "powershell" nocase
        $d1 = "DownloadString" nocase
        $d2 = "DownloadFile" nocase
        $d3 = "Invoke-WebRequest" nocase
        $d4 = "Net.WebClient" nocase
        $e1 = "IEX" nocase
        $e2 = "Invoke-Expression" nocase
        $e3 = "-EncodedCommand" nocase
        $e4 = " -enc " nocase
    condition:
        $p and any of ($d*) and any of ($e*)
}

rule Embedded_PE_In_Non_Executable
{
    meta:
        description = "Windows executable header found inside a non-executable file"
        severity = "high"
        format = "pdf,docx,eml,txt"
    strings:
        $mz = "MZ"
        $dos = "This program cannot be run in DOS mode"
    condition:
        not ($mz at 0) and $dos
}

rule Base64_Encoded_PE
{
    meta:
        description = "Base64-encoded Windows executable (TVqQAAMAAAAEAAAA... prefix)"
        severity = "high"
        format = "any"
    strings:
        $b64 = "TVqQAAMAAAAEAAAA"
    condition:
        $b64
}
