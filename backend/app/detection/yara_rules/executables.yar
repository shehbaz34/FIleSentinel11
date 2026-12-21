/*
  FileGuard AI — Windows PE / Android rules.
*/

rule PE_UPX_Packed
{
    meta:
        description = "Executable packed with UPX (packing hides code; used by malware and some legitimate software)"
        severity = "low"
        format = "exe"
    strings:
        $u0 = "UPX0"
        $u1 = "UPX1"
        $u2 = "UPX!"
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule PE_Process_Injection_APIs
{
    meta:
        description = "Imports the classic remote process injection API chain"
        severity = "medium"
        format = "exe"
    strings:
        $a1 = "VirtualAllocEx"
        $a2 = "WriteProcessMemory"
        $a3 = "CreateRemoteThread"
        $a4 = "NtUnmapViewOfSection"
        $a5 = "QueueUserAPC"
    condition:
        uint16(0) == 0x5A4D and 3 of them
}

rule PE_Keylogger_APIs
{
    meta:
        description = "Imports APIs commonly used together for keystroke logging"
        severity = "medium"
        format = "exe"
    strings:
        $k1 = "SetWindowsHookExA"
        $k2 = "SetWindowsHookExW"
        $k3 = "GetAsyncKeyState"
        $k4 = "GetKeyboardState"
        $k5 = "GetForegroundWindow"
    condition:
        uint16(0) == 0x5A4D and ($k1 or $k2 or $k3) and ($k4 or $k5)
}

rule PE_Ransomware_Note_Strings
{
    meta:
        description = "Strings typical of ransomware notes and shadow-copy deletion"
        severity = "high"
        format = "exe"
    strings:
        $s1 = "vssadmin delete shadows" nocase
        $s2 = "wmic shadowcopy delete" nocase
        $s3 = "bcdedit /set {default} recoveryenabled no" nocase
        $s4 = "your files have been encrypted" nocase
        $s5 = "bitcoin" nocase
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule APK_SMS_Fraud_Strings
{
    meta:
        description = "Android code referencing silent SMS sending APIs together with premium/abort patterns"
        severity = "medium"
        format = "apk"
    strings:
        $s1 = "sendTextMessage"
        $s2 = "abortBroadcast"
        $s3 = "android.provider.Telephony.SMS_RECEIVED"
    condition:
        2 of them
}
