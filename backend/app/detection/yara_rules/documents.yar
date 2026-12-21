/*
  FileGuard AI — document signature rules (PDF / Office / e-mail).
  Written for this project; each rule documents what it detects.
  Severity meta values: low | medium | high | critical
*/

rule PDF_JavaScript_Obfuscation
{
    meta:
        description = "PDF JavaScript using common obfuscation/exploitation functions (eval, unescape, String.fromCharCode)"
        severity = "high"
        format = "pdf"
    strings:
        $pdf = "%PDF-"
        $js1 = "/JavaScript" nocase
        $js2 = "/JS"
        $f1 = "eval(" nocase
        $f2 = "unescape(" nocase
        $f3 = "String.fromCharCode" nocase
        $f4 = "util.printf" nocase
        $f5 = "Collab.getIcon" nocase
        $f6 = "spray" nocase
    condition:
        $pdf in (0..1024) and ($js1 or $js2) and 2 of ($f*)
}

rule PDF_Launch_Command
{
    meta:
        description = "PDF /Launch action referencing a command interpreter or script host"
        severity = "critical"
        format = "pdf"
    strings:
        $pdf = "%PDF-"
        $launch = "/Launch"
        $c1 = "cmd.exe" nocase
        $c2 = "powershell" nocase
        $c3 = "wscript" nocase
        $c4 = "cscript" nocase
        $c5 = "mshta" nocase
        $c6 = "/bin/sh"
    condition:
        $pdf in (0..1024) and $launch and any of ($c*)
}

rule PDF_OpenAction_JavaScript
{
    meta:
        description = "PDF that runs JavaScript automatically when opened"
        severity = "high"
        format = "pdf"
    strings:
        $pdf = "%PDF-"
        $oa = "/OpenAction"
        $js = /\/S\s*\/JavaScript/
    condition:
        $pdf in (0..1024) and $oa and $js
}

rule PDF_Executable_File_Reference
{
    meta:
        description = "PDF file specification (/F) names a file with an executable extension - used by launch actions and embedded payloads"
        severity = "high"
        format = "pdf"
    strings:
        $pdf = "%PDF-"
        $x = /\/(F|UF)\s*\([^)]{1,100}\.(exe|scr|bat|cmd|js|vbs|ps1|hta|jar|dll|msi)\)/ nocase
    condition:
        $pdf in (0..1024) and $x
}

rule Office_External_Template_Injection
{
    meta:
        description = "Office relationship pointing to a remote template (template injection technique)"
        severity = "high"
        format = "docx"
    strings:
        $t = "attachedTemplate" nocase
        $mode = "TargetMode=\"External\"" nocase
        $http = /Target="https?:\/\//
    condition:
        $t and $mode and $http
}

rule Office_VBA_AutoExec
{
    meta:
        description = "VBA macro with auto-execute entry point and shell/download capability"
        severity = "high"
        format = "docx"
    strings:
        $a1 = "AutoOpen" nocase
        $a2 = "Document_Open" nocase
        $a3 = "Workbook_Open" nocase
        $s1 = "Shell" nocase
        $s2 = "WScript.Shell" nocase
        $s3 = "URLDownloadToFile" nocase
        $s4 = "CreateObject" nocase
    condition:
        any of ($a*) and 2 of ($s*)
}

rule HTML_Credential_Form
{
    meta:
        description = "HTML content with a password field posting to a form (credential harvesting page, often attached to phishing e-mails)"
        severity = "medium"
        format = "eml"
    strings:
        $form = "<form" nocase
        $pw = /type\s*=\s*["']?password/ nocase
        $act = "action=" nocase
    condition:
        $form and $pw and $act
}
