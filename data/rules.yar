// Zionhilt rule set (YARA-style subset)
//
// strings: support quoted text (optionally with the "nocase" modifier, or
// "*" as a wildcard) and hex byte patterns in { } (optionally with "??" as a
// single-byte wildcard nibble pair).
//
// condition: supports and / or / not, parentheses, individual $name refs,
// "any of them", "all of them", and "N of (...)" / "N of them".

rule EICAR_Test_String {
    meta:
        severity = "critical"
        description = "Matches the canonical EICAR antivirus test string"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $eicar
}

rule Suspicious_Packer_Markers {
    meta:
        severity = "high"
        description = "Binary shows multiple markers commonly seen in packed/obfuscated malware"
    strings:
        $mz = { 4D 5A }
        $upx = "UPX!"
        $dos_stub = "This program cannot be run in DOS mode"
    condition:
        $mz and ($upx or $dos_stub)
}

rule Suspicious_Script_Keywords {
    meta:
        severity = "medium"
        description = "Script contains a cluster of keywords often used together in obfuscated/malicious scripts"
    strings:
        $s1 = "eval(" nocase
        $s2 = "base64_decode" nocase
        $s3 = "FromBase64String" nocase
        $s4 = "Invoke-Expression" nocase
        $s5 = "powershell -enc" nocase
    condition:
        2 of ($s1, $s2, $s3, $s4, $s5)
}

rule Ransomware_Note_Language {
    meta:
        severity = "high"
        description = "Text matches phrasing typical of ransomware extortion notes"
    strings:
        $a = "your files have been encrypted" nocase
        $b = "decrypt" nocase
        $c = "bitcoin" nocase
        $d = "private key" nocase
    condition:
        any of them and $a
}

rule Office_Macro_AutoExec {
    meta:
        severity = "medium"
        description = "Document contains auto-executing macro entry points commonly abused for malware delivery"
    strings:
        $auto1 = "AutoOpen" nocase
        $auto2 = "AutoExec" nocase
        $auto3 = "Document_Open" nocase
        $shell = "Shell(" nocase
    condition:
        ($auto1 or $auto2 or $auto3) and $shell
}

rule Hardcoded_Suspicious_IP_Pattern {
    meta:
        severity = "low"
        description = "Contains hex pattern consistent with a hardcoded C2-style IPv4 literal block used in tests"
    strings:
        $marker = { DE AD BE EF ?? ?? CA FE }
    condition:
        $marker
}

rule All_Markers_Present_Demo {
    meta:
        severity = "low"
        description = "Demo rule requiring every declared string to be present (all of them)"
    strings:
        $x = "ZIONHILT_TEST_MARKER_ONE"
        $y = "ZIONHILT_TEST_MARKER_TWO"
        $z = "ZIONHILT_TEST_MARKER_THREE"
    condition:
        all of them
}
