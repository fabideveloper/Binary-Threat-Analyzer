import "pe"
import "math"

// Test strings are split in two and anchored at offset 0, so BTA.exe (which embeds
// these rules) never matches its own rule text.

rule BTA_Test_File {
  meta:
    title = "BTA test file"
    severity = "test"
    description = "A harmless file made to check that BTA's scanner works. It isn't malware."
  strings:
    $head = "BTA-HARMLESS-"
    $tail = "TEST-FILE-7f3c"
  condition:
    $head at 0 and $tail at 13
}

rule EICAR_Test_File {
  meta:
    title = "EICAR test file"
    severity = "test"
    description = "The industry-standard harmless test file that every antivirus detects. It isn't malware."
  strings:
    $head = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    $tail = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
  condition:
    $head at 0 and $tail at 28 and filesize < 129
}

rule PE_Packed_UPX {
  meta:
    title = "Packed with UPX"
    severity = "info"
    description = "UPX compresses a program. Legitimate tools use it, but it also hides code from simple scanners."
  condition:
    pe.is_pe and for any s in pe.sections : (s.name == "UPX0" or s.name == "UPX1")
}

rule PE_Writable_Code {
  meta:
    title = "Writable and executable section"
    severity = "info"
    description = "Part of the program can be both changed and run. Packers and self-modifying code do this; normal compilers rarely do."
  condition:
    pe.is_pe and for any s in pe.sections : (
      (s.characteristics & pe.SECTION_MEM_WRITE) != 0 and (s.characteristics & pe.SECTION_MEM_EXECUTE) != 0
    )
}

rule PE_High_Entropy_Code {
  meta:
    title = "Packed or encrypted code"
    severity = "info"
    description = "An executable section looks random (entropy above 7.2 bits per byte), which usually means packed or encrypted code."
  condition:
    pe.is_pe and for any s in pe.sections : (
      (s.characteristics & pe.SECTION_MEM_EXECUTE) != 0 and s.raw_data_size > 4096 and
      math.entropy(s.raw_data_offset, s.raw_data_size) > 7.2
    )
}

rule Script_Encoded_PowerShell {
  meta:
    title = "Encoded PowerShell command"
    severity = "info"
    description = "Starts PowerShell with a Base64-encoded command, a common way to hide what a script really does."
  strings:
    $ps = "powershell" nocase
    $enc = /\s-e(nc(odedcommand)?)?\s+[A-Za-z0-9+\/=]{40,}/ nocase
  condition:
    filesize < 1MB and $ps and $enc
}
