/* Independently authored static triage hints. Not malware-family signatures. */
rule NoctisTrace_Process_Memory_References
{
    meta:
        description = "Combined process and memory API names; triage only"
    strings:
        $alloc = "VirtualAllocEx" ascii wide nocase
        $write = "WriteProcessMemory" ascii wide nocase
        $thread = "CreateRemoteThread" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and all of them
}
rule NoctisTrace_Packer_Markers
{
    meta:
        description = "UPX-like section and marker strings; not proof of packing"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $magic = "UPX!" ascii
    condition:
        uint16(0) == 0x5a4d and 2 of them
}
rule NoctisTrace_Browser_Credential_References
{
    meta:
        description = "DPAPI and browser credential-store names; triage only"
    strings:
        $api = "CryptUnprotectData" ascii wide nocase
        $store1 = "Login Data" ascii wide nocase
        $store2 = "logins.json" ascii wide nocase
        $store3 = "key4.db" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and $api and any of ($store*)
}
rule NoctisTrace_Anti_Debug_References
{
    meta:
        description = "Multiple debugger-related API names; legitimate uses exist"
    strings:
        $check1 = "IsDebuggerPresent" ascii wide nocase
        $check2 = "CheckRemoteDebuggerPresent" ascii wide nocase
        $check3 = "NtQueryInformationProcess" ascii wide nocase
    condition:
        uint16(0) == 0x5a4d and 2 of them
}
