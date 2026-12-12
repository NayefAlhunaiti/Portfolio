"""Shared process lists used by the normalizer, scoring and ML calibration.

Keeping them in one place stops the modules from drifting apart.
"""
from __future__ import annotations

# Ordinary business applications. These are the default "whitelisted" processes:
# a whitelisted process contacting an externally flagged IP is a whitelist collision.
BUSINESS_PROCESSES = frozenset({
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "code.exe",
    "teams.exe",
    "ms-teams.exe",
    "outlook.exe",
    "onedrive.exe",
    "onedrive.sync.service.exe",
    "runtimebroker.exe",
})

# Trusted Windows binaries that attackers commonly abuse ("living off the land").
# They are NOT whitelisted by default: they are treated as a local risk signal.
LOLBINS = frozenset({
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "schtasks.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "certutil.exe",
    "bitsadmin.exe",
})

# Parent -> child process chains that indicate document- or script-driven execution.
SUSPICIOUS_CHAINS = frozenset({
    ("winword.exe", "powershell.exe"),
    ("excel.exe", "powershell.exe"),
    ("outlook.exe", "powershell.exe"),
    ("winword.exe", "cmd.exe"),
    ("excel.exe", "cmd.exe"),
    ("outlook.exe", "cmd.exe"),
    ("powershell.exe", "rundll32.exe"),
    ("powershell.exe", "regsvr32.exe"),
    ("powershell.exe", "schtasks.exe"),
})
