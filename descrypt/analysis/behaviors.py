"""Pluggable suspicious behavior rule registry for Milestone 5."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable

from descrypt.analysis.models import BehaviorHit


@dataclass(frozen=True)
class BehaviorRule:
    """Registered static regex behavior rule."""

    id: str
    languages: tuple[str, ...]
    weight: int
    severity: str  # "low", "medium", "high"
    family: str
    description: str
    pattern: re.Pattern[str]


_BEHAVIOR_REGISTRY: list[BehaviorRule] = []


def register_behavior(
    id: str,
    languages: Iterable[str],
    weight: int,
    severity: str,
    description: str,
    family: str = "general",
) -> Callable[[Callable[[], re.Pattern[str]]], Callable[[], re.Pattern[str]]]:
    """Decorator registering a static behavior rule from a regex-returning callable."""
    norm_langs = tuple(lang.strip().lower() for lang in languages)
    norm_sev = severity.strip().lower()

    def decorator(fn: Callable[[], re.Pattern[str]]) -> Callable[[], re.Pattern[str]]:
        compiled = fn()
        if not any(rule.id == id for rule in _BEHAVIOR_REGISTRY):
            _BEHAVIOR_REGISTRY.append(
                BehaviorRule(
                    id=id,
                    languages=norm_langs,
                    weight=int(weight),
                    severity=norm_sev,
                    family=family,
                    description=description,
                    pattern=compiled,
                )
            )
        return fn

    return decorator


def get_all_behavior_rules() -> tuple[BehaviorRule, ...]:
    """Return all registered behavior rules."""
    return tuple(_BEHAVIOR_REGISTRY)


def _truncate_snippet(text: str, start: int, end: int, radius: int = 24) -> str:
    lo = max(0, start - radius)
    hi = min(len(text), end + radius)
    snippet = " ".join(text[lo:hi].strip().split())
    return snippet[:117] + "..." if len(snippet) > 120 else snippet


def scan_behaviors(
    text: str,
    source_layer: int = 0,
    language: str = "unknown",
) -> list[BehaviorHit]:
    """Scan static text against registered behavior rules without executing anything."""
    if not text:
        return []

    hits: list[BehaviorHit] = []
    for rule in _BEHAVIOR_REGISTRY:
        for match in rule.pattern.finditer(text):
            hits.append(
                BehaviorHit(
                    behavior_id=rule.id,
                    description=rule.description,
                    severity=rule.severity,
                    weight=rule.weight,
                    language=language,
                    snippet=_truncate_snippet(text, match.start(), match.end()),
                    start=match.start(),
                    end=match.end(),
                    source_layer=source_layer,
                    family=rule.family,
                )
            )
    return hits


# ---------------------------------------------------------------------------
# Registered Behavior Rules (text recognition only — never executed)
# ---------------------------------------------------------------------------


@register_behavior(
    id="ps_remote_fetch",
    languages=["powershell"],
    weight=18,
    severity="high",
    family="remote_fetch",
    description="Downloads or fetches remote content using PowerShell web/transfer APIs.",
)
def _ps_remote_fetch() -> re.Pattern[str]:
    return re.compile(
        r"\b(?:Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer|"
        r"(?:New-Object\s+(?:System\.)?Net\.WebClient)|"
        r"\.(?:DownloadString|DownloadFile|DownloadData)\s*\()",
        re.IGNORECASE,
    )


@register_behavior(
    id="js_remote_fetch",
    languages=["javascript"],
    weight=18,
    severity="high",
    family="remote_fetch",
    description="Fetches remote resources using XMLHttpRequest, fetch, WinHttp, or MSXML2.",
)
def _js_remote_fetch() -> re.Pattern[str]:
    return re.compile(
        r"\b(?:XMLHttpRequest|MSXML2\.XMLHTTP|WinHttp\.WinHttpRequest|"
        r"(?:^|[^\w.])fetch\s*\(\s*['\"`]?https?://)",
        re.IGNORECASE | re.MULTILINE,
    )


@register_behavior(
    id="ps_dynamic_exec",
    languages=["powershell"],
    weight=18,
    severity="high",
    family="dynamic_exec",
    description="Dynamically evaluates commands or loads .NET assemblies in memory.",
)
def _ps_dynamic_exec() -> re.Pattern[str]:
    return re.compile(
        r"\b(?:Invoke-Expression|IEX|Add-Type)\b|"
        r"\[(?:System\.)?Reflection\.Assembly\]::Load(?:WithPartialName|From)?\s*\(",
        re.IGNORECASE,
    )


@register_behavior(
    id="js_dynamic_exec",
    languages=["javascript"],
    weight=18,
    severity="high",
    family="dynamic_exec",
    description="Dynamically executes JavaScript code strings via eval() or Function constructor.",
)
def _js_dynamic_exec() -> re.Pattern[str]:
    return re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(")


@register_behavior(
    id="ps_process_launch",
    languages=["powershell"],
    weight=18,
    severity="high",
    family="process_launch",
    description="Launches external system processes or living-off-the-land binaries.",
)
def _ps_process_launch() -> re.Pattern[str]:
    return re.compile(
        r"\b(?:Start-Process|mshta(?:\.exe)?|rundll32(?:\.exe)?|regsvr32(?:\.exe)?)\b|"
        r"\bcmd(?:\.exe)?\s+/c\b|"
        r"\bpowershell(?:\.exe)?\b[^\r\n]*\s-(?:e|en|enc|encodedcommand)\b",
        re.IGNORECASE,
    )


@register_behavior(
    id="js_process_launch",
    languages=["javascript"],
    weight=18,
    severity="high",
    family="process_launch",
    description="Launches OS processes through WScript.Shell, ShellExecute, or child_process.",
)
def _js_process_launch() -> re.Pattern[str]:
    return re.compile(
        r"\b(?:WScript\.Shell|Shell\.Application|ShellExecute)\b|"
        r"\brequire\s*\(\s*['\"]child_process['\"]\s*\)|\b(?:execSync|spawnSync)\s*\(",
        re.IGNORECASE,
    )


@register_behavior(
    id="persistence_registry_run",
    languages=["powershell", "javascript"],
    weight=18,
    severity="high",
    family="persistence",
    description="References Windows Registry Run or RunOnce keys commonly used for startup persistence.",
)
def _persistence_registry_run() -> re.Pattern[str]:
    return re.compile(
        r"\\Software\\Microsoft\\Windows\\CurrentVersion\\Run(?:Once)?\b|"
        r"\breg(?:\.exe)?\s+add\b[^\r\n]*\\Run(?:Once)?",
        re.IGNORECASE,
    )


@register_behavior(
    id="persistence_scheduled_task",
    languages=["powershell", "javascript"],
    weight=10,
    severity="medium",
    family="persistence",
    description="Configures scheduled tasks or Startup folder persistence.",
)
def _persistence_scheduled_task() -> re.Pattern[str]:
    return re.compile(
        r"\b(?:schtasks(?:\.exe)?|Register-ScheduledTask|New-ScheduledTask)\b|"
        r"\\Start Menu\\Programs\\Startup\b",
        re.IGNORECASE,
    )


@register_behavior(
    id="defense_evasion_defender",
    languages=["powershell"],
    weight=18,
    severity="high",
    family="defense_evasion",
    description="Attempts to weaken or exclude paths from Windows Defender protections.",
)
def _defense_evasion_defender() -> re.Pattern[str]:
    return re.compile(
        r"\b(?:Set-MpPreference|Add-MpPreference|Disable-WindowsDefender|"
        r"DisableRealtimeMonitoring|ExclusionPath)\b",
        re.IGNORECASE,
    )


@register_behavior(
    id="defense_evasion_ps_flags",
    languages=["powershell"],
    weight=10,
    severity="medium",
    family="defense_evasion",
    description="Uses execution-policy bypass, hidden windows, or AMSI bypass keywords.",
)
def _defense_evasion_ps_flags() -> re.Pattern[str]:
    return re.compile(
        r"(?:^|\s)-(?:ExecutionPolicy\s+Bypass|ep\s+bypass|WindowStyle\s+Hidden|w\s+hidden)\b|"
        r"\b(?:AmsiUtils|amsiInitFailed|AmsiScanBuffer)\b",
        re.IGNORECASE,
    )


@register_behavior(
    id="credential_access_ps",
    languages=["powershell"],
    weight=18,
    severity="high",
    family="credential_access",
    description="References credential prompts, LSASS memory, or sensitive authentication stores.",
)
def _credential_access_ps() -> re.Pattern[str]:
    return re.compile(
        r"\b(?:Get-Credential|lsass(?:\.exe)?|sekurlsa|SAM\\Domains)\b",
        re.IGNORECASE,
    )


@register_behavior(
    id="credential_access_browser_clipboard",
    languages=["powershell", "javascript"],
    weight=10,
    severity="medium",
    family="credential_access",
    description="Accesses clipboard contents or browser profile credential/cookie stores.",
)
def _credential_access_browser_clipboard() -> re.Pattern[str]:
    return re.compile(
        r"\b(?:Get-Clipboard|navigator\.clipboard)\b|"
        r"(?:User Data\\Default\\(?:Login Data|Cookies)|Local State)",
        re.IGNORECASE,
    )


@register_behavior(
    id="leftover_obfuscation_markers",
    languages=["powershell", "javascript"],
    weight=4,
    severity="low",
    family="leftover_obfuscation",
    description="Contains residual obfuscation constructs such as _0x hex identifiers or char-code builders.",
)
def _leftover_obfuscation_markers() -> re.Pattern[str]:
    return re.compile(
        r"\bString\.fromCharCode\s*\(|\b_0x[0-9a-fA-F]{4,}\b|"
        r"(?:\[char\]\s*\d+\s*\+\s*\[char\]\s*\d+)|"
        r"(?:\\x[0-9a-fA-F]{2}){6,}"
    )
