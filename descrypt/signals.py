"""Pluggable signal registry for static language detection."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable

from descrypt.models import SignalEvidence

SignalReturn = (
    re.Match[str]
    | tuple[str, int, int]
    | str
    | Iterable[re.Match[str] | tuple[str, int, int] | str]
    | None
)
SignalCallable = Callable[[str], SignalReturn]


@dataclass(frozen=True)
class SignalDefinition:
    """Metadata and evaluator for a registered static detection signal."""

    name: str
    language: str
    weight: float
    description: str
    evaluator: SignalCallable


_SIGNAL_REGISTRY: list[SignalDefinition] = []


def truncate_snippet(snippet: str, max_length: int = 60) -> str:
    """Normalize internal whitespace and truncate a matched snippet cleanly."""
    normalized = " ".join(snippet.strip().split())
    if len(normalized) <= max_length:
        return normalized
    return normalized[: max_length - 3] + "..."


def _normalize_matches(raw: SignalReturn) -> list[tuple[str, int, int]]:
    """Coerce supported signal evaluator return values into (snippet, start, end) tuples."""
    if raw is None:
        return []
    if isinstance(raw, re.Match):
        return [(raw.group(0), raw.start(), raw.end())]
    if isinstance(raw, str):
        return [(raw, 0, len(raw))] if raw else []
    if (
        isinstance(raw, tuple)
        and len(raw) == 3
        and isinstance(raw[0], str)
        and isinstance(raw[1], int)
        and isinstance(raw[2], int)
    ):
        return [raw] if raw[0] else []

    results: list[tuple[str, int, int]] = []
    for item in raw:
        results.extend(_normalize_matches(item))
    return results


def register_signal(
    language: str,
    weight: float,
    name: str | None = None,
    description: str = "",
) -> Callable[[SignalCallable], SignalCallable]:
    """Register a static signal evaluator for a target language."""
    normalized_language = language.strip().lower()

    def decorator(func: SignalCallable) -> SignalCallable:
        signal_name = name or func.__name__
        _SIGNAL_REGISTRY.append(
            SignalDefinition(
                name=signal_name,
                language=normalized_language,
                weight=float(weight),
                description=description or (func.__doc__ or "").strip(),
                evaluator=func,
            )
        )
        return func

    return decorator


def unregister_signal(name: str) -> bool:
    """Remove a registered signal by name (useful for isolated tests)."""
    for idx, signal in enumerate(_SIGNAL_REGISTRY):
        if signal.name == name:
            del _SIGNAL_REGISTRY[idx]
            return True
    return False


def get_registered_signals() -> tuple[SignalDefinition, ...]:
    """Return an immutable snapshot of all registered signals."""
    return tuple(_SIGNAL_REGISTRY)


def evaluate_signals(
    text: str,
    signals: Iterable[SignalDefinition] | None = None,
) -> list[SignalEvidence]:
    """Run registered signals against raw text and return SignalEvidence items."""
    active_signals = tuple(signals) if signals is not None else get_registered_signals()
    evidence: list[SignalEvidence] = []
    for signal in active_signals:
        matches = _normalize_matches(signal.evaluator(text))
        if not matches:
            continue
        snippet, start, end = matches[0]
        evidence.append(
            SignalEvidence(
                name=signal.name,
                language=signal.language,
                weight=signal.weight,
                matched_snippet=truncate_snippet(snippet),
                start=start,
                end=end,
            )
        )
    return evidence


def _first_match(pattern: re.Pattern[str], text: str) -> re.Match[str] | None:
    """Return the first regex match in text, if any."""
    return pattern.search(text)


# ---------------------------------------------------------------------------
# Built-in PowerShell signals
# ---------------------------------------------------------------------------

_PS_IEX_RE = re.compile(r"\b(?:Invoke-Expression|IEX)\b", re.IGNORECASE)
_PS_ENC_RE = re.compile(
    r"(?:^|[\s\"'])-(?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|"
    r"encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\b",
    re.IGNORECASE,
)
_PS_VAR_RE = re.compile(
    r"(?<![\w$])\$(?:env:|global:|script:|local:)?[A-Za-z_][A-Za-z0-9_]*"
)
_PS_PARAM_RE = re.compile(r"\bparam\s*\(", re.IGNORECASE)
_PS_CMDLET_STRICT_RE = re.compile(
    r"\b(?:Get|Set|New|Remove|Add|Clear|Copy|Move|Out|Write|Read|Invoke|Start|"
    r"Stop|Test|Select|Where|ForEach|Format|Export|Import|ConvertFrom|ConvertTo|"
    r"Join|Split|Resolve|Enable|Disable|Register|Unregister)-[A-Z][A-Za-z0-9]{2,}\b"
)
_PS_CMDLET_KNOWN_RE = re.compile(
    r"\b(?:Write-Host|Write-Output|Write-Error|Write-Warning|Get-Content|"
    r"Get-Process|Get-ChildItem|Get-Item|Get-Variable|New-Object|"
    r"Invoke-WebRequest|Invoke-RestMethod|Invoke-Command|Start-Process|"
    r"Start-Sleep|Out-String|Out-Null|ForEach-Object|Where-Object|"
    r"Select-Object|ConvertFrom-Json|ConvertTo-Json|Set-ExecutionPolicy|"
    r"Test-Path|Read-Host)\b",
    re.IGNORECASE,
)
_PS_SYSTEM_TYPE_RE = re.compile(
    r"\[(?:System\.[A-Za-z0-9_.]+|Convert|Text\.Encoding|IO\.[A-Za-z0-9_.]+|"
    r"Net\.[A-Za-z0-9_.]+|Diagnostics\.[A-Za-z0-9_.]+|"
    r"Runtime\.InteropServices\.[A-Za-z0-9_.]+|"
    r"Security\.Cryptography\.[A-Za-z0-9_.]+|"
    r"Management\.Automation\.[A-Za-z0-9_.]+)\]",
    re.IGNORECASE,
)
_PS_BACKTICK_RE = re.compile(
    r"(?:[A-Za-z]`[A-Za-z]|`[nrtab0'\"`$](?![A-Za-z0-9_]*`)|\s`(?=\r?\n))"
)
_PS_PIPELINE_RE = re.compile(
    r"\|\s*(?:ForEach-Object|Where-Object|Select-Object|Out-String|Out-Null|"
    r"Sort-Object|Format-[A-Za-z]+|Invoke-[A-Za-z]+|%|\?)\b|"
    r"\$[A-Za-z_][A-Za-z0-9_]*[^|\r\n]*\|",
    re.IGNORECASE,
)
_PS_HERE_STRING_RE = re.compile(r"@['\"]\r?\n[\s\S]*?\r?\n['\"]@")
_PS_SWITCHES_RE = re.compile(
    r"(?:^|\s)-(?:NoProfile|nop|WindowStyle|NonInteractive|ExecutionPolicy|"
    r"Bypass|Hidden|eq|ne|gt|lt|ge|le|match|replace|split|join)\b",
    re.IGNORECASE,
)


@register_signal(
    language="powershell",
    weight=4.0,
    description="PowerShell Invoke-Expression / IEX execution primitive",
)
def ps_invoke_expression(text: str) -> re.Match[str] | None:
    return _first_match(_PS_IEX_RE, text)


@register_signal(
    language="powershell",
    weight=5.0,
    description="PowerShell -EncodedCommand / -enc CLI parameter",
)
def ps_encoded_command(text: str) -> re.Match[str] | None:
    return _first_match(_PS_ENC_RE, text)


@register_signal(
    language="powershell",
    weight=2.0,
    description="PowerShell $variable or scope-qualified variable syntax",
)
def ps_variables(text: str) -> re.Match[str] | None:
    return _first_match(_PS_VAR_RE, text)


@register_signal(
    language="powershell",
    weight=3.0,
    description="PowerShell param(...) parameter block",
)
def ps_param_block(text: str) -> re.Match[str] | None:
    return _first_match(_PS_PARAM_RE, text)


@register_signal(
    language="powershell",
    weight=3.0,
    description="PowerShell Verb-Noun cmdlet pattern",
)
def ps_cmdlet_verb_noun(text: str) -> re.Match[str] | None:
    return _first_match(_PS_CMDLET_STRICT_RE, text) or _first_match(
        _PS_CMDLET_KNOWN_RE, text
    )


@register_signal(
    language="powershell",
    weight=4.0,
    description=".NET / System type accelerator bracket syntax",
)
def ps_system_type(text: str) -> re.Match[str] | None:
    return _first_match(_PS_SYSTEM_TYPE_RE, text)


@register_signal(
    language="powershell",
    weight=3.0,
    description="PowerShell backtick escape or token-splitting obfuscation",
)
def ps_backtick_escape(text: str) -> re.Match[str] | None:
    return _first_match(_PS_BACKTICK_RE, text)


@register_signal(
    language="powershell",
    weight=2.5,
    description="PowerShell object pipeline expression",
)
def ps_pipeline(text: str) -> re.Match[str] | None:
    return _first_match(_PS_PIPELINE_RE, text)


@register_signal(
    language="powershell",
    weight=3.0,
    description="PowerShell multi-line here-string (@'...'@ or @\"...\"@)",
)
def ps_here_string(text: str) -> re.Match[str] | None:
    return _first_match(_PS_HERE_STRING_RE, text)


@register_signal(
    language="powershell",
    weight=2.5,
    description="PowerShell CLI switches or comparison/string operators",
)
def ps_switches_and_operators(text: str) -> re.Match[str] | None:
    return _first_match(_PS_SWITCHES_RE, text)


# ---------------------------------------------------------------------------
# Built-in JavaScript signals
# ---------------------------------------------------------------------------

_JS_KEYWORDS_RE = re.compile(
    r"\b(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=|"
    r"\bfunction\s+[A-Za-z_$][\w$]*\s*\([^)]*\)\s*\{|"
    r"\bfunction\s*\([^)]*\)\s*\{|"
    r"=>"
)
_JS_EVAL_RE = re.compile(r"\beval\s*\(")
_JS_DOM_RE = re.compile(
    r"\b(?:document\.(?:write|writeln|createElement|getElementById|"
    r"querySelector|body|cookie|location)|"
    r"window\.(?:location|atob|btoa|eval|open|onload)|"
    r"navigator\.userAgent)\b"
)
_JS_FROM_CHAR_CODE_RE = re.compile(r"\bString\.fromCharCode\s*\(")
_JS_WSH_RE = re.compile(
    r"\b(?:ActiveXObject|WScript\.(?:Shell|CreateObject|Echo|Arguments|Sleep|Quit)|"
    r"Scripting\.FileSystemObject|MSXML2\.XMLHTTP)\b"
)
_JS_REQUIRE_RE = re.compile(r"\brequire\s*\(\s*['\"][^'\"]+['\"]\s*\)")
_JS_ATOB_BTOA_RE = re.compile(r"\b(?:atob|btoa)\s*\(")
_JS_CONSOLE_RE = re.compile(r"\bconsole\.(?:log|warn|error|info|debug)\s*\(")
_JS_OBF_IDENT_RE = re.compile(
    r"\b_0x[0-9a-fA-F]{3,}\b|\b(?:unescape|decodeURIComponent|decodeURI)\s*\("
)


@register_signal(
    language="javascript",
    weight=2.5,
    description="JavaScript variable declaration, function block, or arrow function",
)
def js_declarations_and_arrows(text: str) -> re.Match[str] | None:
    return _first_match(_JS_KEYWORDS_RE, text)


@register_signal(
    language="javascript",
    weight=3.5,
    description="JavaScript eval(...) invocation",
)
def js_eval(text: str) -> re.Match[str] | None:
    return _first_match(_JS_EVAL_RE, text)


@register_signal(
    language="javascript",
    weight=3.5,
    description="Browser DOM / window / navigator API usage",
)
def js_dom_globals(text: str) -> re.Match[str] | None:
    return _first_match(_JS_DOM_RE, text)


@register_signal(
    language="javascript",
    weight=4.5,
    description="JavaScript String.fromCharCode(...) character decoding",
)
def js_from_char_code(text: str) -> re.Match[str] | None:
    return _first_match(_JS_FROM_CHAR_CODE_RE, text)


@register_signal(
    language="javascript",
    weight=5.0,
    description="Windows Script Host / ActiveXObject COM automation",
)
def js_wsh_activex(text: str) -> re.Match[str] | None:
    return _first_match(_JS_WSH_RE, text)


@register_signal(
    language="javascript",
    weight=3.0,
    description="CommonJS require(...) module import",
)
def js_require(text: str) -> re.Match[str] | None:
    return _first_match(_JS_REQUIRE_RE, text)


@register_signal(
    language="javascript",
    weight=3.5,
    description="JavaScript Base64 atob/btoa helper",
)
def js_atob_btoa(text: str) -> re.Match[str] | None:
    return _first_match(_JS_ATOB_BTOA_RE, text)


@register_signal(
    language="javascript",
    weight=2.5,
    description="JavaScript console logging call",
)
def js_console(text: str) -> re.Match[str] | None:
    return _first_match(_JS_CONSOLE_RE, text)


@register_signal(
    language="javascript",
    weight=3.5,
    description="JavaScript _0x hex obfuscator identifiers or URI unescaping",
)
def js_obfuscated_identifiers(text: str) -> re.Match[str] | None:
    return _first_match(_JS_OBF_IDENT_RE, text)
