"""Offline indicator extraction, validation, categorization, and defanging.

Zero network lookups or DNS requests are ever performed.
"""

from __future__ import annotations

import ipaddress
import re

from descrypt.analysis.models import Indicator

_RESERVED_DOMAINS: tuple[str, ...] = ("example.com", "example.org", "example.net")
_RESERVED_IPV4_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
)
_RESERVED_IPV6_NETS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("2001:db8::/32"),
)

_URL_RE = re.compile(
    r"\bhttps?://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[^\s\"'<>`\)\]]*)?",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,10}\b")
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_RE = re.compile(r"(?<![A-Za-z0-9:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![A-Za-z0-9:])")
_DOMAIN_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:com|org|net|edu|gov|io|co|info|biz|me|xyz|top|ru|cn|uk|de|fr|local|internal)\b",
    re.IGNORECASE,
)
_WIN_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\|%[A-Za-z_]+%\\)(?:[^\\/:*?\"<>|\r\n\s]+\\)*[^\\/:*?\"<>|\r\n\s]*"
)
_UNIX_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9:/])/(?:tmp|etc|var|home|usr|opt|bin|root|dev)/[A-Za-z0-9._/-]+"
)
_REG_KEY_RE = re.compile(
    r"\b(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|"
    r"HKEY_CLASSES_ROOT|HKEY_USERS)\\[A-Za-z0-9_\\ .-]+",
    re.IGNORECASE,
)
_B64_LEFTOVER_RE = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])"
)
_VERSION_CTX_RE = re.compile(
    r"(?:version|ver|release|build|sdk|api|v)\s*[:=]?\s*$",
    re.IGNORECASE,
)


def _snippet(text: str, start: int, end: int, radius: int = 24) -> str:
    lo = max(0, start - radius)
    hi = min(len(text), end + radius)
    return " ".join(text[lo:hi].strip().split())


def defang_value(ind_type: str, value: str) -> str:
    """Defang URLs, domains, IPs, and emails so they cannot be clicked accidentally."""
    if ind_type == "url":
        defanged = re.sub(r"^https://", "hxxps://", value, flags=re.IGNORECASE)
        defanged = re.sub(r"^http://", "hxxp://", defanged, flags=re.IGNORECASE)
        # Defang dots in host portion while keeping path readable
        scheme_end = defanged.find("://")
        if scheme_end != -1:
            rest = defanged[scheme_end + 3 :]
            slash = rest.find("/")
            host_part = rest if slash == -1 else rest[:slash]
            tail = "" if slash == -1 else rest[slash:]
            return defanged[: scheme_end + 3] + host_part.replace(".", "[.]") + tail
        return defanged.replace(".", "[.]")
    if ind_type in {"ipv4", "domain"}:
        return value.replace(".", "[.]")
    if ind_type == "ipv6":
        return value.replace(":", "[:]")
    if ind_type == "email":
        return value.replace("@", "[@]").replace(".", "[.]")
    return value


def _is_reserved_domain(host: str) -> bool:
    lowered = host.lower().rstrip(".")
    return any(
        lowered == dom or lowered.endswith("." + dom) for dom in _RESERVED_DOMAINS
    )


def _categorize_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if any(ip_obj in net for net in _RESERVED_IPV4_NETS):
            return "reserved_or_documentation"
        return "public"
    if any(ip_obj in net for net in _RESERVED_IPV6_NETS):
        return "reserved_or_documentation"
    return "public"


def _categorize_url(url: str) -> tuple[str, str] | None:
    """Validate URL syntax offline and return (normalized_url, category) or None."""
    cleaned = url.rstrip(".,;:'\")}]")
    match = re.match(r"^(https?)://([^/:?#]+)(:\d{1,5})?([/?#].*)?$", cleaned, re.IGNORECASE)
    if not match:
        return None
    host = match.group(2)
    port_str = match.group(3)
    if port_str and not (1 <= int(port_str[1:]) <= 65535):
        return None
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
        return cleaned, _categorize_ip(ip_obj)
    except ValueError:
        pass
    if "." not in host or host.startswith(".") or host.endswith("."):
        return None
    category = "reserved_or_documentation" if _is_reserved_domain(host) else "public"
    return cleaned, category


def _is_plausible_b64_blob(token: str) -> bool:
    if len(token) < 32:
        return False
    has_digit = any("0" <= c <= "9" for c in token)
    has_upper = any("A" <= c <= "Z" for c in token)
    has_lower = any("a" <= c <= "z" for c in token)
    has_punct = ("+" in token) or ("/" in token) or token.endswith("=")
    return has_punct or (has_digit and has_upper and has_lower)


def extract_indicators_from_layers(
    layer_texts: list[tuple[int, str]],
) -> list[Indicator]:
    """Extract, validate, categorize, and defang indicators across all layers.

    Deduplicates by (type, lowercase value), preserving the earliest source_layer.
    """
    seen: dict[tuple[str, str], Indicator] = {}

    def _record(
        ind_type: str,
        value: str,
        layer_idx: int,
        snippet: str,
        category: str,
    ) -> None:
        key = (ind_type, value.lower())
        if key in seen:
            return
        seen[key] = Indicator(
            type=ind_type,
            value=value,
            defanged=defang_value(ind_type, value),
            source_layer=layer_idx,
            snippet=snippet,
            category=category,
        )

    for layer_idx, text in sorted(layer_texts, key=lambda pair: pair[0]):
        if not text:
            continue

        # 1. URLs
        for m in _URL_RE.finditer(text):
            validated = _categorize_url(m.group(0))
            if validated is None:
                continue
            cleaned_url, category = validated
            _record("url", cleaned_url, layer_idx, _snippet(text, m.start(), m.end()), category)

        # 2. Emails
        for m in _EMAIL_RE.finditer(text):
            email_val = m.group(0)
            domain_part = email_val.split("@", 1)[1]
            cat = (
                "reserved_or_documentation"
                if _is_reserved_domain(domain_part)
                else "public"
            )
            _record("email", email_val, layer_idx, _snippet(text, m.start(), m.end()), cat)

        # 3. IPv4 (validate via ipaddress and reject version-string contexts)
        for m in _IPV4_RE.finditer(text):
            raw_ip = m.group(0)
            prefix = text[max(0, m.start() - 16) : m.start()]
            if _VERSION_CTX_RE.search(prefix):
                continue
            try:
                ip_obj = ipaddress.IPv4Address(raw_ip)
            except ValueError:
                continue
            _record(
                "ipv4",
                raw_ip,
                layer_idx,
                _snippet(text, m.start(), m.end()),
                _categorize_ip(ip_obj),
            )

        # 4. IPv6 (validate strictly via ipaddress)
        for m in _IPV6_RE.finditer(text):
            raw_ip6 = m.group(0)
            if "::" == raw_ip6 or raw_ip6.count(":") < 2:
                continue
            try:
                ip6_obj = ipaddress.IPv6Address(raw_ip6)
            except ValueError:
                continue
            _record(
                "ipv6",
                str(ip6_obj),
                layer_idx,
                _snippet(text, m.start(), m.end()),
                _categorize_ip(ip6_obj),
            )

        # 5. Domains
        for m in _DOMAIN_RE.finditer(text):
            dom = m.group(0).lower()
            # Skip if already part of an email address directly preceding
            if m.start() > 0 and text[m.start() - 1] == "@":
                continue
            cat = "reserved_or_documentation" if _is_reserved_domain(dom) else "public"
            _record("domain", dom, layer_idx, _snippet(text, m.start(), m.end()), cat)

        # 6. Registry keys
        for m in _REG_KEY_RE.finditer(text):
            _record(
                "registry_key",
                m.group(0).rstrip(".,;'\")"),
                layer_idx,
                _snippet(text, m.start(), m.end()),
                "public",
            )

        # 7. Windows and Unix file paths
        for m in _WIN_PATH_RE.finditer(text):
            _record(
                "file_path",
                m.group(0).rstrip(".,;'\")"),
                layer_idx,
                _snippet(text, m.start(), m.end()),
                "public",
            )
        for m in _UNIX_PATH_RE.finditer(text):
            # Skip URL paths like http://example.com/home/page
            prefix = text[max(0, m.start() - 20) : m.start()]
            if "://" in prefix:
                continue
            _record(
                "file_path",
                m.group(0).rstrip(".,;'\")"),
                layer_idx,
                _snippet(text, m.start(), m.end()),
                "public",
            )

        # 8. Leftover Base64 blobs
        for m in _B64_LEFTOVER_RE.finditer(text):
            tok = m.group(0)
            if _is_plausible_b64_blob(tok):
                _record(
                    "base64_blob",
                    tok,
                    layer_idx,
                    _snippet(text, m.start(), m.end()),
                    "public",
                )

    return list(seen.values())
