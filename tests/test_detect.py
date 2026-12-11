"""Tests for DeScrypt static language detection and obfuscation fingerprinting."""

from __future__ import annotations

import base64

import pytest

from descrypt.detect import detect_language
from descrypt.fingerprint import compute_fingerprint
from descrypt.signals import register_signal, unregister_signal

# ---------------------------------------------------------------------------
# Harmless test snippets (print text or reference example.com only)
# ---------------------------------------------------------------------------

CLEAN_JS_BROWSER = """
const targetUrl = "https://example.com/status";
function showGreeting(name) {
    const el = document.getElementById("greeting");
    console.log("Hello", name, targetUrl);
    return el;
}
"""

CLEAN_JS_NODE = """
const path = require("path");
const formatBanner = (site) => {
    let label = "Visiting " + site;
    console.log(label);
    return path.basename(site);
};
formatBanner("https://example.com/docs");
"""

CLEAN_JS_WINDOW = """
let endpoint = "https://example.com/api";
function logUserAgent() {
    const ua = navigator.userAgent;
    console.info("Endpoint:", endpoint, ua);
}
"""

CLEAN_PS_BASIC = """
param(
    [string]$Site = "https://example.com"
)
$message = "Checking connectivity for $Site"
Write-Output $message
"""

CLEAN_PS_PIPELINE = """
$hosts = @("example.com", "www.example.com")
$hosts | ForEach-Object {
    Write-Host "Resolved host: $_"
}
Get-Date | Select-Object Year, Month, Day
"""

CLEAN_PS_SYSTEM_TYPE = """
$uri = [System.Uri]::new("https://example.com/health")
if ($uri.Host -eq "example.com") {
    Write-Output "Verified host: $($uri.Host)"
}
"""

OBFUSCATED_JS_ESCAPES = """
var _0x4c1e = "\\x48\\x65\\x6c\\x6c\\x6f\\x20\\x66\\x72\\x6f\\x6d\\x20\\x65\\x78\\x61\\x6d\\x70\\x6c\\x65\\x2e\\x63\\x6f\\x6d";
var _0x9a2b = String.fromCharCode(72, 101, 108, 108, 111, 32, 87, 111, 114, 108, 100);
var _0x7f11 = atob("aHR0cHM6Ly9leGFtcGxlLmNvbS9oZWxsby13b3JsZC1zdGF0aWMtZGVtby1wYXlsb2Fk");
eval("console.log(_0x4c1e, _0x9a2b, _0x7f11)");
"""

OBFUSCATED_JS_UNICODE = """
const _0x12af = unescape("%68%74%74%70%73%3a%2f%2f%65%78%61%6d%70%6c%65%2e%63%6f%6d%2f%70%69%6e%67");
const _0x88bc = "\\u0048\\u0065\\u006c\\u006c\\u006f\\u0020\\u0057\\u006f\\u0072\\u006c\\u0064\\u0021\\u0020\\u0054\\u0065\\u0073\\u0074";
console.log(decodeURIComponent(_0x12af), _0x88bc);
"""

_HARMLESS_PS_PAYLOAD = base64.b64encode(
    "Write-Host 'Hello from example.com static demo'".encode("utf-16le")
).decode("ascii")

OBFUSCATED_PS_BASE64 = (
    f'powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand "{_HARMLESS_PS_PAYLOAD}"'
)

OBFUSCATED_PS_BACKTICKS = """
$b64 = "SGVsbG8gZnJvbSBleGFtcGxlLmNvbSAtIGhhcm1sZXNzIHN0YXRpYyBkZW1vIHN0cmluZw=="
$raw = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($b64))
I`E`X ("Wr`ite-Out`put `"$raw`n`"")
"""

MIXED_JS_OUTER_PS_INNER = (
    'const shell = new ActiveXObject("WScript.Shell");\n'
    f'const cmd = "powershell -NoProfile -EncodedCommand {_HARMLESS_PS_PAYLOAD}";\n'
    'console.log("Prepared static command:", cmd);\n'
)

MIXED_PS_OUTER_JS_INNER = """
$site = "https://example.com"
$jsSnippet = @'
const banner = "Static demo from example.com";
const render = (msg) => console.log(msg);
render(banner);
'@
Write-Output "Embedded JS length: $($jsSnippet.Length) for $site"
"""

PLAIN_ENGLISH_TEXT = """
The morning meeting covered the quarterly budget of $100 for office supplies
and planned a team get-together on Friday afternoon. Please review the
set-up instructions on example.com before the workshop begins.
"""

PLAIN_ENGLISH_SHORT = "Hello world, this is a simple note about reading a book."


@pytest.mark.parametrize(
    ("snippet", "expected_label"),
    [
        (CLEAN_JS_BROWSER, "javascript"),
        (CLEAN_JS_NODE, "javascript"),
        (CLEAN_JS_WINDOW, "javascript"),
        (CLEAN_PS_BASIC, "powershell"),
        (CLEAN_PS_PIPELINE, "powershell"),
        (CLEAN_PS_SYSTEM_TYPE, "powershell"),
        (OBFUSCATED_JS_ESCAPES, "javascript"),
        (OBFUSCATED_JS_UNICODE, "javascript"),
        (OBFUSCATED_PS_BASE64, "powershell"),
        (OBFUSCATED_PS_BACKTICKS, "powershell"),
        (MIXED_JS_OUTER_PS_INNER, "mixed"),
        (MIXED_PS_OUTER_JS_INNER, "mixed"),
        ("", "unknown"),
        ("   \n\t  ", "unknown"),
        (PLAIN_ENGLISH_TEXT, "unknown"),
        (PLAIN_ENGLISH_SHORT, "unknown"),
    ],
)
def test_detect_language_labels_and_evidence(snippet: str, expected_label: str) -> None:
    result = detect_language(snippet)
    assert result.label == expected_label
    assert 0 <= result.confidence <= 100

    if expected_label == "unknown":
        if not snippet.strip():
            assert result.evidence == []
            assert result.confidence == 0
    else:
        assert len(result.evidence) > 0
        for ev in result.evidence:
            assert ev.name
            assert ev.matched_snippet
            assert ev.weight > 0


def test_mixed_language_layer_direction() -> None:
    js_outer = detect_language(MIXED_JS_OUTER_PS_INNER)
    assert js_outer.label == "mixed"
    assert js_outer.mixed_layers is not None
    assert js_outer.mixed_layers.outer_language == "javascript"
    assert js_outer.mixed_layers.embedded_language == "powershell"

    ps_outer = detect_language(MIXED_PS_OUTER_JS_INNER)
    assert ps_outer.label == "mixed"
    assert ps_outer.mixed_layers is not None
    assert ps_outer.mixed_layers.outer_language == "powershell"
    assert ps_outer.mixed_layers.embedded_language == "javascript"


def test_fingerprint_scores_higher_for_obfuscated_than_clean() -> None:
    clean_js_fp = compute_fingerprint(CLEAN_JS_BROWSER)
    obf_js_escapes_fp = compute_fingerprint(OBFUSCATED_JS_ESCAPES)
    obf_js_unicode_fp = compute_fingerprint(OBFUSCATED_JS_UNICODE)

    assert obf_js_escapes_fp.obfuscation_likelihood > clean_js_fp.obfuscation_likelihood
    assert obf_js_unicode_fp.obfuscation_likelihood > clean_js_fp.obfuscation_likelihood
    assert obf_js_escapes_fp.escape_sequence_count >= 10
    assert obf_js_escapes_fp.base64_blob_count >= 1

    clean_ps_fp = compute_fingerprint(CLEAN_PS_BASIC)
    obf_ps_b64_fp = compute_fingerprint(OBFUSCATED_PS_BASE64)
    obf_ps_bt_fp = compute_fingerprint(OBFUSCATED_PS_BACKTICKS)

    assert obf_ps_b64_fp.obfuscation_likelihood > clean_ps_fp.obfuscation_likelihood
    assert obf_ps_bt_fp.obfuscation_likelihood > clean_ps_fp.obfuscation_likelihood
    assert obf_ps_b64_fp.base64_blob_count >= 1
    assert obf_ps_b64_fp.longest_string_length >= len(_HARMLESS_PS_PAYLOAD)


def test_fingerprint_empty_and_metrics_bounds() -> None:
    empty_fp = compute_fingerprint("")
    assert empty_fp.obfuscation_likelihood == 0
    assert empty_fp.entropy == 0.0
    assert empty_fp.avg_line_length == 0.0
    assert "Empty" in empty_fp.explanation

    clean_fp = compute_fingerprint(CLEAN_JS_NODE)
    assert 0 <= clean_fp.obfuscation_likelihood <= 100
    assert clean_fp.entropy > 0.0
    assert 0.0 <= clean_fp.non_alnum_ratio <= 1.0
    assert clean_fp.avg_line_length > 0.0
    assert clean_fp.explanation


def test_pluggable_signal_registration_without_modifying_detect() -> None:
    signal_name = "test_custom_js_marker"

    @register_signal(language="javascript", weight=6.0, name=signal_name)
    def _custom_marker(text: str):
        marker = "CUSTOM_JS_STATIC_TOKEN"
        idx = text.find(marker)
        if idx == -1:
            return None
        return (marker, idx, idx + len(marker))

    try:
        result = detect_language("CUSTOM_JS_STATIC_TOKEN example.com")
        assert result.label == "javascript"
        assert any(ev.name == signal_name for ev in result.evidence)
    finally:
        assert unregister_signal(signal_name) is True
