"""Harmless base payloads, clean benign scripts, and benign decoys for Milestone 2.

All templates strictly log/compute harmless text and use only placeholder domains
(example.com, example.org) and RFC 5737 documentation IPs (192.0.2.x, 198.51.100.x).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class BasePayload:
    """Metadata and source text for a harmless base script template."""

    id: str
    language: str
    code: str
    planted_indicators: tuple[str, ...]


# ---------------------------------------------------------------------------
# 12 Harmless JavaScript Base Payloads
# ---------------------------------------------------------------------------

_JS_BASE_PAYLOADS: tuple[BasePayload, ...] = (
    BasePayload(
        id="js_payload_01",
        language="javascript",
        code=(
            'const updateUrl = "http://example.com/update";\n'
            'console.log("Checking update feed:", updateUrl);'
        ),
        planted_indicators=("http://example.com/update", "example.com", "update"),
    ),
    BasePayload(
        id="js_payload_02",
        language="javascript",
        code=(
            'function formatEndpoint(host, port) {\n'
            '    return "https://" + host + ":" + port + "/health";\n'
            '}\n'
            'console.log(formatEndpoint("example.org", 8443));'
        ),
        planted_indicators=("example.org", "health"),
    ),
    BasePayload(
        id="js_payload_03",
        language="javascript",
        code=(
            'const nodes = ["192.0.2.10", "192.0.2.20", "192.0.2.30"];\n'
            'for (let i = 0; i < nodes.length; i++) {\n'
            '    console.log("Telemetry node:", nodes[i]);\n'
            '}'
        ),
        planted_indicators=("192.0.2.10", "192.0.2.20", "192.0.2.30", "Telemetry"),
    ),
    BasePayload(
        id="js_payload_04",
        language="javascript",
        code=(
            'const mirror = "https://example.com/static/manifest.json";\n'
            'const fallbackIp = "198.51.100.42";\n'
            'console.info("Manifest:", mirror, "Fallback:", fallbackIp);'
        ),
        planted_indicators=(
            "https://example.com/static/manifest.json",
            "example.com",
            "198.51.100.42",
        ),
    ),
    BasePayload(
        id="js_payload_05",
        language="javascript",
        code=(
            'function normalizeTag(raw) {\n'
            '    return raw.trim().toLowerCase().replace(" ", "-");\n'
            '}\n'
            'console.log(normalizeTag("Release Demo Build"));'
        ),
        planted_indicators=("Release Demo Build",),
    ),
    BasePayload(
        id="js_payload_06",
        language="javascript",
        code=(
            'const config = { host: "example.org", relay: "198.51.100.15", retries: 3 };\n'
            'console.log("Config loaded for", config.host, config.relay);'
        ),
        planted_indicators=("example.org", "198.51.100.15"),
    ),
    BasePayload(
        id="js_payload_07",
        language="javascript",
        code=(
            'const parts = ["http://", "example.com", "/status", "?mode=dryrun"];\n'
            'const fullUrl = parts.join("");\n'
            'console.log("Dry-run URL:", fullUrl);'
        ),
        planted_indicators=("http://example.com/status?mode=dryrun", "example.com", "dryrun"),
    ),
    BasePayload(
        id="js_payload_08",
        language="javascript",
        code=(
            'const buildReport = (items) => {\n'
            '    return items.map((item, idx) => `${idx + 1}: ${item}`).join(" | ");\n'
            '};\n'
            'console.log(buildReport(["alpha", "beta", "192.0.2.55"]));'
        ),
        planted_indicators=("192.0.2.55", "alpha", "beta"),
    ),
    BasePayload(
        id="js_payload_09",
        language="javascript",
        code=(
            'let total = 0;\n'
            'for (const value of [12, 24, 36]) {\n'
            '    total += value;\n'
            '}\n'
            'console.log("Checksum sum for example.com:", total);'
        ),
        planted_indicators=("example.com", "Checksum"),
    ),
    BasePayload(
        id="js_payload_10",
        language="javascript",
        code=(
            'const notice = "Archive mirror at https://example.org/releases/v1.txt";\n'
            'const words = notice.split(" ");\n'
            'console.log("Word count:", words.length, words[words.length - 1]);'
        ),
        planted_indicators=("https://example.org/releases/v1.txt", "example.org"),
    ),
    BasePayload(
        id="js_payload_11",
        language="javascript",
        code=(
            'function greetService(region) {\n'
            '    const server = "198.51.100.88";\n'
            '    console.log("Region", region, "mapped to", server);\n'
            '}\n'
            'greetService("eu-demo");'
        ),
        planted_indicators=("198.51.100.88", "eu-demo"),
    ),
    BasePayload(
        id="js_payload_12",
        language="javascript",
        code=(
            'const banner = "DeScrypt static test payload for http://example.com/ping";\n'
            'console.log(banner.toUpperCase());'
        ),
        planted_indicators=("http://example.com/ping", "example.com", "DeScrypt"),
    ),
)


# ---------------------------------------------------------------------------
# 12 Harmless PowerShell Base Payloads
# ---------------------------------------------------------------------------

_PS_BASE_PAYLOADS: tuple[BasePayload, ...] = (
    BasePayload(
        id="ps_payload_01",
        language="powershell",
        code=(
            '$updateUri = "http://example.com/update"\n'
            'Write-Host "Planned update endpoint: $updateUri"'
        ),
        planted_indicators=("http://example.com/update", "example.com", "update"),
    ),
    BasePayload(
        id="ps_payload_02",
        language="powershell",
        code=(
            'function Get-DemoBanner {\n'
            '    param([string]$HostName = "example.org")\n'
            '    return "Banner for $HostName on 192.0.2.14"\n'
            '}\n'
            'Write-Output (Get-DemoBanner)'
        ),
        planted_indicators=("example.org", "192.0.2.14"),
    ),
    BasePayload(
        id="ps_payload_03",
        language="powershell",
        code=(
            '$targets = @("192.0.2.11", "198.51.100.22")\n'
            'foreach ($ip in $targets) {\n'
            '    Write-Host "Simulated audit target: $ip"\n'
            '}'
        ),
        planted_indicators=("192.0.2.11", "198.51.100.22"),
    ),
    BasePayload(
        id="ps_payload_04",
        language="powershell",
        code=(
            '$serviceUrl = "https://example.org/status/check"\n'
            '$label = $serviceUrl.Replace("https://", "")\n'
            'Write-Output "Normalized target: $label"'
        ),
        planted_indicators=("https://example.org/status/check", "example.org"),
    ),
    BasePayload(
        id="ps_payload_05",
        language="powershell",
        code=(
            '$ports = 80, 443, 8080\n'
            '$summary = ($ports | ForEach-Object { "port:$_" }) -join ", "\n'
            'Write-Host "Configured ports for example.com -> $summary"'
        ),
        planted_indicators=("example.com", "port:443"),
    ),
    BasePayload(
        id="ps_payload_06",
        language="powershell",
        code=(
            'function Format-RelayNote {\n'
            '    param([string]$Address = "198.51.100.77")\n'
            '    Write-Output "Static relay address: $Address"\n'
            '}\n'
            'Format-RelayNote'
        ),
        planted_indicators=("198.51.100.77",),
    ),
    BasePayload(
        id="ps_payload_07",
        language="powershell",
        code=(
            '$segments = @("http://", "example.com", "/changelog")\n'
            '$joined = $segments -join ""\n'
            'Write-Host "Changelog location: $joined"'
        ),
        planted_indicators=("http://example.com/changelog", "example.com"),
    ),
    BasePayload(
        id="ps_payload_08",
        language="powershell",
        code=(
            '$metrics = @{ Site = "example.org"; Gateway = "192.0.2.99"; Mode = "Static" }\n'
            'Write-Output ("Site={0} Gateway={1}" -f $metrics.Site, $metrics.Gateway)'
        ),
        planted_indicators=("example.org", "192.0.2.99"),
    ),
    BasePayload(
        id="ps_payload_09",
        language="powershell",
        code=(
            '$count = 0\n'
            '1..4 | ForEach-Object { $count += $_ }\n'
            'Write-Host "Static tally for 198.51.100.5 is $count"'
        ),
        planted_indicators=("198.51.100.5",),
    ),
    BasePayload(
        id="ps_payload_10",
        language="powershell",
        code=(
            '$rawNote = "  Hello from example.com inventory  "\n'
            '$cleaned = $rawNote.Trim().ToLower()\n'
            'Write-Output $cleaned'
        ),
        planted_indicators=("example.com", "inventory"),
    ),
    BasePayload(
        id="ps_payload_11",
        language="powershell",
        code=(
            '$primary = "192.0.2.44"\n'
            '$secondary = "https://example.org/backup"\n'
            'Write-Host "Primary=$primary Secondary=$secondary"'
        ),
        planted_indicators=("192.0.2.44", "https://example.org/backup", "example.org"),
    ),
    BasePayload(
        id="ps_payload_12",
        language="powershell",
        code=(
            'param([string]$EnvName = "staging")\n'
            '$endpoint = "http://example.com/health/$EnvName"\n'
            'Write-Output "Dry-run endpoint: $endpoint"'
        ),
        planted_indicators=("example.com", "staging"),
    ),
)

MALICIOUS_LIKE_BASE_PAYLOADS: tuple[BasePayload, ...] = (
    _JS_BASE_PAYLOADS + _PS_BASE_PAYLOADS
)


# ---------------------------------------------------------------------------
# Clean Benign Scripts (12 templates: 6 JS, 6 PS)
# ---------------------------------------------------------------------------

BENIGN_PAYLOADS: tuple[BasePayload, ...] = (
    BasePayload(
        id="benign_js_01",
        language="javascript",
        code=(
            'function addNumbers(a, b) {\n'
            '    return a + b;\n'
            '}\n'
            'console.log("Sum:", addNumbers(4, 9));'
        ),
        planted_indicators=(),
    ),
    BasePayload(
        id="benign_js_02",
        language="javascript",
        code=(
            'const fruits = ["apple", "banana", "pear"];\n'
            'fruits.forEach((fruit) => {\n'
            '    console.log("Item:", fruit);\n'
            '});'
        ),
        planted_indicators=(),
    ),
    BasePayload(
        id="benign_js_03",
        language="javascript",
        code=(
            'const docsUrl = "https://example.com/docs";\n'
            'function printHelp() {\n'
            '    console.info("Documentation available at", docsUrl);\n'
            '}\n'
            'printHelp();'
        ),
        planted_indicators=("https://example.com/docs", "example.com"),
    ),
    BasePayload(
        id="benign_js_04",
        language="javascript",
        code=(
            'class Counter {\n'
            '    constructor(start = 0) { this.value = start; }\n'
            '    increment() { this.value += 1; return this.value; }\n'
            '}\n'
            'const c = new Counter(10);\n'
            'console.log(c.increment());'
        ),
        planted_indicators=(),
    ),
    BasePayload(
        id="benign_js_05",
        language="javascript",
        code=(
            'const temperaturesC = [18, 21, 25];\n'
            'const temperaturesF = temperaturesC.map((t) => (t * 9) / 5 + 32);\n'
            'console.log("Fahrenheit:", temperaturesF.join(", "));'
        ),
        planted_indicators=(),
    ),
    BasePayload(
        id="benign_js_06",
        language="javascript",
        code=(
            'const profile = { name: "Demo User", org: "example.org" };\n'
            'console.log(`User ${profile.name} (${profile.org})`);'
        ),
        planted_indicators=("example.org",),
    ),
    BasePayload(
        id="benign_ps_01",
        language="powershell",
        code=(
            'param([string]$Greeting = "Hello")\n'
            '$names = @("Ada", "Grace", "Alan")\n'
            'foreach ($n in $names) {\n'
            '    Write-Output "$Greeting, $n!"\n'
            '}'
        ),
        planted_indicators=(),
    ),
    BasePayload(
        id="benign_ps_02",
        language="powershell",
        code=(
            'function Get-Square {\n'
            '    param([int]$Number)\n'
            '    return $Number * $Number\n'
            '}\n'
            'Write-Host ("5 squared is " + (Get-Square -Number 5))'
        ),
        planted_indicators=(),
    ),
    BasePayload(
        id="benign_ps_03",
        language="powershell",
        code=(
            '$helpSite = "https://example.org/guide"\n'
            'Write-Host "Read the formatting guide at $helpSite"'
        ),
        planted_indicators=("https://example.org/guide", "example.org"),
    ),
    BasePayload(
        id="benign_ps_04",
        language="powershell",
        code=(
            '$scores = @(78, 85, 92, 88)\n'
            '$stats = $scores | Measure-Object -Average -Maximum\n'
            'Write-Output "Average: $($stats.Average), Max: $($stats.Maximum)"'
        ),
        planted_indicators=(),
    ),
    BasePayload(
        id="benign_ps_05",
        language="powershell",
        code=(
            '$today = Get-Date -Format "yyyy-MM-dd"\n'
            'Write-Output "Report generated on $today"'
        ),
        planted_indicators=(),
    ),
    BasePayload(
        id="benign_ps_06",
        language="powershell",
        code=(
            '$settings = [ordered]@{ Theme = "SkyBlue"; Region = "192.0.2.1" }\n'
            '$settings.GetEnumerator() | ForEach-Object {\n'
            '    Write-Output "$($_.Key): $($_.Value)"\n'
            '}'
        ),
        planted_indicators=("192.0.2.1",),
    ),
)


# ---------------------------------------------------------------------------
# Benign-but-Encoded Decoys (8 templates: 4 JS, 4 PS)
# Legitimate Base64 config blobs, minified helpers, or hex constants
# ---------------------------------------------------------------------------

BENIGN_DECOYS: tuple[BasePayload, ...] = (
    BasePayload(
        id="decoy_js_01",
        language="javascript",
        code=(
            '// Legitimate base64-encoded JSON theme configuration\n'
            'const defaultThemeB64 = "eyJ0aGVtZSI6InNreS1ibHVlIiwic2l0ZSI6ImV4YW1wbGUuY29tIiwicmVmcmVzaFNlYyI6MzB9";\n'
            'const parsed = JSON.parse(atob(defaultThemeB64));\n'
            'console.log("Loaded theme:", parsed.theme);'
        ),
        planted_indicators=("example.com",),
    ),
    BasePayload(
        id="decoy_js_02",
        language="javascript",
        code=(
            '// Minified utility bundle snippet (legitimate)\n'
            'const fmt=(n,p=2)=>Number(n).toFixed(p),clamp=(v,a,b)=>Math.min(b,Math.max(a,v)),sum=(arr)=>arr.reduce((x,y)=>x+y,0);'
            'console.log(fmt(clamp(sum([1.2,3.4,5.6]),0,10)));'
        ),
        planted_indicators=(),
    ),
    BasePayload(
        id="decoy_js_03",
        language="javascript",
        code=(
            '// Static banner text embedded as Base64 data URI\n'
            'const bannerDataUri = "data:text/plain;base64,RGVTY3J5cHQgU3RhdGljIERlbW8gLSBleGFtcGxlLmNvbQ==";\n'
            'console.log("Banner URI length:", bannerDataUri.length);'
        ),
        planted_indicators=("example.com",),
    ),
    BasePayload(
        id="decoy_js_04",
        language="javascript",
        code=(
            '// Legitimate SHA-256 hex digest lookup table for static asset verification\n'
            'const assetChecksums = {\n'
            '    "app.css": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",\n'
            '    "logo.svg": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"\n'
            '};\n'
            'console.log("Verified asset keys:", Object.keys(assetChecksums).join(", "));'
        ),
        planted_indicators=(),
    ),
    BasePayload(
        id="decoy_ps_01",
        language="powershell",
        code=(
            '# Legitimate Base64 JSON telemetry defaults\n'
            '$configJsonB64 = "eyJzZXJ2ZXIiOiJleGFtcGxlLm9yZyIsIm5vZGUiOiIxOTIuMC4yLjIiLCJlbmFibGVkIjp0cnVlfQ=="\n'
            '$jsonText = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($configJsonB64))\n'
            '$cfg = $jsonText | ConvertFrom-Json\n'
            'Write-Output "Server: $($cfg.server)"'
        ),
        planted_indicators=("example.org", "192.0.2.2"),
    ),
    BasePayload(
        id="decoy_ps_02",
        language="powershell",
        code=(
            '# Compact one-liner pipeline for formatting disk/memory label constants\n'
            '$rows=@("alpha:10","beta:20","gamma:30","delta:40");'
            '$out=($rows|ForEach-Object{$p=$_.Split(":");"$($p[0].ToUpper())=$($p[1])"}) -join ";";'
            'Write-Host $out'
        ),
        planted_indicators=(),
    ),
    BasePayload(
        id="decoy_ps_03",
        language="powershell",
        code=(
            '# Embedded Base64 sample certificate public metadata blob\n'
            '$certMetaB64 = "Q2VydGlmaWNhdGUtU2VyaWFsOkRFU0NSWVBULURFTU8tMjAyNi1leGFtcGxlLmNvbQ=="\n'
            'Write-Host "Metadata blob bytes:" ([System.Convert]::FromBase64String($certMetaB64).Length)'
        ),
        planted_indicators=("example.com",),
    ),
    BasePayload(
        id="decoy_ps_04",
        language="powershell",
        code=(
            '# Static hex color palette and expected hash constants\n'
            '$palette = @{ Sky = "38BDF8"; Ice = "F0F9FF"; Deep = "0C4A6E" }\n'
            '$expectedDigest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"\n'
            'Write-Output "Palette primary=$($palette.Sky) digest=$expectedDigest"'
        ),
        planted_indicators=(),
    ),
)
