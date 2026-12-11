"""Unit tests for Milestone 5 offline indicator extraction, validation, and defanging."""

from __future__ import annotations

from descrypt.analysis.indicators import defang_value, extract_indicators_from_layers


def test_indicator_extraction_validation_defanging_and_categories() -> None:
    layers = [
        (
            0,
            'const url = "http://example.com/update";\n'
            'const ip1 = "192.0.2.15";\n'
            'const ip2 = "198.51.100.77";\n'
            'const pub = "93.184.216.34";\n'
            'const ver = "version 1.2.3.4 and v5.6.7.8";\n'
            'const badIp = "999.999.1.1";\n'
            'const mail = "admin@example.org";\n'
            'const path = "C:\\\\Users\\\\Demo\\\\AppData\\\\Local\\\\temp.txt";\n'
            'const reg = "HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\Demo";\n',
        ),
        (
            1,
            'Write-Output "http://example.com/update"\n'
            'Write-Output "2001:db8::1"\n'
            'Write-Output "/tmp/demo_log.txt"\n',
        ),
    ]

    indicators = extract_indicators_from_layers(layers)
    by_val = {(ind.type, ind.value): ind for ind in indicators}

    assert ("url", "http://example.com/update") in by_val
    u = by_val[("url", "http://example.com/update")]
    assert u.defanged == "hxxp://example[.]com/update"
    assert u.category == "reserved_or_documentation"
    assert u.source_layer == 0  # earliest layer retained on deduplication

    assert ("ipv4", "192.0.2.15") in by_val
    assert by_val[("ipv4", "192.0.2.15")].category == "reserved_or_documentation"
    assert by_val[("ipv4", "192.0.2.15")].defanged == "192[.]0[.]2[.]15"

    assert ("ipv4", "93.184.216.34") in by_val
    assert by_val[("ipv4", "93.184.216.34")].category == "public"

    assert ("ipv4", "1.2.3.4") not in by_val
    assert ("ipv4", "5.6.7.8") not in by_val
    assert ("ipv4", "999.999.1.1") not in by_val

    assert ("ipv6", "2001:db8::1") in by_val
    assert by_val[("ipv6", "2001:db8::1")].source_layer == 1
    assert by_val[("ipv6", "2001:db8::1")].category == "reserved_or_documentation"

    assert ("email", "admin@example.org") in by_val
    assert by_val[("email", "admin@example.org")].defanged == "admin[@]example[.]org"

    assert any(i.type == "registry_key" for i in indicators)
    assert any(i.type == "file_path" and "/tmp/demo_log.txt" in i.value for i in indicators)
    assert defang_value("domain", "example.com") == "example[.]com"
