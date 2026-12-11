"""Tests for DeScrypt Milestone 2 test-set generator and ground-truth dataset."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from pathlib import Path

from descrypt.detect import detect_language
from descrypt.generator.builder import build_dataset
from descrypt.generator.layers import decode_chain
from descrypt.generator.payloads import (
    BENIGN_DECOYS,
    BENIGN_PAYLOADS,
    MALICIOUS_LIKE_BASE_PAYLOADS,
)

_FORBIDDEN_PATTERNS = re.compile(
    r"Invoke-WebRequest|DownloadString|DownloadFile|Start-Process|"
    r"WScript\.Shell|ActiveXObject|Invoke-Expression|\bIEX\b|"
    r"Net\.WebClient|\bschtasks\b|\beval\s*\(",
    re.IGNORECASE,
)
_URL_HOST_RE = re.compile(r"https?://([A-Za-z0-9.-]+)")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_ALLOWED_DOMAINS = {"example.com", "example.org"}
_RESERVED_IP_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def test_seeded_reproducibility_byte_identical(tmp_path: Path) -> None:
    dir_a = tmp_path / "run_a"
    dir_b = tmp_path / "run_b"

    manifest_a = build_dataset(seed=42, output_dir=dir_a)
    manifest_b = build_dataset(seed=42, output_dir=dir_b)

    assert manifest_a == manifest_b
    assert (dir_a / "ground_truth.json").read_bytes() == (
        dir_b / "ground_truth.json"
    ).read_bytes()

    hashes_a = {s["sample_id"]: s["sha256"] for s in manifest_a["samples"]}
    hashes_b = {s["sample_id"]: s["sha256"] for s in manifest_b["samples"]}
    assert hashes_a == hashes_b


def test_counts_and_tier_distribution(tmp_path: Path) -> None:
    manifest = build_dataset(seed=42, output_dir=tmp_path)
    meta = manifest["meta"]
    samples = manifest["samples"]

    assert meta["seed"] == 42
    assert "generator_version" in meta
    assert len(samples) == 80

    malicious = [s for s in samples if s["label"] == "malicious_like"]
    benign = [s for s in samples if s["label"] == "benign"]
    decoys = [s for s in samples if s["label"] == "benign_decoy"]

    assert len(malicious) == 60
    assert len(benign) == 12
    assert len(decoys) == 8

    easy = [s for s in malicious if s["difficulty"] == "easy"]
    medium = [s for s in malicious if s["difficulty"] == "medium"]
    hard = [s for s in malicious if s["difficulty"] == "hard"]
    assert len(easy) == 20
    assert len(medium) == 25
    assert len(hard) == 15

    for s in easy:
        assert len(s["layer_chain"]) == 1
    for s in medium:
        assert 2 <= len(s["layer_chain"]) <= 3
    for s in hard:
        assert 4 <= len(s["layer_chain"]) <= 5
        assert any(layer["name"] == "junk_code" for layer in s["layer_chain"])

    js_mal = sum(1 for s in malicious if s["language"] == "javascript")
    ps_mal = sum(1 for s in malicious if s["language"] == "powershell")
    assert js_mal == 30
    assert ps_mal == 30


def test_round_trip_recovery_and_manifest_hashes(tmp_path: Path) -> None:
    build_dataset(seed=42, output_dir=tmp_path)
    manifest_path = tmp_path / "ground_truth.json"
    assert manifest_path.exists()

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    all_payloads = {
        p.id: p
        for p in (
            MALICIOUS_LIKE_BASE_PAYLOADS + BENIGN_PAYLOADS + BENIGN_DECOYS
        )
    }

    required_keys = {
        "sample_id",
        "file_path",
        "sha256",
        "language",
        "label",
        "difficulty",
        "layer_chain",
        "original_payload_id",
        "planted_indicators",
        "cross_language",
        "seed",
    }

    for entry in manifest["samples"]:
        assert required_keys.issubset(entry.keys())
        file_path = tmp_path / entry["file_path"]
        assert file_path.exists()

        raw_bytes = file_path.read_bytes()
        assert hashlib.sha256(raw_bytes).hexdigest() == entry["sha256"]

        raw_text = raw_bytes.decode("utf-8")
        original = all_payloads[entry["original_payload_id"]]
        recovered = decode_chain(raw_text, entry["layer_chain"])
        assert recovered == original.code


def test_all_payloads_and_samples_pass_safety_checks(tmp_path: Path) -> None:
    manifest = build_dataset(seed=42, output_dir=tmp_path)
    all_templates = MALICIOUS_LIKE_BASE_PAYLOADS + BENIGN_PAYLOADS + BENIGN_DECOYS

    assert sum(1 for p in MALICIOUS_LIKE_BASE_PAYLOADS if p.language == "javascript") >= 12
    assert sum(1 for p in MALICIOUS_LIKE_BASE_PAYLOADS if p.language == "powershell") >= 12

    for template in all_templates:
        assert not _FORBIDDEN_PATTERNS.search(template.code), template.id
        for host in _URL_HOST_RE.findall(template.code):
            assert host.lower() in _ALLOWED_DOMAINS, (template.id, host)
        for ip_str in _IPV4_RE.findall(template.code):
            ip_obj = ipaddress.ip_address(ip_str)
            assert any(ip_obj in net for net in _RESERVED_IP_NETS), (
                template.id,
                ip_str,
            )

    for entry in manifest["samples"]:
        sample_text = (tmp_path / entry["file_path"]).read_text(encoding="utf-8")
        assert not _FORBIDDEN_PATTERNS.search(sample_text), entry["sample_id"]


def test_cross_language_chains_present_and_marked(tmp_path: Path) -> None:
    manifest = build_dataset(seed=42, output_dir=tmp_path)
    payload_langs = {p.id: p.language for p in MALICIOUS_LIKE_BASE_PAYLOADS}

    cross_samples = [s for s in manifest["samples"] if s["cross_language"]]
    assert len(cross_samples) >= 8

    for sample in cross_samples:
        inner_lang = payload_langs[sample["original_payload_id"]]
        outer_lang = sample["language"]
        assert outer_lang != inner_lang
        layer_langs = {layer["language"] for layer in sample["layer_chain"]}
        assert len(layer_langs) == 2


def test_detector_smoke_on_generated_samples(tmp_path: Path) -> None:
    manifest = build_dataset(seed=42, output_dir=tmp_path)
    samples = manifest["samples"]

    # Pick representative samples across labels and difficulty tiers.
    picks = [
        next(s for s in samples if s["difficulty"] == "easy"),
        next(s for s in samples if s["difficulty"] == "medium"),
        next(s for s in samples if s["difficulty"] == "hard"),
        next(s for s in samples if s["cross_language"]),
        next(s for s in samples if s["label"] == "benign"),
        next(s for s in samples if s["label"] == "benign_decoy"),
    ]

    for sample in picks:
        text = (tmp_path / sample["file_path"]).read_text(encoding="utf-8")
        result = detect_language(text)
        assert result.label in {"javascript", "powershell", "mixed", "unknown"}
        assert 0 <= result.confidence <= 100
