# DeScrypt

**DeScrypt** is a static analysis tool designed to detect and unpack layered obfuscation in JavaScript and PowerShell scripts.

- **Milestone 1:** Weighted pluggable language detection (`javascript`, `powershell`, `mixed`, `unknown`), obfuscation fingerprinting metrics, and a light sky-blue Streamlit UI shell.
- **Milestone 2:** Deterministic, harmless ground-truth dataset generator (`descrypt.generator`) and Streamlit **Dataset Explorer** page.
- **Milestone 3:** Independent core decoders with shared readability scoring, decompression-bomb protection, and Streamlit **Decoder Playground** page.
- **Milestone 4:** Bounded beam-search orchestrator (`descrypt.orchestrator`) with loop/budget guards, ground-truth chain comparison, and Streamlit **Layer Timeline** page.
- **Milestone 5:** Offline indicator extraction & defanging, pluggable behavior rules, MITRE ATT&CK mapping, explainable risk scoring, plain-English reasons, and Streamlit **Verdict Report** page.
- **Milestone 6:** Reproducible DEV/TEST evaluation harness (`descrypt.evaluation`), bootstrap CIs, baselines, ablations, mutations, threshold sweep, failure taxonomy, and **Evaluation Dashboard** page.
- **Milestone 7:** Locked-down localhost FastAPI service (`descrypt.service`), inert `.blob` quarantine store, isolated socket-disabled scan worker, non-script triage, fake extension CLI, Docker packaging, and **Service Console** page.

## Hard Safety Rules

DeScrypt treats **all analyzed and generated inputs strictly as plain text**:

- **Never executes or evaluates script content** — no `eval()`, `exec()`, `ast.literal_eval()`, `subprocess` calls on sample content, no JavaScript engine, and no PowerShell invocation.
- **No sample downloading** — DeScrypt does not fetch or download external malware samples.
- **Harmless payloads only** — all generated payloads only print/log text, define harmless variables/functions, and reference placeholder domains (`example.com`, `example.org`) and RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`). Wrapper stubs are inert text structures used solely to exercise static parsing and unpacking.

## Project Structure

```text
.
├── .streamlit/
│   └── config.toml                 # Sky-blue light theme for Streamlit
├── app/
│   ├── ui.py                       # Main static analyzer UI
│   └── pages/
│       ├── 2_Dataset_Explorer.py   # Ground-truth dataset explorer
│       ├── 3_Decoder_Playground.py # Interactive single-layer decoder playground
│       ├── 4_Layer_Timeline.py     # Multi-layer orchestrator timeline
│       ├── 5_Verdict_Report.py     # Risk score, ATT&CK, indicators & verdict
│       ├── 6_Evaluation_Dashboard.py # Metrics, CIs, baselines, ablations & taxonomy
│       └── 7_Service_Console.py    # Read-only quarantine & audit log status
├── dataset/
│   ├── malicious_like/             # Generated .js/.ps1 samples (gitignored)
│   ├── benign/                     # Clean & benign-decoy samples (gitignored)
│   └── ground_truth.json           # Tracked dataset manifest
├── descrypt/
│   ├── __init__.py
│   ├── detect.py                   # Weighted language & mixed-layer detector
│   ├── fingerprint.py              # Statistical obfuscation metrics
│   ├── models.py                   # Result dataclasses
│   ├── signals.py                  # Pluggable @register_signal registry
│   ├── analysis/                   # M5 indicators, behaviors, ATT&CK, scoring & verdicts
│   ├── decoders/                   # M3 independent core decoders & guards
│   ├── evaluation/                 # M6 dev/test harness, CIs, baselines & taxonomy
│   ├── generator/                  # M2 deterministic dataset generator
│   ├── orchestrator/               # M4 beam-search orchestrator & chain compare
│   └── service/                    # M7 localhost FastAPI service, worker & quarantine
├── docker/
│   ├── Dockerfile
│   └── docker-compose.yml
├── scripts/
│   └── fake_extension_client.py    # M7 simulated extension CLI client
├── eval/
│   └── m4_failures.json            # Recorded M4 dataset evaluation mismatches
├── tests/
│   ├── test_detect.py              # M1 detector & fingerprint tests
│   ├── test_generator.py           # M2 determinism, safety & round-trip tests
│   ├── test_limits.py              # M3 size & decompression-bomb guard tests
│   ├── test_decoders_*.py          # M3 decoder unit, readability & round-trip tests
│   └── test_orchestrator_*.py      # M4 beam, safety, and dataset evaluation tests
├── .gitignore
├── README.md
└── requirements.txt
```

## Installation

Requires **Python 3.11+**.

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt
```

## Decoders (Milestone 3)

Each decoder in `descrypt/decoders/` is implemented independently from the M2 generator and registered via `@register_decoder`:

| Decoder | Handles |
| :--- | :--- |
| `base64` | Standard & URL-safe Base64 (min 24 chars, whitespace/padding tolerant) and UTF-16LE PowerShell `-EncodedCommand` |
| `compression` | Streaming `gzip` (`1f8b`), `zlib`, and raw `deflate` (`wbits=-15`) on raw bytes or embedded Base64 blobs |
| `hex_url` | Plain hex runs, `0x..` byte lists, `\xNN` / `\uNNNN` escapes, and dense `%XX` URL percent-encoding |
| `charcodes` | JS `String.fromCharCode` (`.apply`, spread, `.map(...)`) and PS `[char]` / `[char[]]` expressions |
| `strings` | JS/PS literal concatenation (`+`), array joins (`.join("")`, `-join ""`), explicit reversals, and `looks_reversed` heuristic |
| `xor` | Single-byte XOR brute force (keys `1..255`, 64 KB cap) and crib-verified 2–4 byte repeating XOR |

### Safety Limits (`descrypt/decoders/limits.py`)

- `MAX_INPUT_BYTES = 5 MB`, `MAX_OUTPUT_BYTES = 10 MB`, `MAX_EXPANSION_RATIO = 100x`
- `MAX_CANDIDATES_PER_DECODER = 5`, cooperative `2.0s` per-decoder time budget (`time.monotonic()`).

## Orchestrator (Milestone 4)

The orchestrator (`descrypt.orchestrator.unpack`) runs a bounded **beam search** (`beam_width=3` by default) across all registered M3 decoders. At each layer, it re-detects language with M1, scores candidate transitions by decoder confidence, readability gain, and obfuscation drop, deduplicates seen SHA-256 hashes to prevent loops, and picks the terminal state with highest readability and fewest layers.

### Stop Reasons (`StopReason`)

- `TERMINAL_PAYLOAD`: High readability, low obfuscation fingerprint, and no remaining plausible decoders (`success=True`).
- `NO_APPLICABLE_DECODER`: No decoder matched; adds a warning if readability remains low.
- `DEPTH_LIMIT`, `TIME_BUDGET`, `BYTE_BUDGET`: Cooperative safety caps reached (`max_depth=10`, `max_time_sec=10.0`, `max_total_bytes=20 MB`).
- `NO_IMPROVEMENT`: Readability failed to improve across `no_improvement_patience` (`2`) consecutive layers.
- `LOOP_DETECTED`: All candidate transitions repeated an already-visited SHA-256 state.
- `INPUT_REJECTED`: Empty or oversized (`> 5 MB`) input.

### Configuration (`OrchestratorConfig`)

All search widths, budgets, and termination thresholds live in `descrypt.orchestrator.models.OrchestratorConfig` (`beam_width`, `max_depth`, `max_time_sec`, `max_total_bytes`, `max_input_bytes`, `min_acceptance_confidence`, `terminal_readability_min`, `terminal_obfuscation_max`, `no_improvement_patience`, `min_useful_output_bytes`).

### Known Limitations

- **Single-blob per depth:** When a stub contains multiple independent encoded blobs at the same depth, only the highest-scoring blob is pursued per beam path (multi-blob merging is out of scope).
- **Custom ciphers / multi-byte non-crib XOR:** Custom encryption or long-key XOR without known cribs will stop cleanly with `NO_APPLICABLE_DECODER`.
- **Environment-keyed payloads:** Scripts requiring live runtime environment variables, dates, or network responses cannot be unpacked statically.

## Analysis and Verdicts (Milestone 5)

`descrypt.analysis.analyze(data: bytes)` runs M1 detection, M4 `unpack()`, offline multi-layer indicator extraction, behavior rules, MITRE ATT&CK mapping, explainable risk scoring (`0–100`), and template-based plain-English reasoning.

### Indicator Types & `lab_mode`

- **Extracted types:** `url`, `ipv4` (validated via `ipaddress` with version-string filtering), `ipv6`, `domain`, `email`, `file_path` (Windows & Unix), `registry_key`, and leftover `base64_blob`.
- **Defanging & offline-only guarantee:** All extracted URLs, IPs, domains, and emails are displayed defanged (`hxxp://example[.]com`, `192[.]0[.]2[.]1`); DeScrypt performs zero DNS or network lookups.
- **`lab_mode`:** Defaults to `True` in `AnalysisConfig`, allowing reserved/documentation indicators (`example.com/.org/.net`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, private IPs) to count toward risk scoring on the synthetic dataset. Set `lab_mode=False` in production so only `public` indicators score.

### Scoring Table & Verdict Thresholds

| Signal | Points |
| :--- | :--- |
| Obfuscation depth | `+8` per peeled layer (cap `+32`) |
| Cross-language chain | `+10` |
| Partial / low-readability stop | `+15` |
| Behavior severity | `low +4`, `medium +10`, `high +18` (with repeat decay) |
| Network indicators (`url`/`ip`/`domain`) | `+6` each (cap `+18`) |
| Remote-fetch + dynamic-exec combo | `+20` |
| Defense evasion present | `+12` |
| Benign decoy mitigation | Single readable Base64/hex layer with no behaviors/indicators capped at `<= 15` |

- **Verdicts:** `0–24 SAFE` (*"No known malicious patterns found"*), `25–54 SUSPICIOUS`, `55–100 FLAGGED`, plus `COULD_NOT_SCAN` for rejected, budget-exhausted, or unsupported binary inputs.
- **Honest limitations:** Static analysis can miss custom encryption or runtime-constructed payloads; `SAFE` means no known patterns matched, not a safety guarantee; deep behavior rules currently target JavaScript and PowerShell only.

## Evaluation (Milestone 6)

Run the complete Milestone 6 benchmark suite:

```bash
python -m descrypt.evaluation.cli --all
```

- **DEV vs TEST rule:** All threshold sweeps and ablation comparisons run on **DEV** (`dataset/`, `seed=42`). **TEST** (`eval/test_dataset/`, `seed=1337`, 225 unseen samples) is generated with an independent seed and evaluated without tuning on it. Proposed threshold changes are saved to `eval/proposed_thresholds.json` and never applied automatically.
- **External folder mode:** `python -m descrypt.evaluation.cli --external-dir <path>` evaluates unlabeled local scripts (reporting only tool-invoked, stop-reason, and verdict distributions).
- **Outputs:** `eval/RESULTS.md`, `eval/results.json`, `eval/failure_taxonomy.json`, `eval/proposed_thresholds.json`, and per-run `records.jsonl` files.
- **Caveats:** Datasets are synthetic; detection of real malware will be lower; custom ciphers and environment-keyed payloads cannot be unpacked statically; `SAFE` is not a guarantee.

## Service and Quarantine (Milestone 7)

### Running the Service

**Native mode:**

```bash
python -m descrypt.service.main --self-test
python -m descrypt.service.main
```

By default, the service binds strictly to `127.0.0.1:8765` (refuses `0.0.0.0` unless `--i-know-this-is-unsafe` is passed) and stores data under the OS user-data directory (`DESCRYPT_DATA_DIR`): `<data>/quarantine/<id>.blob`, `<data>/db/descrypt.sqlite`, and `<data>/token`.

**Docker mode:**

```bash
docker compose -f docker/docker-compose.yml up --build
```

Runs as non-root with `read_only: true`, `cap_drop: ALL`, `no-new-privileges`, `127.0.0.1:8765:8765` port binding, memory/CPU caps, and a named volume.

### API Endpoints (`/v1/*` require Bearer token)

| Method & Path | Purpose |
| :--- | :--- |
| `GET /health` | Unauthenticated liveness check (`status`, `version` only) |
| `POST /v1/scan` | Stream upload (25 MB cap), quarantine `<id>.blob`, triage, scan in isolated worker |
| `GET /v1/items` | List quarantined item metadata (`state`, `verdict`, `limit`, `offset`) |
| `GET /v1/items/{id}` | Fetch sanitized metadata for one item |
| `GET /v1/items/{id}/report` | Fetch stored triage and M5 analysis report |
| `POST /v1/items/{id}/release` | Deliberate release (`confirm=true` for SAFE/SUSPICIOUS; `"RELEASE ANYWAY"` for FLAGGED/COULD_NOT_SCAN) |
| `DELETE /v1/items/{id}` | Best-effort secure zero-overwrite delete (retains audit metadata) |
| `POST /v1/purge` | Purge items past retention window (`7` days default) |
| `GET /v1/audit` | Recent append-only audit log entries |

### Security Model & Release Flow

- **Bearer auth + constant-time check:** 32-byte URL-safe token stored with `0600` permissions (where supported), verified via `secrets.compare_digest`.
- **DNS rebinding & browser CSRF defense:** `Host` must be `127.0.0.1:<port>` or `localhost:<port>`; `Origin` (if present) must match an explicit `DESCRYPT_ALLOWED_ORIGINS` allowlist (`chrome-extension://<ID>`). No wildcard CORS.
- **Process isolation:** Analysis runs in a `spawn` child process with `RLIMIT_CPU`/`RLIMIT_AS` (POSIX), cooperative/parent timeout kill (`15s`), concurrency cap (`2` workers -> `503`), and disabled network sockets.
- **Rate limit & docs lockdown:** `30` scans/min (`429`), `/docs` and `/openapi.json` disabled unless `DESCRYPT_DEBUG_DOCS=true`.

### Honest Limitations

- **Secure delete on SSDs:** Single-pass zero overwrite before `unlink` is best-effort on wear-leveled SSDs and copy-on-write/journaling filesystems.
- **Docker egress:** Docker publishes `127.0.0.1:8765` and the container can still reach outbound networks unless you add a host/Linux egress firewall rule (`--internal` / `iptables`). Protection against outbound calls comes from zero network code, socket disabling inside the worker, and unit tests.
- **Windows file permissions:** POSIX `chmod 0600/0700` cannot enforce strict owner-only ACLs on Windows (logged as a startup warning).
- **Archives not scanned:** `.zip`, `.rar`, `.7z`, `.tar`, and `.gz` uploads are flagged as archives and reported as `COULD_NOT_SCAN` (`"archive contents not scanned"`).
- **Local user threat model:** Malware already running as the same OS user can read the local token file and quarantine directory; M7 defends against accidental execution of downloaded files, not an already-compromised host.

## Running Tests & Dataset Evaluation

```bash
pytest -s
```

## Running the Streamlit UI

```bash
streamlit run app/ui.py
```

Use the sidebar in the Streamlit app to switch between **DeScrypt**, **Dataset Explorer**, **Decoder Playground**, **Layer Timeline**, **Verdict Report**, **Evaluation Dashboard**, and **Service Console**.
