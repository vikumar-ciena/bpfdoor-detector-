# BPFDoor Detector

A host-based Python scanner that detects indicators of the **BPFDoor** Linux backdoor
(first reported publicly by PwC in 2022, attributed to Red Menshen / RedGolf).

## What it detects

| Detector | Signal |
|---|---|
| `RawSocketDetector` | Processes holding `AF_PACKET` raw sockets (BPF filter vector) |
| `ProcessSpoofDetector` | Processes whose `comm` name doesn't match their real binary |
| `DeletedBinaryDetector` | Processes running from unlinked (deleted) binaries |
| `EnvironWipeDetector` | Processes with empty `/proc/<pid>/environ` (self-wipe) |
| `NetworkDetector` | Known C2 ports + (optionally) magic-password strings in memory |

## Requirements

- Python ≥ 3.11
- Linux host (reads `/proc`)
- **Root privileges** for full visibility

## Installation

```bash
git clone https://github.com/<your-org>/bpfdoor-detector.git
cd bpfdoor-detector
pip install -e .
```

## Usage

```bash
# Full scan, human-readable output (requires root)
sudo bpfdoor-detector

# JSON output to file
sudo bpfdoor-detector --format json --output report.json

# CSV (SIEM ingest)
sudo bpfdoor-detector --format csv --output findings.csv

# Run only specific detectors
sudo bpfdoor-detector --detectors raw,deleted,spoof

# Enable deep memory scan (searches for magic-password strings)
sudo bpfdoor-detector --deep

# Verbose logging
sudo bpfdoor-detector --log-level DEBUG
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Clean — no indicators found |
| `1` | CRITICAL findings detected |
| `2` | Non-critical findings detected |

## Running tests

Tests mock the `/proc` filesystem so they run on any platform without root:

```bash
pip install -e ".[dev]"
pytest
```

## Project structure

```
bpfdoor-detector/
├── bpfdoor_detector/
│   ├── __init__.py
│   ├── __main__.py          # python -m bpfdoor_detector
│   ├── cli.py               # argparse entry point
│   ├── reporter.py          # text / JSON / CSV output
│   └── detectors/
│       ├── raw_socket.py    # AF_PACKET socket detection
│       ├── process_spoof.py # process name spoofing
│       ├── deleted_binary.py# deleted-binary-in-memory
│       ├── environ_wipe.py  # wiped environment variables
│       └── network.py       # C2 ports + magic-password scan
├── tests/
│   └── test_detectors.py
└── pyproject.toml
```

## References

- [PwC: BPFDoor (2022)](https://www.pwc.com/gx/en/issues/cybersecurity/cyber-threat-intelligence/red-menshen.html)
- [Trend Micro: BPFDoor Analysis (2023)](https://www.trendmicro.com/en_us/research/23/g/detecting-bpfdoor-backdoor-variants-abusing-bpf-filters.html)
- [MITRE ATT&CK T1014](https://attack.mitre.org/techniques/T1014/) — Rootkit

## License

MIT


## Docker

Quick test (runs inside a disposable container; this inspects the container's /proc):

```bash
cd /path/to/bpfdoor-detector
docker run --rm -v "$(pwd)":/opt/bpfdoor -w /opt/bpfdoor python:3.11-slim \
	bash -lc "pip install -q -e . && python -m bpfdoor_detector --format json"
```

Run the scanner against the host (Linux) — container will share the host PID namespace
so the tool can read the host `/proc`. This must be run on a Linux host and may be
dangerous because the container gains visibility into host processes; use with caution.

```bash
cd /path/to/bpfdoor-detector
docker run --rm -v "$(pwd)":/opt/bpfdoor -w /opt/bpfdoor \
	--pid=host --cap-add=SYS_PTRACE python:3.11-slim \
	bash -lc "pip install -q -e . && python -m bpfdoor_detector --format json"
```

Notes:
- The quick test inspects only the container environment (useful for validating the tool).
- The `--pid=host` run inspects the host `/proc` (requires Linux and appropriate permissions).
- Running the host-inspection command is equivalent to running the scanner on the host as root;
	the container will be able to see host processes and sockets.
