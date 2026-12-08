# SentryNet

**AI-augmented network traffic monitoring & SOC assistant**

SentryNet captures live network traffic, turns it into flow-level features, and uses unsupervised machine learning to flag anomalous behavior such as port scans and SYN floods. Flagged flows are classified, summarized in plain language, and logged as incidents, mirroring at small scale the detection-and-response workflow of a Security Operations Center (SOC).

## Status

| Piece | State |
|---|---|
| Packet capture (Scapy) | Done |
| Flow feature extraction (pandas) | Done |
| Anomaly detection (Isolation Forest) | Done, tested on synthetic data |
| `detect` command (JSON output for a backend) | Done |
| Severity and category classifier (rule-based) | Done |
| Incident summaries (Claude API, template fallback) | Done, tested with a mock client. Run it once with a real API key to confirm. |
| Incident log (JSONL) | Done |
| Validation harness (false alarms, detection rate) | Done, real results pending |
| Baseline capture of real traffic | In progress |
| Validation against `nmap` / `hping3` attacks | Planned, harness ready (see [docs/validation.md](docs/validation.md)) |
| Backend and dashboard | In progress. The backend was built with a collaborator: [add their name here]. |

The detector has only been tested on synthetic flows so far. Detection rates and thresholds will be added after real baseline captures and attack validation.

## How it works

```
Live traffic (Scapy)
        |
        v
Time-windowed flow aggregation (pandas)
  -> byte rate, port entropy, connection rate, SYN/ACK ratio
        |
        v
Anomaly detection (Isolation Forest, scikit-learn)
  -> trained on a baseline of normal traffic
        |
        v
Triage
  -> rule-based category and severity
  -> plain-language summary (Claude API, or a template without an API key)
        |
        v
Incident JSON and JSONL log
        |
        v
Backend / dashboard
```

## Quickstart

```bash
pip install -e ".[dev]"
pytest tests/ -v

# 1. Capture flows (needs admin/root; on Windows install Npcap and use an Administrator terminal)
sudo python -m sentrynet.pipeline --interface <iface> --duration 300 --out data/baseline_browsing.csv

# 2. Train on one or more baseline captures
python -m sentrynet.detection.train data/baseline_*.csv --out data/baseline_model.joblib

# 3. Score a new capture and print anomalies as JSON
sudo python -m sentrynet.pipeline --interface <iface> --duration 60 --out data/flows.csv
python -m sentrynet.detection.detect data/flows.csv --model data/baseline_model.joblib

# 4. Turn anomalies into incidents (set ANTHROPIC_API_KEY for AI summaries, or add --no-llm)
python -m sentrynet.triage.incidents data/flows.csv --model data/baseline_model.joblib --log data/incidents.jsonl

# 5. Measure false alarms and detection rate against your own lab attacks
python -m sentrynet.validation.evaluate --model data/baseline_model.joblib \
    --normal data/heldout_normal.csv --attack port_scan=data/scan.csv --attacker-ip <attacker-ip>
```

Captured CSVs, trained models, and incident logs stay in `data/` and are not committed. See [docs/data-contract.md](docs/data-contract.md) for the exact CSV and JSON formats.

## Project layout

```
src/sentrynet/
  capture/sniffer.py         Scapy capture into PacketRecord objects
  features/flow_builder.py   windowed flow features
  detection/detector.py      Isolation Forest wrapper (fit, score, save, load)
  detection/train.py         train a model from baseline CSVs
  detection/detect.py        score a CSV, print anomalies as JSON
  triage/classifier.py       rule-based category and severity
  triage/summarizer.py       Claude API summaries with template fallback
  triage/incidents.py        anomalies to incident records and a JSONL log
  validation/evaluate.py     false-alarm and detection rates on labeled captures
  pipeline.py                capture to flow CSV
tests/                       pytest suite
docs/                        project proposal, weekly updates, data contract, validation guide
```

## Privacy

SentryNet keeps only header-derived fields for each packet (IP addresses, ports, size, TCP flags) and never saves payloads. The Claude API receives numeric flow features, the anomaly score, the rule-based classification, a timestamp, and two validated IP addresses, never packet payloads. Summaries fall back to a local template if there is no API key or the call fails.

## Stack

Python, Scapy, pandas, scikit-learn, and the Claude API (optional, for incident summaries).
