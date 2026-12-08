"""Turn flagged flows into incident records and log them.

Pipeline: detect (anomaly model) -> classify (category and severity) ->
summarize (Claude API or template) -> JSON incidents, optionally appended to a
JSONL log for later review.

Usage:
    python -m sentrynet.triage.incidents data/flows.csv --model data/baseline_model.joblib
    python -m sentrynet.triage.incidents data/flows.csv --model data/baseline_model.joblib \
        --log data/incidents.jsonl
    python -m sentrynet.triage.incidents data/flows.csv --model ... --no-llm
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sentrynet.detection.detect import detect
from sentrynet.detection.detector import FEATURE_COLUMNS
from sentrynet.triage.classifier import classify
from sentrynet.triage.summarizer import summarize, template_summary, window_start_utc


def build_incidents(
    model_path: str,
    flows_csv: str,
    use_llm: bool = True,
    client: Any | None = None,
) -> list[dict]:
    """Score a flow CSV and return one incident per flagged flow, most anomalous first.

    `severity` always comes from the rule-based classifier. When the model
    answered, its own rating is kept separately as `llm_severity`.
    """
    incidents = []
    for flow in detect(model_path, flows_csv):
        classification = classify(flow)
        if use_llm:
            summary = summarize(flow, classification, client=client)
        else:
            summary = template_summary(flow, classification)
        incidents.append(
            {
                "id": f"{flow.get('window')}-{flow.get('src_ip')}-{flow.get('dst_ip')}",
                "window": flow.get("window"),
                "window_start_utc": window_start_utc(flow),
                "src_ip": flow.get("src_ip"),
                "dst_ip": flow.get("dst_ip"),
                "anomaly_score": round(flow["anomaly_score"], 4),
                "category": classification.category,
                "severity": classification.severity,
                "reasons": classification.reasons,
                "summary": summary["summary"],
                "likely_attack_type": summary["likely_attack_type"],
                "llm_severity": summary["severity"] if summary["source"] == "llm" else None,
                "summary_source": summary["source"],
                "features": {name: flow.get(name) for name in FEATURE_COLUMNS},
            }
        )
    return incidents


def append_log(incidents: list[dict], path: str | Path) -> int:
    """Append new incidents to a JSONL log, skipping ids already logged. Returns how many were added."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    seen: set[str] = set()
    if path.exists():
        for line in path.read_text().splitlines():
            try:
                seen.add(json.loads(line)["id"])
            except (ValueError, KeyError):
                continue

    new = [incident for incident in incidents if incident["id"] not in seen]
    logged_at = datetime.now(timezone.utc).isoformat()
    with path.open("a") as f:
        for incident in new:
            f.write(json.dumps({**incident, "logged_at": logged_at}) + "\n")
    return len(new)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Turn flagged flows into incident records")
    parser.add_argument("flows_csv", help="flow CSV written by sentrynet.pipeline")
    parser.add_argument("--model", default="data/baseline_model.joblib")
    parser.add_argument("--no-llm", action="store_true", help="skip the Claude API and use template summaries")
    parser.add_argument("--log", help="append new incidents to this JSONL file")
    args = parser.parse_args(argv)

    incidents = build_incidents(args.model, args.flows_csv, use_llm=not args.no_llm)
    print(json.dumps(incidents, indent=2))
    if args.log:
        added = append_log(incidents, args.log)
        print(f"Logged {added} new incident(s) to {args.log}", file=sys.stderr)


if __name__ == "__main__":
    main()
