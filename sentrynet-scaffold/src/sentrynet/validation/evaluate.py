"""Measure detection and false-alarm rates against labeled captures.

Capture normal traffic you did NOT train on, and one capture per attack you
ran against a machine you own (see docs/validation.md), then:

    python -m sentrynet.validation.evaluate --model data/baseline_model.joblib \
        --normal data/heldout_normal.csv \
        --attack port_scan=data/scan.csv --attack syn_flood=data/flood.csv \
        --attacker-ip 192.168.1.50

Pass --attacker-ip so only flows from the attacking machine count as attack
flows. Otherwise background traffic in the capture inflates or deflates the rate.
"""

from __future__ import annotations

import argparse
from typing import Mapping

import pandas as pd

from sentrynet.detection.detector import AnomalyDetector


def evaluate(
    model_path: str,
    normal_csv: str,
    attack_csvs: Mapping[str, str],
    attacker_ip: str | None = None,
) -> dict:
    """Return the false-alarm rate on normal flows and the detection rate per attack."""
    detector = AnomalyDetector.load(model_path)

    normal = pd.read_csv(normal_csv)
    if normal.empty:
        raise ValueError(f"{normal_csv} has no flows")
    normal_flagged = detector.score(normal)["is_anomaly"]
    result: dict = {
        "normal": {
            "flows": int(len(normal)),
            "false_alarms": int(normal_flagged.sum()),
            "false_alarm_rate": float(normal_flagged.mean()),
        },
        "attacks": {},
    }

    for label, path in attack_csvs.items():
        flows = pd.read_csv(path)
        if attacker_ip is not None:
            if "src_ip" not in flows.columns:
                raise ValueError(f"{path} has no src_ip column to filter on")
            flows = flows[flows["src_ip"] == attacker_ip]
        if flows.empty:
            where = f" from {attacker_ip}" if attacker_ip else ""
            raise ValueError(f"{label}: no attack flows{where} found in {path}")
        flagged = detector.score(flows)["is_anomaly"]
        result["attacks"][label] = {
            "flows": int(len(flows)),
            "flagged": int(flagged.sum()),
            "detection_rate": float(flagged.mean()),
        }
    return result


def format_report(result: dict) -> str:
    normal = result["normal"]
    lines = [
        f"False alarms on normal traffic: {normal['false_alarms']} of {normal['flows']} flows "
        f"({normal['false_alarm_rate']:.1%})"
    ]
    for label, stats in result["attacks"].items():
        lines.append(
            f"{label}: flagged {stats['flagged']} of {stats['flows']} flows "
            f"({stats['detection_rate']:.1%})"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Evaluate a SentryNet model on labeled captures")
    parser.add_argument("--model", default="data/baseline_model.joblib")
    parser.add_argument("--normal", required=True, help="flow CSV of held-out normal traffic")
    parser.add_argument(
        "--attack",
        action="append",
        default=[],
        metavar="LABEL=CSV",
        help="attack capture, repeatable, e.g. port_scan=data/scan.csv",
    )
    parser.add_argument("--attacker-ip", help="only count flows from this source IP as attacks")
    args = parser.parse_args(argv)

    attacks = {}
    for item in args.attack:
        label, sep, path = item.partition("=")
        if not sep or not label or not path:
            parser.error(f"--attack must look like LABEL=CSV, got {item!r}")
        attacks[label] = path

    print(format_report(evaluate(args.model, args.normal, attacks, args.attacker_ip)))


if __name__ == "__main__":
    main()
