"""Rule-based category and severity for flows the detector flagged.

The thresholds below are starting points. Tune them against your own baseline
and attack captures (see docs/validation.md).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Mapping

# Port scan: many different destination ports, handshakes mostly unanswered.
PORT_SCAN_MIN_ENTROPY = 3.0
SCAN_MIN_SYN_ACK_RATIO = 5.0
HIGH_SCAN_ENTROPY = 6.0
HIGH_SCAN_RATE = 20.0  # SYN packets per second

# SYN flood: very high SYN rate aimed at only a few ports.
FLOOD_MIN_CONNECTION_RATE = 50.0
FLOOD_MAX_ENTROPY = 1.5
FLOOD_MIN_SYN_ACK_RATIO = 10.0
HIGH_FLOOD_RATE = 100.0


@dataclass(frozen=True)
class Classification:
    category: str  # "port_scan", "syn_flood", or "unknown"
    severity: str  # "low", "medium", or "high"
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _num(flow: Mapping, key: str) -> float:
    value = flow.get(key)
    try:
        return float(value) if value is not None else 0.0
    except (TypeError, ValueError):
        return 0.0


def classify(flow: Mapping) -> Classification:
    """Label a flagged flow with an attack category, a severity, and the reasons why."""
    entropy = _num(flow, "dst_port_entropy")
    rate = _num(flow, "connection_rate")
    ratio = _num(flow, "syn_ack_ratio")

    if (
        rate >= FLOOD_MIN_CONNECTION_RATE
        and entropy <= FLOOD_MAX_ENTROPY
        and ratio >= FLOOD_MIN_SYN_ACK_RATIO
    ):
        return Classification(
            category="syn_flood",
            severity="high" if rate >= HIGH_FLOOD_RATE else "medium",
            reasons=[
                f"{rate:.0f} SYN packets per second",
                f"SYN/ACK ratio {ratio:.0f}, so handshakes mostly go unanswered",
                f"only a few destination ports hit (entropy {entropy:.1f})",
            ],
        )

    if entropy >= PORT_SCAN_MIN_ENTROPY and ratio >= SCAN_MIN_SYN_ACK_RATIO:
        high = entropy >= HIGH_SCAN_ENTROPY and rate >= HIGH_SCAN_RATE
        return Classification(
            category="port_scan",
            severity="high" if high else "medium",
            reasons=[
                f"many destination ports touched (entropy {entropy:.1f})",
                f"SYN/ACK ratio {ratio:.0f}, so most probes go unanswered",
                f"{rate:.1f} SYN packets per second",
            ],
        )

    return Classification(
        category="unknown",
        severity="low",
        reasons=["flagged as unusual by the detector but matches no known attack pattern"],
    )
