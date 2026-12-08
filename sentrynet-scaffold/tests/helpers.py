"""Shared setup for tests that need a trained model and a flow CSV."""

import numpy as np
import pandas as pd

from sentrynet.detection.detector import AnomalyDetector

SCAN_SRC = "10.0.0.66"


def normal_flows(n, seed):
    rng = np.random.default_rng(seed)
    return pd.DataFrame(
        {
            "packet_count": rng.integers(5, 60, n),
            "avg_packet_size": rng.normal(600, 100, n),
            "byte_rate": rng.normal(4000, 800, n),
            "dst_port_entropy": rng.uniform(0.0, 1.0, n),
            "connection_rate": rng.uniform(0.0, 0.6, n),
            "syn_ack_ratio": rng.uniform(0.5, 1.5, n),
        }
    )


def scan_flows(n, src_ip=SCAN_SRC, window=1001):
    return pd.DataFrame(
        {
            "packet_count": [400] * n,
            "avg_packet_size": [60.0] * n,
            "byte_rate": [4800.0] * n,
            "dst_port_entropy": [8.5] * n,
            "connection_rate": [80.0] * n,
            "syn_ack_ratio": [400.0] * n,
            "window": [window] * n,
            "src_ip": [src_ip] * n,
            "dst_ip": ["10.0.0.2"] * n,
        }
    )


def with_ids(flows, window=1000, src_ip="10.0.0.5"):
    flows = flows.copy()
    flows["window"] = window
    flows["src_ip"] = src_ip
    flows["dst_ip"] = "10.0.0.2"
    return flows


def train_model(tmp_path, seed=0):
    model_path = tmp_path / "model.joblib"
    AnomalyDetector().fit(normal_flows(300, seed=seed)).save(model_path)
    return model_path
