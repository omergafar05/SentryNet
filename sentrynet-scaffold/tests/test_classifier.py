import json

from sentrynet.triage.classifier import classify


def _flow(entropy, rate, ratio):
    return {"dst_port_entropy": entropy, "connection_rate": rate, "syn_ack_ratio": ratio}


def test_fast_wide_scan_is_high_severity_port_scan():
    result = classify(_flow(entropy=8.5, rate=80.0, ratio=400.0))
    assert result.category == "port_scan"
    assert result.severity == "high"


def test_slow_narrow_scan_is_medium_severity_port_scan():
    result = classify(_flow(entropy=4.0, rate=5.0, ratio=20.0))
    assert result.category == "port_scan"
    assert result.severity == "medium"


def test_heavy_syn_flood_is_high_severity():
    result = classify(_flow(entropy=0.15, rate=350.0, ratio=1750.0))
    assert result.category == "syn_flood"
    assert result.severity == "high"


def test_moderate_syn_flood_is_medium_severity():
    result = classify(_flow(entropy=0.2, rate=60.0, ratio=60.0))
    assert result.category == "syn_flood"
    assert result.severity == "medium"


def test_fast_scan_across_many_ports_is_not_called_a_flood():
    # High SYN rate, but spread over many ports, so it is a scan.
    assert classify(_flow(entropy=9.0, rate=200.0, ratio=300.0)).category == "port_scan"


def test_unusual_but_unmatched_flow_is_unknown_low():
    result = classify(_flow(entropy=0.5, rate=0.3, ratio=1.0))
    assert result.category == "unknown"
    assert result.severity == "low"


def test_missing_or_bad_values_do_not_crash():
    assert classify({}).category == "unknown"
    assert classify({"dst_port_entropy": None, "connection_rate": "n/a"}).category == "unknown"
    assert classify(_flow(float("nan"), float("nan"), float("nan"))).category == "unknown"


def test_every_classification_explains_itself_and_serializes():
    for flow in (_flow(8.5, 80, 400), _flow(0.1, 350, 1750), _flow(0.5, 0.3, 1.0)):
        result = classify(flow)
        assert result.reasons
        json.dumps(result.to_dict())
