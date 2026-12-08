import pandas as pd
import pytest

from sentrynet.validation.evaluate import evaluate, format_report, main
from tests.helpers import SCAN_SRC, normal_flows, scan_flows, train_model, with_ids


def _setup(tmp_path):
    model = train_model(tmp_path)

    normal_csv = tmp_path / "normal.csv"
    with_ids(normal_flows(400, seed=7)).to_csv(normal_csv, index=False)

    # The attack capture holds 10 scan flows plus 30 flows of ordinary background traffic.
    scan_csv = tmp_path / "scan.csv"
    capture = pd.concat(
        [scan_flows(10), with_ids(normal_flows(30, seed=8), src_ip="10.0.0.5")],
        ignore_index=True,
    )
    capture.to_csv(scan_csv, index=False)
    return str(model), str(normal_csv), str(scan_csv)


def test_reports_false_alarms_and_detection_rate(tmp_path):
    model, normal_csv, scan_csv = _setup(tmp_path)
    result = evaluate(model, normal_csv, {"port_scan": scan_csv}, attacker_ip=SCAN_SRC)

    assert result["normal"]["flows"] == 400
    assert result["normal"]["false_alarm_rate"] < 0.05
    assert result["attacks"]["port_scan"]["flows"] == 10
    assert result["attacks"]["port_scan"]["detection_rate"] == 1.0


def test_attacker_ip_filter_keeps_background_traffic_out_of_the_rate(tmp_path):
    model, normal_csv, scan_csv = _setup(tmp_path)

    filtered = evaluate(model, normal_csv, {"port_scan": scan_csv}, attacker_ip=SCAN_SRC)
    unfiltered = evaluate(model, normal_csv, {"port_scan": scan_csv})

    assert filtered["attacks"]["port_scan"]["flows"] == 10
    assert unfiltered["attacks"]["port_scan"]["flows"] == 40
    assert unfiltered["attacks"]["port_scan"]["detection_rate"] < 1.0


def test_missing_attacker_flows_is_an_error_not_a_zero(tmp_path):
    model, normal_csv, scan_csv = _setup(tmp_path)
    with pytest.raises(ValueError, match="no attack flows"):
        evaluate(model, normal_csv, {"port_scan": scan_csv}, attacker_ip="192.0.2.99")


def test_empty_normal_capture_is_an_error(tmp_path):
    model, _, scan_csv = _setup(tmp_path)
    empty = tmp_path / "empty.csv"
    pd.DataFrame(columns=["packet_count"]).to_csv(empty, index=False)
    with pytest.raises(ValueError, match="no flows"):
        evaluate(model, str(empty), {"port_scan": scan_csv})


def test_report_and_cli_output(tmp_path, capsys):
    model, normal_csv, scan_csv = _setup(tmp_path)
    main(
        [
            "--model", model,
            "--normal", normal_csv,
            "--attack", f"port_scan={scan_csv}",
            "--attacker-ip", SCAN_SRC,
        ]
    )
    out = capsys.readouterr().out
    assert "False alarms on normal traffic:" in out
    assert "port_scan: flagged 10 of 10 flows (100.0%)" in out


def test_cli_rejects_malformed_attack_argument(tmp_path):
    model, normal_csv, _ = _setup(tmp_path)
    with pytest.raises(SystemExit):
        main(["--model", model, "--normal", normal_csv, "--attack", "no-equals-sign"])


def test_format_report_lists_every_attack():
    result = {
        "normal": {"flows": 100, "false_alarms": 2, "false_alarm_rate": 0.02},
        "attacks": {
            "port_scan": {"flows": 10, "flagged": 9, "detection_rate": 0.9},
            "syn_flood": {"flows": 20, "flagged": 20, "detection_rate": 1.0},
        },
    }
    report = format_report(result)
    assert "2 of 100 flows (2.0%)" in report
    assert "port_scan: flagged 9 of 10 flows (90.0%)" in report
    assert "syn_flood: flagged 20 of 20 flows (100.0%)" in report
