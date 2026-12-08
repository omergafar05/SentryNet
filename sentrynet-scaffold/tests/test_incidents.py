import json

import pandas as pd

from sentrynet.triage.incidents import append_log, build_incidents, main
from tests.fakes import FailingClient, FakeClient
from tests.helpers import SCAN_SRC, normal_flows, scan_flows, train_model, with_ids

LLM_REPLY = json.dumps(
    {
        "summary": "One host probed many ports on 10.0.0.2.",
        "likely_attack_type": "port_scan",
        "severity": "medium",
    }
)


def _setup(tmp_path):
    model_path = train_model(tmp_path)
    flows = pd.concat([with_ids(normal_flows(20, seed=1)), scan_flows(1)], ignore_index=True)
    csv_path = tmp_path / "flows.csv"
    flows.to_csv(csv_path, index=False)
    return str(model_path), str(csv_path)


def test_incident_for_a_scan_has_category_severity_and_template_summary(tmp_path):
    model, csv = _setup(tmp_path)
    incidents = build_incidents(model, csv, use_llm=False)

    top = incidents[0]
    assert top["src_ip"] == SCAN_SRC
    assert top["category"] == "port_scan"
    assert top["severity"] == "high"
    assert top["summary_source"] == "template"
    assert top["llm_severity"] is None
    assert top["window_start_utc"] is not None
    assert {"id", "reasons", "summary", "features", "anomaly_score"} <= set(top)
    json.dumps(incidents)  # must be JSON-ready


def test_llm_summary_is_used_but_severity_stays_rule_based(tmp_path):
    model, csv = _setup(tmp_path)
    incidents = build_incidents(model, csv, client=FakeClient(LLM_REPLY))

    top = incidents[0]
    assert top["summary_source"] == "llm"
    assert top["summary"] == "One host probed many ports on 10.0.0.2."
    assert top["llm_severity"] == "medium"
    assert top["severity"] == "high"  # the classifier's rating is the source of truth


def test_llm_failure_falls_back_to_template(tmp_path):
    model, csv = _setup(tmp_path)
    incidents = build_incidents(model, csv, client=FailingClient())
    assert incidents[0]["summary_source"] == "template"


def test_append_log_skips_incidents_already_logged(tmp_path):
    model, csv = _setup(tmp_path)
    incidents = build_incidents(model, csv, use_llm=False)
    log = tmp_path / "logs" / "incidents.jsonl"

    first = append_log(incidents, log)
    second = append_log(incidents, log)

    lines = log.read_text().splitlines()
    assert first == len(incidents) and first > 0
    assert second == 0
    assert len(lines) == first
    assert "logged_at" in json.loads(lines[0])


def test_main_prints_json_and_writes_the_log(tmp_path, capsys):
    model, csv = _setup(tmp_path)
    log = tmp_path / "incidents.jsonl"
    main([csv, "--model", model, "--no-llm", "--log", str(log)])

    captured = capsys.readouterr()
    assert any(i["src_ip"] == SCAN_SRC for i in json.loads(captured.out))
    assert "Logged" in captured.err
    assert log.exists()
