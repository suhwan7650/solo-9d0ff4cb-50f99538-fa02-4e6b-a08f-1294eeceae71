"""End-to-end checks of the web layer (no browser needed)."""
from __future__ import annotations

import app as webapp


def test_index_renders_form_and_buffer_hint():
    client = webapp.app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "开始实测" in body
    assert "漏发序号" in body
    assert "接收停读时长" in body
    assert "rmem_max" in body


def test_api_run_small_config_returns_two_tiers():
    client = webapp.app.test_client()
    resp = client.post(
        "/api/run",
        json={
            "packet_count": 200,
            "skip_spec": "20, 150-152",
            "pause_ms": 150,
            "payload_bytes": 256,
            "small_request": 65536,
            "large_request": 262144,
        },
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["config"]["skipped_count"] == 4
    assert len(data["tiers"]) == 2
    assert {t["label"] for t in data["tiers"]} == {"小缓冲档", "大缓冲档"}
    for tier in data["tiers"]:
        assert tier["sent"] == 196
        assert tier["balance"] == tier["kernel_drops"]
    assert isinstance(data["report_drop_delta"], bool)
    assert data["drop_delta"] == (
        data["tiers"][0]["kernel_drops"] - data["tiers"][1]["kernel_drops"]
        if data["report_drop_delta"] else None
    )


def test_api_rejects_out_of_range_skip():
    client = webapp.app.test_client()
    resp = client.post("/api/run", json={"packet_count": 50, "skip_spec": "999"})
    assert resp.status_code == 400
    assert "超出包数" in resp.get_json()["error"]
