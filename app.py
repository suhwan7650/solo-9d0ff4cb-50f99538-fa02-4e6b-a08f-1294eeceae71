"""Small web UI around udp_probe.run_measurement."""
from __future__ import annotations

import dataclasses

from flask import Flask, jsonify, render_template, request

import udp_probe

app = Flask(__name__)
app.json.ensure_ascii = False

DEFAULTS = udp_probe.ProbeConfig()


def _config_from_request(payload: dict) -> udp_probe.ProbeConfig:
    def pick(key: str, default: int) -> int:
        raw = payload.get(key, default)
        if isinstance(raw, bool) or raw is None:
            return default
        if isinstance(raw, int):
            return raw
        text = str(raw).strip()
        if text == "":
            return default
        if not text.lstrip("+-").isdigit():
            raise ValueError(f"{key} 必须是整数")
        return int(text)

    cfg = udp_probe.ProbeConfig(
        packet_count=pick("packet_count", DEFAULTS.packet_count),
        skip_spec=str(payload.get("skip_spec", DEFAULTS.skip_spec)),
        pause_ms=pick("pause_ms", DEFAULTS.pause_ms),
        drain_quiet_ms=pick("drain_quiet_ms", DEFAULTS.drain_quiet_ms),
        drain_timeout_ms=pick("drain_timeout_ms", DEFAULTS.drain_timeout_ms),
        small_request=pick("small_request", DEFAULTS.small_request),
        large_request=pick("large_request", DEFAULTS.large_request),
        payload_bytes=pick("payload_bytes", DEFAULTS.payload_bytes),
    )
    return cfg.validate()


@app.get("/")
def index():
    return render_template(
        "index.html",
        defaults=dataclasses.asdict(DEFAULTS),
        rmem_max=udp_probe.read_sysctl("net.core.rmem_max"),
        budget=udp_probe.get_budget().snapshot(),
    )


@app.get("/api/budget")
def api_budget():
    """Live receive-buffer budget: total, used/available bytes and holders."""
    return jsonify(udp_probe.get_budget().snapshot())


@app.post("/api/run")
def api_run():
    payload = request.get_json(silent=True) or request.form.to_dict()
    try:
        cfg = _config_from_request(payload)
        result = udp_probe.run_measurement(cfg)
    except udp_probe.BudgetExceeded as exc:
        # A single tier alone overran the budget: the whole round was rejected
        # before sending; the message names the tier and its actual size.
        return jsonify({"error": str(exc), "error_type": "budget_exceeded",
                        "budget": udp_probe.get_budget().snapshot()}), 400
    except udp_probe.BudgetTimeout as exc:
        # Quota never freed up within the configured wait window.
        return jsonify({"error": str(exc), "error_type": "budget_timeout",
                        "budget": udp_probe.get_budget().snapshot()}), 503
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(result)


@app.get("/healthz")
def healthz():
    return jsonify({"ok": True})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, threaded=True)
