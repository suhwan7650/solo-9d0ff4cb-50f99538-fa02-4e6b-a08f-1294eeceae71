"""Tests for the process-wide receive-buffer budget and its concurrency rules."""
from __future__ import annotations

import socket
import threading

import pytest

import udp_probe
from udp_probe import BufferBudget, BudgetExceeded, BudgetTimeout


# A small, fast configuration whose two tiers fit easily in tiny budgets.
def _small_cfg(**over):
    base = dict(
        packet_count=200,
        skip_spec="20, 150-152",
        pause_ms=80,
        drain_quiet_ms=80,
        payload_bytes=256,
        small_request=65_536,
        large_request=262_144,
    )
    base.update(over)
    return udp_probe.ProbeConfig(**base)


@pytest.fixture
def tiny_budget():
    # Fresh budget per test, short wait so failures surface quickly.
    budget = udp_probe.reset_budget(2 * 1024 * 1024, acquire_timeout_ms=2_000)
    yield budget
    udp_probe.reset_budget(16 * 1024 * 1024, acquire_timeout_ms=120_000)


def test_default_budget_parses_env_sizes(monkeypatch):
    monkeypatch.setenv("UDP_RCVBUF_BUDGET_BYTES", "4m")
    assert udp_probe.default_budget_bytes() == 4 * 1024 * 1024
    monkeypatch.setenv("UDP_RCVBUF_BUDGET_BYTES", "1048576")
    assert udp_probe.default_budget_bytes() == 1_048_576
    monkeypatch.setenv("UDP_RCVBUF_BUDGET_BYTES", "2G")
    assert udp_probe.default_budget_bytes() == 2 * 1024**3
    monkeypatch.delenv("UDP_RCVBUF_BUDGET_BYTES", raising=False)
    assert udp_probe.default_budget_bytes() == udp_probe.DEFAULT_BUDGET_BYTES
    monkeypatch.setenv("UDP_RCVBUF_BUDGET_BYTES", "garbage")
    assert udp_probe.default_budget_bytes() == udp_probe.DEFAULT_BUDGET_BYTES


def test_preflight_names_tier_and_actual_size():
    budget = BufferBudget(10_000)
    with pytest.raises(BudgetExceeded) as info:
        budget.preflight(12_345, "大缓冲档")
    msg = str(info.value)
    assert "大缓冲档" in msg
    assert "12345" in msg
    assert "10000" in msg
    # A failed preflight reserves nothing.
    assert budget.used_bytes == 0
    assert budget.snapshot()["holders"] == []


def test_acquire_release_round_trip_and_snapshot():
    budget = BufferBudget(1_000)
    key = budget.acquire(300, "小缓冲档", run_id=7)
    snap = budget.snapshot()
    assert snap["used_bytes"] == 300
    assert snap["available_bytes"] == 700
    assert snap["holders"] == [
        {"key": key, "label": "小缓冲档", "bytes": 300, "run_id": 7}
    ]
    budget.release(key)
    assert budget.used_bytes == 0
    assert budget.available_bytes == 1_000
    # Releasing an unknown key is a safe no-op.
    budget.release(999_999)
    assert budget.used_bytes == 0


def test_acquire_blocks_then_wakes_on_release():
    budget = BufferBudget(1_000, acquire_timeout_ms=5_000)
    budget.acquire(800, "先到的轮次")
    started = threading.Event()
    acquired = threading.Event()

    def waiter():
        started.set()
        budget.acquire(400, "等待的轮次")
        acquired.set()

    t = threading.Thread(target=waiter, daemon=True)
    t.start()
    started.wait(1)
    assert not acquired.wait(0.3), "额度不足时不应拿到额度"
    # Release from the "other window": the waiter must now proceed.
    # Find and release the outstanding holder directly.
    holders = budget.snapshot()["holders"]
    assert len(holders) == 1
    budget.release(holders[0]["key"])
    assert acquired.wait(2), "归还额度后等待方应被唤醒"
    t.join(1)
    assert budget.used_bytes == 400


def test_acquire_timeout_raises_budget_timeout():
    budget = BufferBudget(1_000, acquire_timeout_ms=50)
    budget.acquire(900, "占满额度的轮次")
    with pytest.raises(BudgetTimeout) as info:
        budget.acquire(200, "等不到额度的轮次")
    assert "等不到额度的轮次" in str(info.value)
    assert budget.used_bytes == 900  # nothing leaked


def test_single_tier_over_budget_rejects_whole_round_before_sending(tiny_budget, monkeypatch):
    # A 2 MiB budget while both tier requests (read back ~128 KiB / ~416 KiB in
    # the clamped sandbox, doubled by the kernel) fit — so force the large tier
    # beyond the budget by shrinking the budget below its actual read-back.
    cfg = _small_cfg()
    # First learn the real clamped size the kernel gives the large request.
    sock, actual, _, _ = udp_probe._open_tier_socket(cfg.large_request)
    sock.close()
    udp_probe.reset_budget(actual - 1, acquire_timeout_ms=2_000)

    calls = {"sendto": 0}
    real_sendto = __import__("socket").socket.sendto

    def counting_sendto(self, *a, **k):
        calls["sendto"] += 1
        return real_sendto(self, *a, **k)

    monkeypatch.setattr(__import__("socket").socket, "sendto", counting_sendto)
    try:
        with pytest.raises(BudgetExceeded) as info:
            udp_probe.run_measurement(cfg)
        assert "大缓冲档" in str(info.value)
        assert str(actual) in str(info.value)
        assert calls["sendto"] == 0, "整轮退回时一个包都不能发出"
        # Preflight created sockets but reserved nothing.
        assert udp_probe.get_budget().used_bytes == 0
    finally:
        udp_probe.reset_budget(2 * 1024 * 1024, acquire_timeout_ms=2_000)


def test_concurrent_runs_share_budget_and_never_overcommit(tiny_budget):
    # Budget 2 MiB; each tier actually reserves the kernel read-back size
    # (128 KiB / 416 KiB under clamping here), so several full rounds can run at
    # once but total reservations must never exceed the budget.
    results: list[dict] = []
    errors: list[BaseException] = []
    lock = threading.Lock()
    peak = {"used": 0}
    real_acquire = BufferBudget.acquire

    def tracking_acquire(self, actual_bytes, label, run_id=None):
        key = real_acquire(self, actual_bytes, label, run_id)
        with lock:
            peak["used"] = max(peak["used"], self.used_bytes)
            assert self.used_bytes <= self.total_bytes
        return key

    import udp_probe as up
    orig = up.BufferBudget.acquire
    up.BufferBudget.acquire = tracking_acquire
    try:
        def runner():
            try:
                r = udp_probe.run_measurement(_small_cfg())
                with lock:
                    results.append(r)
            except BaseException as exc:  # noqa: BLE001 - record everything
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=runner, daemon=True) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
    finally:
        up.BufferBudget.acquire = orig

    assert not errors, f"并发轮次出现异常：{errors!r}"
    assert len(results) == 4
    for r in results:
        assert all(t["status"] == "ok" for t in r["tiers"])
        assert r["report_drop_delta"] in (True, False)
    assert peak["used"] <= tiny_budget.total_bytes
    assert peak["used"] > 0, "并发期间应当真实出现过并行占用"
    assert tiny_budget.used_bytes == 0, "全部结束后额度必须全部归还"
    assert tiny_budget.snapshot()["holders"] == []


def test_mid_round_failure_marks_tier_releases_quota_and_rerun_succeeds(tiny_budget, monkeypatch):
    cfg = _small_cfg()

    # Inject a failure inside the large tier after its socket exists.  Tag the
    # large tier's socket at creation, then fail the drop-reading seam only for
    # that exact socket object (identity matching avoids ephemeral-port reuse
    # races that port-based matching would suffer).
    tagged: list[socket.socket] = []
    real_open = udp_probe._open_tier_socket
    real_read = udp_probe._read_tier_drops

    def marking_open(request):
        sock, actual, mode, note = real_open(request)
        if request == cfg.large_request:
            tagged.append(sock)
        return sock, actual, mode, note

    def flaky_read(recv_sock, port, stage="baseline"):
        # Fail deterministically at the post-drain final read, i.e. after the
        # burst was actually sent and partially measured — a true mid-round
        # failure — never during the pre-send baseline polling.
        if stage == "final" and tagged and recv_sock is tagged[0]:
            raise RuntimeError("注入的中途故障")
        return real_read(recv_sock, port, stage)

    monkeypatch.setattr(udp_probe, "_open_tier_socket", marking_open)
    monkeypatch.setattr(udp_probe, "_read_tier_drops", flaky_read)

    result = udp_probe.run_measurement(cfg)
    small, large = result["tiers"]
    assert small["status"] == "ok", "未失败的档位应照常给出自己的套接字结果"
    assert large["status"] == "failed"
    assert "注入的中途故障" in large["error"]
    assert result["report_drop_delta"] is False
    assert result["drop_delta"] is None
    assert "中途失败" in result["verdict"]
    # Quota released even though the tier died.
    assert tiny_budget.used_bytes == 0
    assert tiny_budget.snapshot()["holders"] == []

    # Undo the fault and rerun: a fresh round must work end to end.
    monkeypatch.undo()
    rerun = udp_probe.run_measurement(cfg)
    assert all(t["status"] == "ok" for t in rerun["tiers"])
    assert rerun["report_drop_delta"] is True
    assert rerun["drop_delta"] == (
        rerun["tiers"][0]["kernel_drops"] - rerun["tiers"][1]["kernel_drops"]
    )
    assert tiny_budget.used_bytes == 0


def test_charge_uses_actual_readback_not_request(tiny_budget, monkeypatch):
    # The reservation must be charged from the kernel read-back (which is
    # typically 2x the request, and may be clamped), never from the request.
    cfg = _small_cfg()
    charged: list[int] = []
    real_acquire = BufferBudget.acquire

    def recording_acquire(self, actual_bytes, label, run_id=None):
        key = real_acquire(self, actual_bytes, label, run_id)
        charged.append(actual_bytes)
        return key

    monkeypatch.setattr(udp_probe.BufferBudget, "acquire", recording_acquire)
    result = udp_probe.run_measurement(cfg)

    actuals = [t["actual_bytes"] for t in result["tiers"]]
    assert sorted(charged) == sorted(actuals)
    for tier in result["tiers"]:
        # Linux accounts the doubled value; the point is charge == read-back.
        assert tier["actual_bytes"] != tier["requested_bytes"] or tier["buffer_mode"] == "force"
    assert tiny_budget.used_bytes == 0


def test_kernel_clamping_is_reported_in_tier_results(tiny_budget):
    cfg = _small_cfg(large_request=4 * 1024 * 1024)
    result = udp_probe.run_measurement(cfg)
    large = result["tiers"][1]
    # Without CAP_NET_ADMIN the force attempt fails and SO_RCVBUF is clamped.
    if large["buffer_mode"] == "hint":
        assert large["actual_bytes"] < cfg.large_request
        assert "rmem_max" in (large["buffer_note"] or "")
    else:  # environment with CAP_NET_ADMIN: force succeeds, no clamp
        assert large["actual_bytes"] >= cfg.large_request
    assert large["status"] == "ok"
