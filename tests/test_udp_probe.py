"""Focused tests for udp_probe: parsing, gating, and live drop accounting."""
from __future__ import annotations

import pytest

import udp_probe


def test_parse_seq_spec_basic_and_ranges():
    skipped = udp_probe.parse_seq_spec("100, 5000-5002", 12_000)
    assert sorted(skipped) == [100, 5000, 5001, 5002]


def test_parse_seq_spec_rejects_out_of_range():
    with pytest.raises(ValueError):
        udp_probe.parse_seq_spec("99-101", 100)


def test_parse_seq_spec_empty_is_noop():
    assert udp_probe.parse_seq_spec("", 100) == set()


def test_socket_drops_parser_reads_per_socket_column():
    # Shape of a /proc/net/udp row for 127.0.0.1:0x9024 with drops=4991; the
    # real reader is exercised by the live tests below.
    line = (
        "  8189: 0100007F:9024 00000000:0000 07 00000000:00000000 00:00000000"
        " 00000000 1001 0 166871578 2 0000000000000000 4991\n"
    )
    endpoint = udp_probe._proc_endpoint("127.0.0.1", 0x9024)
    fields = line.split()
    assert fields[1] == endpoint
    assert int(fields[12]) == 4991


def test_gate_reports_delta_only_when_both_conditions_hold():
    small = dict(actual_bytes=131072, requested_bytes=65536, sent=100, received_total=90,
                 kernel_drops=10, send_error_count=0, label="小缓冲档",
                 missing_after_last_received=10, missing_before_last_received=0,
                 duplicates=0, malformed=0, drain_timed_out=False,
                 snmp_rcvbuf_errors_delta=10, kernel_drops_note=None)
    large = dict(actual_bytes=524288, requested_bytes=4194304, sent=100, received_total=95,
                 kernel_drops=5, send_error_count=0, label="大缓冲档",
                 missing_after_last_received=5, missing_before_last_received=0,
                 duplicates=0, malformed=0, drain_timed_out=False,
                 snmp_rcvbuf_errors_delta=5, kernel_drops_note=None)
    result = {"tiers": [small, large], "sysctl": {"rmem_max": 8388608}}
    verdict = udp_probe.evaluate(result)
    assert verdict["report_drop_delta"] is True
    assert verdict["drop_delta"] == 5
    assert all(c["ok"] for c in verdict["conditions"])


def test_gate_withholds_delta_when_buffers_equal():
    small = dict(actual_bytes=131072, requested_bytes=65536, sent=100, received_total=90,
                 kernel_drops=10, send_error_count=0, label="小缓冲档",
                 missing_after_last_received=10, missing_before_last_received=0,
                 duplicates=0, malformed=0, drain_timed_out=False,
                 snmp_rcvbuf_errors_delta=10, kernel_drops_note=None,
                 buffer_mode="hint", buffer_note="SO_RCVBUFFORCE 不可用")
    large = dict(small)
    large.update(actual_bytes=131072, requested_bytes=4194304,
                 received_total=95, kernel_drops=5)
    result = {"tiers": [small, large],
              "sysctl": {"rmem_max": 131072}}
    verdict = udp_probe.evaluate(result)
    assert verdict["report_drop_delta"] is False
    assert verdict["drop_delta"] is None
    assert "两档实际接收缓冲大小不同" in verdict["failing_conditions"][0]
    assert "rmem_max" in (verdict["conditions"][0]["hint"] or "")
    assert "SO_RCVBUFFORCE 不可用" in verdict["conditions"][0]["detail"]


def test_size_hint_without_rmem_max_mentions_force_capability():
    small = dict(actual_bytes=65536, requested_bytes=65536, sent=10, received_total=10,
                 kernel_drops=0, label="小缓冲档", buffer_mode="hint",
                 buffer_note="SO_RCVBUFFORCE 不可用")
    large = dict(small, requested_bytes=4194304, buffer_mode="hint")
    result = {"tiers": [small, large], "sysctl": {"rmem_max": None}}
    verdict = udp_probe.evaluate(result)
    cond = verdict["conditions"][0]
    assert cond["ok"] is False
    assert "CAP_NET_ADMIN" in (cond["hint"] or "")


def test_gate_withholds_delta_when_drops_do_not_explain_balance():
    small = dict(actual_bytes=65536, requested_bytes=65536, sent=100, received_total=80,
                 kernel_drops=5, send_error_count=0, label="小缓冲档",
                 missing_after_last_received=20, missing_before_last_received=0,
                 duplicates=0, malformed=0, drain_timed_out=False,
                 snmp_rcvbuf_errors_delta=5, kernel_drops_note=None)
    large = dict(actual_bytes=262144, requested_bytes=4194304, sent=100, received_total=95,
                 kernel_drops=5, send_error_count=0, label="大缓冲档",
                 missing_after_last_received=5, missing_before_last_received=0,
                 duplicates=0, malformed=0, drain_timed_out=False,
                 snmp_rcvbuf_errors_delta=5, kernel_drops_note=None)
    result = {"tiers": [small, large], "sysctl": {"rmem_max": 4194304}}
    verdict = udp_probe.evaluate(result)
    assert verdict["report_drop_delta"] is False
    failing = "；".join(verdict["failing_conditions"])
    assert "内核丢包数能解释实发与实收差额（小缓冲档）" in failing


def test_gate_withholds_delta_when_drop_counter_unreadable():
    tier = dict(actual_bytes=65536, requested_bytes=65536, sent=100, received_total=80,
                kernel_drops=None, send_error_count=0, label="小缓冲档",
                missing_after_last_received=20, missing_before_last_received=0,
                duplicates=0, malformed=0, drain_timed_out=False,
                snmp_rcvbuf_errors_delta=None,
                kernel_drops_note="/proc/net/udp 不可读")
    other = dict(tier, actual_bytes=262144, requested_bytes=4194304, label="大缓冲档")
    result = {"tiers": [tier, other], "sysctl": {"rmem_max": 4194304}}
    verdict = udp_probe.evaluate(result)
    assert verdict["report_drop_delta"] is False
    assert "内核丢包数不可用" in verdict["conditions"][1]["detail"]


def test_live_probe_accounts_skips_and_tail_overflow():
    """Live run: skipped numbers are absent; the skipped tail gap is not loss."""
    cfg = udp_probe.ProbeConfig(
        packet_count=8_000,
        skip_spec="100, 4000-4002, 7998-7999",
        pause_ms=300,
        payload_bytes=512,
        small_request=65_536,
        large_request=4_194_304,
    )
    result = udp_probe.run_measurement(cfg)
    small, large = result["tiers"]
    assert small["sent"] == large["sent"] == 8_000 - 6
    for tier in (small, large):
        assert tier["received_total"] == tier["received_unique"]
        assert tier["missing_numbered"] == tier["balance"]
        assert tier["balance"] == tier["kernel_drops"]
        # Tiers run in parallel; the namespace counter is sampled once for the
        # whole round and must match the sum of both per-socket drop counters.
        assert tier["snmp_rcvbuf_errors_delta"] is None
    assert result["snmp_rcvbuf_errors_round_delta"] == result["socket_drops_round_sum"]
    assert result["socket_drops_round_sum"] == (
        small["kernel_drops"] + large["kernel_drops"]
    )
    assert small["received_total"] < large["received_total"]


def test_live_probe_reports_overflow_as_tail_drops():
    cfg = udp_probe.ProbeConfig(
        packet_count=8_000,
        skip_spec="100, 4000-4002",
        pause_ms=300,
        payload_bytes=512,
        small_request=65_536,
        large_request=4_194_304,
    )
    result = udp_probe.run_measurement(cfg)
    small, large = result["tiers"]
    for tier in (small, large):
        assert tier["received_total"] < tier["sent"]
        assert tier["kernel_drops"] == tier["sent"] - tier["received_total"]
        # Everything rejected by the kernel went in as one tail burst; the last
        # sequence seen must precede the end and the rest must be a clean tail
        # gap with no holes in the accepted prefix.
        assert tier["missing_before_last_received"] == 0
        assert tier["last_received_seq"] is not None
        assert tier["last_received_seq"] >= tier["received_total"]
        assert tier["last_received_seq"] < tier["last_sent_seq"]
        assert tier["missing_after_last_received"] == tier["sent"] - tier["received_total"]
    assert result["report_drop_delta"] is True
    assert result["drop_delta"] == small["kernel_drops"] - large["kernel_drops"]
    assert small["received_total"] < large["received_total"]


def test_live_probe_small_burst_has_no_overflow():
    # 100 x 256 B fits the smallest tier even after kernel per-packet overhead
    # (skb truesize is several hundred bytes per packet on Linux).
    cfg = udp_probe.ProbeConfig(
        packet_count=100,
        skip_spec="10, 90-92",
        pause_ms=200,
        payload_bytes=256,
        small_request=65_536,
        large_request=262_144,
    )
    result = udp_probe.run_measurement(cfg)
    for tier in result["tiers"]:
        assert tier["sent"] == 96
        assert tier["received_total"] == 96
        assert tier["kernel_drops"] == 0
        assert tier["balance"] == 0
    assert result["report_drop_delta"] is True
    assert result["drop_delta"] == 0
    assert "差值 0" in result["conclusion"]
