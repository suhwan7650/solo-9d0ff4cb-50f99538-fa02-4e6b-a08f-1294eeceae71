"""Loopback UDP receive-buffer probe.

The module is deliberately free of Flask so it can be exercised from tests
and from a plain Python process as well as from the web app.
"""

from __future__ import annotations

import contextlib
import os
import random
import re
import select
import socket
import struct
import threading
import time
import weakref
from dataclasses import dataclass

MAGIC = 0x55445042  # "UDPB"
HEADER = struct.Struct("<QII")  # run id, sequence number, magic
LOOPBACK = "127.0.0.1"
MAX_PACKETS = 200_000
# SO_RCVBUFFORCE bypasses net.core.rmem_max but needs CAP_NET_ADMIN.  Python
# does not always export the constant (32 on Linux).
SO_RCVBUFFORCE = getattr(socket, "SO_RCVBUFFORCE", 32)

# Default total receive-buffer budget for one process instance.  Overridable
# via the UDP_RCVBUF_BUDGET_BYTES environment variable ("16m", "8388608", ...).
DEFAULT_BUDGET_BYTES = 16 * 1024 * 1024
# When the budget is momentarily exhausted, wait up to this long for quota to
# be returned by other runs before giving up on the round.
DEFAULT_ACQUIRE_TIMEOUT_MS = 120_000
_SIZE_SUFFIXES = {"k": 1024, "m": 1024**2, "g": 1024**3}


class BudgetError(Exception):
    """Base class for receive-buffer budget failures."""


class BudgetExceeded(BudgetError):
    """A single tier's actual buffer alone is larger than the whole budget."""


class BudgetTimeout(BudgetError):
    """Quota did not become available within the configured wait time."""


def _parse_size_text(raw: str) -> int:
    text = str(raw).strip().lower()
    multiplier = 1
    if text and text[-1] in _SIZE_SUFFIXES:
        multiplier = _SIZE_SUFFIXES[text[-1]]
        text = text[:-1].strip()
    return int(text) * multiplier


def default_budget_bytes() -> int:
    raw = os.environ.get("UDP_RCVBUF_BUDGET_BYTES", "").strip()
    if not raw:
        return DEFAULT_BUDGET_BYTES
    try:
        value = _parse_size_text(raw)
    except ValueError:
        return DEFAULT_BUDGET_BYTES
    return value if value > 0 else DEFAULT_BUDGET_BYTES


def default_acquire_timeout_ms() -> int:
    raw = os.environ.get("UDP_RCVBUF_ACQUIRE_TIMEOUT_MS", "").strip()
    if not raw:
        return DEFAULT_ACQUIRE_TIMEOUT_MS
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_ACQUIRE_TIMEOUT_MS
    return value if value >= 0 else DEFAULT_ACQUIRE_TIMEOUT_MS


class BufferBudget:
    """Process-wide accounting of bytes reserved by live receive sockets.

    Reservations are made in bytes of the *actual* kernel read-back buffer
    (``getsockopt(SO_RCVBUF)``), never of the requested value, because the
    kernel may clamp requests.  A reservation is released only once the owning
    socket has been closed.  All state is guarded by one lock and every state
    change wakes waiters, so several browser windows can contend safely.
    """

    def __init__(self, total_bytes: int, acquire_timeout_ms: int = DEFAULT_ACQUIRE_TIMEOUT_MS):
        if total_bytes <= 0:
            raise ValueError("接收缓冲总预算必须为正数")
        if acquire_timeout_ms < 0:
            raise ValueError("等待额度超时不能为负")
        self.total_bytes = total_bytes
        self.acquire_timeout_ms = acquire_timeout_ms
        self._used = 0
        self._cond = threading.Condition()
        # Each holder maps an opaque key -> (label, bytes, run_id); it doubles
        # as the diagnostic shown on the web page.
        self._holders: dict[int, tuple[str, int, int | None]] = {}
        self._next_key = 1

    @property
    def used_bytes(self) -> int:
        with self._cond:
            return self._used

    @property
    def available_bytes(self) -> int:
        with self._cond:
            return self.total_bytes - self._used

    def snapshot(self) -> dict:
        with self._cond:
            return {
                "total_bytes": self.total_bytes,
                "used_bytes": self._used,
                "available_bytes": self.total_bytes - self._used,
                "acquire_timeout_ms": self.acquire_timeout_ms,
                "holders": [
                    {"key": key, "label": label, "bytes": size, "run_id": run_id}
                    for key, (label, size, run_id) in sorted(self._holders.items())
                ],
            }

    def preflight(self, actual_bytes: int, label: str) -> None:
        """Reject a tier before sending if it alone cannot ever fit."""
        if actual_bytes > self.total_bytes:
            raise BudgetExceeded(
                f"{label}的实际接收缓冲 {actual_bytes} 字节已超过本实例总预算 "
                f"{self.total_bytes} 字节（按 Linux 读回的实际 SO_RCVBUF 计），"
                "发包前退回整轮；请调小该档请求值或调大总预算。"
            )

    def acquire(self, actual_bytes: int, label: str, run_id: int | None = None) -> int:
        """Reserve ``actual_bytes``; wait while the budget is momentarily full."""
        deadline = time.monotonic() + self.acquire_timeout_ms / 1000.0
        with self._cond:
            self.preflight(actual_bytes, label)
            while self._used + actual_bytes > self.total_bytes:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise BudgetTimeout(
                        f"等待接收缓冲额度超时（{self.acquire_timeout_ms} ms）："
                        f"{label}需要 {actual_bytes} 字节，当前已占用 {self._used} / "
                        f"{self.total_bytes} 字节。其它轮次的套接字关闭后会归还额度，请稍后重试。"
                    )
                self._cond.wait(timeout=remaining)
            key = self._next_key
            self._next_key += 1
            self._used += actual_bytes
            self._holders[key] = (label, actual_bytes, run_id)
            self._cond.notify_all()
            return key

    def release(self, key: int) -> None:
        with self._cond:
            holder = self._holders.pop(key, None)
            if holder is not None:
                self._used -= holder[1]
                self._cond.notify_all()

    @contextlib.contextmanager
    def reserve(self, actual_bytes: int, label: str, run_id: int | None = None):
        key = self.acquire(actual_bytes, label, run_id)
        try:
            yield key
        finally:
            self.release(key)


class RoundGate:
    """Coordination for the two parallel tiers of one measurement round.

    The namespace-wide ``Udp.RcvbufErrors`` counter cannot be attributed to a
    single socket, so it is sampled once around the whole round and compared
    against the *sum* of the two per-socket drop counters.
    """

    def __init__(self) -> None:
        self.snmp_before: int | None = None
        self.snmp_after: int | None = None

    @property
    def snmp_delta(self) -> int | None:
        if self.snmp_before is None or self.snmp_after is None:
            return None
        return self.snmp_after - self.snmp_before


@dataclass
class ProbeConfig:
    packet_count: int = 12_000
    skip_spec: str = "100, 5000-5002"
    pause_ms: int = 1_200
    drain_quiet_ms: int = 400
    drain_timeout_ms: int = 10_000
    small_request: int = 64 * 1024          # 64 KiB requested
    large_request: int = 4 * 1024 * 1024    # 4 MiB requested
    payload_bytes: int = 512

    def validate(self) -> "ProbeConfig":
        if not 1 <= self.packet_count <= MAX_PACKETS:
            raise ValueError(f"包数必须在 1..{MAX_PACKETS}")
        if not 16 <= self.payload_bytes <= 65_000:
            raise ValueError("载荷长度必须在 16..65000 字节")
        if not 0 <= self.pause_ms <= 120_000:
            raise ValueError("停读时长必须在 0..120000 毫秒")
        if not 50 <= self.drain_quiet_ms <= 10_000:
            raise ValueError("排空静默窗口必须在 50..10000 毫秒")
        if not 1_000 <= self.drain_timeout_ms <= 120_000:
            raise ValueError("排空超时必须 >= 1000 毫秒")
        for name, value in (
            ("小缓冲请求", self.small_request),
            ("大缓冲请求", self.large_request),
        ):
            if not 1 * 1024 <= value <= 64 * 1024 * 1024:
                raise ValueError(f"{name}必须在 1 KiB..64 MiB")
        # Parse eagerly so bad input is rejected before any socket is created.
        parse_seq_spec(self.skip_spec, self.packet_count)
        return self

    @property
    def small_kib(self) -> int:
        return self.small_request // 1024

    @property
    def large_kib(self) -> int:
        return self.large_request // 1024


def parse_seq_spec(spec: str, packet_count: int) -> set[int]:
    """Parse '1-3, 7, 20-22' into a set of 1-based sequence numbers."""
    text = (spec or "").strip()
    if not text:
        return set()
    skipped: set[int] = set()
    for token in re.split(r"[,，\s]+", text):
        if not token:
            continue
        m = re.fullmatch(r"(\d+)(?:-(\d+))?", token)
        if not m:
            raise ValueError(f"无法识别的漏发序号片段：{token!r}（示例：100, 5000-5002）")
        first = int(m.group(1))
        last = int(m.group(2)) if m.group(2) is not None else first
        if first < 1 or last < 1 or first > last:
            raise ValueError(f"漏发序号区间无效：{token!r}")
        if last > packet_count:
            raise ValueError(f"漏发序号 {last} 超出包数 {packet_count}")
        skipped.update(range(first, last + 1))
    return skipped


def _proc_endpoint(ip: str, port: int) -> str:
    # /proc/net/udp prints IPv4 addresses as little-endian hex, e.g. 127.0.0.1
    # becomes 0100007F.
    raw = socket.inet_aton(ip)
    return bytes(reversed(raw)).hex().upper() + ":%04X" % port


def read_socket_drops(port: int, ip: str = LOOPBACK) -> tuple[int | None, str | None]:
    """Return the per-socket kernel drop counter from /proc/net/udp.

    The counter lives only while the socket exists; callers must read it before
    closing the socket.
    """
    endpoint = _proc_endpoint(ip, port)
    try:
        with open("/proc/net/udp", "r", encoding="ascii") as fh:
            lines = fh.readlines()
    except OSError as exc:
        return None, f"/proc/net/udp 不可读：{exc}"
    for line in lines[1:]:
        fields = line.split()
        if len(fields) >= 13 and fields[1] == endpoint:
            try:
                return int(fields[12]), None
            except ValueError:
                return None, f"/proc/net/udp 丢包列不是整数：{fields[12]!r}"
    return None, f"/proc/net/udp 中未找到套接字 {endpoint}"


def read_udp_rcvbuf_errors() -> int | None:
    """Namespace-wide UDP RcvbufErrors counter from /proc/net/snmp."""
    try:
        with open("/proc/net/snmp", "r", encoding="ascii") as fh:
            lines = fh.readlines()
    except OSError:
        return None
    for idx, line in enumerate(lines):
        if line.startswith("Udp:"):
            names = line.split()[1:]
            if idx + 1 >= len(lines):
                return None
            values = lines[idx + 1].split()[1:]
            if "RcvbufErrors" in names and len(values) == len(names):
                try:
                    return int(values[names.index("RcvbufErrors")])
                except ValueError:
                    return None
    return None


def read_sysctl(name: str) -> int | None:
    try:
        with open("/proc/sys/" + name.replace(".", "/"), "r", encoding="ascii") as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        return None


def _build_packet(run_id: int, seq: int, payload_bytes: int) -> bytes:
    filler = bytes(payload_bytes - HEADER.size)
    return HEADER.pack(run_id, seq, MAGIC) + filler


def _set_rcvbuf(sock: socket.socket, request: int) -> tuple[int, str, str | None]:
    """Apply a receive-buffer size and return (actual, mode, note).

    SO_RCVBUFFORCE needs CAP_NET_ADMIN but ignores net.core.rmem_max.  Without
    the capability we fall back to SO_RCVBUF, which the kernel silently clamps
    to rmem_max; the read-back value is what the measurement must use.
    """
    note = None
    mode = "force"
    try:
        sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, request)
    except OSError as exc:
        mode = "hint"
        note = f"SO_RCVBUFFORCE 不可用（{exc}），已退回 SO_RCVBUF 并受 rmem_max 截断"
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, request)
    actual = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    return actual, mode, note


def _read_tier_drops(
    recv_sock: socket.socket, port: int, stage: str = "baseline"
) -> tuple[int | None, str | None]:
    """Per-socket drop read kept as a separate seam so tests can patch it.

    ``stage`` is "baseline" for the pre-send read and "final" for the read
    taken after the drain, which lets failure-injection tests target a
    deterministic point in the middle of the measurement.
    """
    return read_socket_drops(port)


# Sockets already closed by this module.  socket.socket is a built-in type and
# cannot carry arbitrary attributes, so a WeakSet tracks identity without keeping
# dead objects alive (and without risking an FD-recycle double close).
_CLOSED_SOCKETS: "weakref.WeakSet[socket.socket]" = weakref.WeakSet()
_CLOSED_LOCK = threading.Lock()


def _open_tier_socket(request: int) -> tuple[socket.socket, int, str, str | None]:
    """Create a receive socket and read back its actual kernel buffer size.

    No traffic has been sent at this point, so a round that violates the budget
    can still be rejected cleanly before any packet leaves the sender.
    """
    recv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    with _CLOSED_LOCK:
        _CLOSED_SOCKETS.discard(recv_sock)
    actual, buffer_mode, buffer_note = _set_rcvbuf(recv_sock, request)
    return recv_sock, actual, buffer_mode, buffer_note


def _close_once(recv_sock: socket.socket) -> None:
    with _CLOSED_LOCK:
        already = recv_sock in _CLOSED_SOCKETS
        if not already:
            _CLOSED_SOCKETS.add(recv_sock)
    if not already:
        with contextlib.suppress(OSError):
            recv_sock.close()


def _run_tier(
    label: str,
    request: int,
    items: list[tuple[int, bytes]],
    cfg: ProbeConfig,
    run_id: int,
    budget: BufferBudget,
    recv_sock: socket.socket,
    actual: int,
    buffer_mode: str,
    buffer_note: str | None,
    round_gate: "RoundGate | None" = None,
) -> dict:
    # Reserve against the *read-back* actual size before sending anything.  If
    # the budget is momentarily exhausted this waits for other runs to close
    # their sockets; the reservation is released only after this socket closes.
    holder_key = budget.acquire(actual, label, run_id)
    try:
        recv_sock.bind((LOOPBACK, 0))
        port = recv_sock.getsockname()[1]

        # The socket row appears in /proc/net/udp only once the socket exists;
        # wait for it, then take the drop baseline from that real row.
        for _ in range(50):
            if _read_tier_drops(recv_sock, port)[0] is not None:
                break
            time.sleep(0.002)
        drops_before, drops_note = _read_tier_drops(recv_sock, port)
        # RcvbufErrors is namespace-wide, not per socket.  When tiers run in
        # parallel each tier's window would cover the other tier's drops too, so
        # the meaningful number is sampled once for the whole round (RoundGate);
        # the per-tier field is retained as null in that case.
        snmp_before = read_udp_rcvbuf_errors() if round_gate is None else None

        stats: dict = {
            "received_total": 0,
            "malformed": 0,
            "seq_counts": {},
            "drain_timed_out": False,
        }
        send_done = threading.Event()
        pause_s = cfg.pause_ms / 1000.0
        quiet_s = cfg.drain_quiet_ms / 1000.0
        timeout_s = cfg.drain_timeout_ms / 1000.0

        recv_sock.setblocking(False)

        def reader() -> None:
            # The "stop reading" window starts when the burst has been fully
            # sent, so every packet is offered to a socket that is not being
            # read; only then do we drain whatever survived.
            if not send_done.wait(timeout=timeout_s):
                stats["drain_timed_out"] = True
                return
            if pause_s:
                time.sleep(pause_s)
            drain_started = time.perf_counter()
            last_packet = drain_started
            while True:
                now = time.perf_counter()
                if (now - last_packet) >= quiet_s:
                    break
                if now - drain_started >= timeout_s:
                    stats["drain_timed_out"] = True
                    break
                try:
                    ready, _, _ = select.select([recv_sock], [], [], 0.002)
                except OSError:
                    break
                if not ready:
                    continue
                while True:
                    try:
                        data = recv_sock.recv(65536)
                    except BlockingIOError:
                        break
                    except OSError:
                        break
                    now = time.perf_counter()
                    last_packet = now
                    if len(data) < HEADER.size:
                        stats["malformed"] += 1
                        continue
                    got_run, seq, magic = HEADER.unpack_from(data)
                    if got_run != run_id or magic != MAGIC:
                        stats["malformed"] += 1
                        continue
                    stats["received_total"] += 1
                    stats["seq_counts"][seq] = stats["seq_counts"].get(seq, 0) + 1

        thread = threading.Thread(target=reader, name=f"udp-recv-{label}", daemon=True)
        thread.start()

        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sent = 0
        send_errors: list[str] = []
        send_start = time.perf_counter()
        for seq, data in items:
            try:
                sender.sendto(data, (LOOPBACK, port))
                sent += 1
            except OSError as exc:
                if len(send_errors) < 10:
                    send_errors.append(f"序号 {seq}: {exc}")
        send_elapsed = time.perf_counter() - send_start
        sender.close()
        send_done.set()
        thread.join(timeout=timeout_s + 5.0)

        drops_after, _ = _read_tier_drops(recv_sock, port, stage="final")
        snmp_after = read_udp_rcvbuf_errors() if round_gate is None else None

        seq_counts = stats["seq_counts"]
        unique = len(seq_counts)
        duplicates = stats["received_total"] - unique
        missing = len(items) - unique
        balance = sent - stats["received_total"]
        kernel_drops = None
        if drops_before is not None and drops_after is not None:
            kernel_drops = drops_after - drops_before
        snmp_delta = None
        if snmp_before is not None and snmp_after is not None:
            snmp_delta = snmp_after - snmp_before

        last_received = max(seq_counts) if seq_counts else None
        last_sent = items[-1][0] if items else None
        expected_seqs = [seq for seq, _ in items]
        suffix_missing = sum(1 for seq in expected_seqs if last_received is None or seq > last_received)
        non_tail_missing = missing - suffix_missing

        return {
            "status": "ok",
            "label": label,
            "requested_bytes": request,
            "actual_bytes": actual,
            "buffer_mode": buffer_mode,
            "buffer_note": buffer_note,
            "budget_holder_key": holder_key,
            "port": port,
            "sent": sent,
            "expected": len(items),
            "send_error_count": len(send_errors),
            "send_error_samples": send_errors,
            "received_total": stats["received_total"],
            "received_unique": unique,
            "duplicates": duplicates,
            "malformed": stats["malformed"],
            "missing_numbered": missing,
            "balance": balance,
            "kernel_drops": kernel_drops,
            "kernel_drops_note": drops_note,
            "snmp_rcvbuf_errors_delta": snmp_delta,
            "last_sent_seq": last_sent,
            "last_received_seq": last_received,
            "missing_after_last_received": suffix_missing,
            "missing_before_last_received": non_tail_missing,
            "pause_ms": cfg.pause_ms,
            "drain_quiet_ms": cfg.drain_quiet_ms,
            "send_elapsed_ms": round(send_elapsed * 1000, 1),
            "drain_timed_out": stats["drain_timed_out"],
        }
    finally:
        # Close first, then return the quota: the reservation must outlive the
        # socket it accounts for and never be freed while the socket still holds
        # kernel receive memory.
        _close_once(recv_sock)
        budget.release(holder_key)


def _size_condition(small: dict, large: dict, sysctl: dict) -> dict:
    ok = large["actual_bytes"] > small["actual_bytes"]
    detail = (
        f"小缓冲档请求 {small['requested_bytes']} B → 实际读回 {small['actual_bytes']} B；"
        f"大缓冲档请求 {large['requested_bytes']} B → 实际读回 {large['actual_bytes']} B。"
    )
    hint = None
    if not ok:
        rmem_max = sysctl.get("rmem_max")
        clipped = (small.get("buffer_mode") == "hint" and large.get("buffer_mode") == "hint")
        if rmem_max is not None:
            hint = (
                f"两档实际大小没有拉开。常见原因是 net.core.rmem_max={rmem_max} B 把较大的请求截断了；"
                "请让容器以 CAP_NET_ADMIN 运行（compose 已用 cap_add 声明，SO_RCVBUFFORCE 可绕过该上限），"
                "或把两档请求值差距拉大后重试。注意 rmem_max 是主机全局 sysctl，不要随意调高。"
            )
        elif clipped:
            hint = (
                "两档都只能走 SO_RCVBUF 且大小没有拉开：容器可能缺少 CAP_NET_ADMIN，"
                "或大档请求被内核上限截断。请确认 compose 的 cap_add: NET_ADMIN，"
                "或把两档请求值差距拉大后重试。"
            )
        else:
            hint = (
                "两档实际大小没有拉开，且无法读取 net.core.rmem_max；"
                "请确认容器具备 CAP_NET_ADMIN（SO_RCVBUFFORCE 可绕过上限），再重试。"
            )
        for tier in (small, large):
            if not tier.get("buffer_note"):
                continue
            prefix = f"{tier['label']}：{tier['buffer_note']}"
            if prefix not in detail:
                detail += prefix + "。"
        if small["actual_bytes"] == large["actual_bytes"]:
            detail += "两档实际缓冲完全相同。"
        else:
            detail += "大缓冲档的实际值并不比小缓冲档大。"
    return {
        "id": "size_diff",
        "name": "两档实际接收缓冲大小不同",
        "ok": ok,
        "detail": detail,
        "hint": hint,
    }


def _explain_condition(tier: dict, which: str) -> dict:
    drops = tier["kernel_drops"]
    diff = tier["sent"] - tier["received_total"]
    detail = (
        f"实发 {tier['sent']} − 实收 {tier['received_total']} = 差额 {diff}；"
    )
    if drops is None:
        ok = False
        detail += "套接字内核丢包数不可用。"
        hint = tier.get("kernel_drops_note") or "无法读取该套接字的内核丢包计数。"
    else:
        ok = drops == diff
        detail += f"该套接字内核丢包 {drops}。"
        if ok:
            detail += "差额全部由内核丢包解释。"
            hint = None
        elif drops < diff:
            detail += f"仍有 {diff - drops} 包差额未被内核丢包解释。"
            hint = (
                "请检查是否存在发送失败（本档发送错误 "
                f"{tier['send_error_count']} 条）、重复收包或应用层未读净；"
                "本工具在关闭套接字前读取计数，且排空到静默窗口结束。"
            )
        else:
            detail += f"内核丢包反而比差额多 {drops - diff} 包（可能存在重复收包或计数错位）。"
            hint = "请检查是否出现重复包；loopback 上正常不应有重复。"
    return {
        "id": f"drops_explain_{which}",
        "name": f"内核丢包数能解释实发与实收差额（{tier['label']}）",
        "ok": ok,
        "detail": detail,
        "hint": hint,
    }


def _warnings(tiers: list[dict]) -> list[str]:
    warnings: list[str] = []
    ok_tiers = [t for t in tiers if t.get("status", "ok") == "ok"]
    failed = [t for t in tiers if t.get("status", "ok") != "ok"]
    for tier in failed:
        warnings.append(f"{tier['label']}实测中途失败：{tier.get('error', '未知错误')}")
    if len(ok_tiers) == 2 and ok_tiers[0]["sent"] != ok_tiers[1]["sent"]:
        warnings.append("两档实发数不同，缓冲效果对比可能失真（优先检查发送错误）。")
    for tier in ok_tiers:
        if tier.get("send_error_count"):
            warnings.append(f"{tier['label']}有 {tier['send_error_count']} 次发送失败。")
        if tier.get("duplicates"):
            warnings.append(f"{tier['label']}收到 {tier['duplicates']} 个重复包。")
        if tier.get("malformed"):
            warnings.append(f"{tier['label']}收到 {tier['malformed']} 个无法识别的包。")
        if tier.get("drain_timed_out"):
            warnings.append(f"{tier['label']}排空超时，实收数可能偏少。")
        if tier.get("missing_before_last_received"):
            warnings.append(
                f"{tier['label']}有 {tier['missing_before_last_received']} 个缺口不在突发末尾，"
                "说明丢弃并非集中在末尾。"
            )
    return warnings


def _round_snmp_warning(result: dict) -> str | None:
    delta = result.get("snmp_rcvbuf_errors_round_delta")
    if delta is None:
        return None
    total = result.get("socket_drops_round_sum", 0)
    if delta != total:
        return (
            f"命名空间 Udp.RcvbufErrors 整轮增量 {delta} 与两档套接字丢包之和 {total} 不一致"
            "（两档并行时这是正常的交叉核对口径；若差值很大，可能存在其它 UDP 流量）。"
        )
    return None


def _failed_tier(label: str, request: int, actual: int | None, exc: BaseException) -> dict:
    """Placeholder result for a tier whose measurement died mid-round."""
    return {
        "status": "failed",
        "label": label,
        "requested_bytes": request,
        "actual_bytes": actual,
        "buffer_mode": None,
        "buffer_note": None,
        "port": None,
        "sent": 0,
        "expected": None,
        "send_error_count": 0,
        "send_error_samples": [],
        "received_total": 0,
        "received_unique": 0,
        "duplicates": 0,
        "malformed": 0,
        "missing_numbered": None,
        "balance": None,
        "kernel_drops": None,
        "kernel_drops_note": f"该档实测失败：{exc}",
        "snmp_rcvbuf_errors_delta": None,
        "last_sent_seq": None,
        "last_received_seq": None,
        "missing_after_last_received": None,
        "missing_before_last_received": None,
        "pause_ms": None,
        "drain_quiet_ms": None,
        "send_elapsed_ms": None,
        "drain_timed_out": False,
        "error": f"{type(exc).__name__}: {exc}",
    }


def evaluate(result: dict) -> dict:
    tiers = result["tiers"]
    small, large = tiers[0], tiers[1]
    failed = [t for t in tiers if t.get("status", "ok") != "ok"]

    if failed:
        # A failed tier never produced comparable accounting: its quota has
        # been released and the round as a whole must not report a drop delta,
        # while the surviving tier keeps its own per-socket numbers.
        names = "、".join(t["label"] for t in failed)
        details = "；".join(f"{t['label']}：{t.get('error', '未知错误')}" for t in failed)
        conditions = [{
            "id": "tier_failed",
            "name": "两档均完整完成实测",
            "ok": False,
            "detail": f"{names}中途失败，本轮不报告丢包差值。失败信息：{details}。",
            "hint": "失败档位占用的额度已随套接字关闭归还；修正问题后可直接重新发起实测，其它轮次不受影响。",
        }]
        verdict = "存在中途失败的档位，条件不足，不报告丢包差值。失败档位：" + names
        warnings = _warnings(tiers)
        note = _round_snmp_warning(result)
        if note:
            warnings.append(note)
        return {
            "report_drop_delta": False,
            "drop_delta": None,
            "drop_delta_meaning": "小缓冲档内核丢包 − 大缓冲档内核丢包（正数表示增大缓冲后少丢）",
            "conclusion": None,
            "verdict": verdict,
            "conditions": conditions,
            "failing_conditions": [names + " 实测失败"],
            "warnings": warnings,
        }

    conditions = [
        _size_condition(small, large, result["sysctl"]),
        _explain_condition(small, "small"),
        _explain_condition(large, "large"),
    ]
    gate = all(cond["ok"] for cond in conditions)
    failing = [cond["name"] for cond in conditions if not cond["ok"]]

    if gate:
        delta = small["kernel_drops"] - large["kernel_drops"]
        if delta > 0:
            conclusion = (
                f"增大接收缓冲有效：同一批突发下，大缓冲档比小缓冲档少丢 {delta} 包。"
            )
        elif delta == 0:
            conclusion = "两档丢包数相同（差值 0）；本批突发未能体现缓冲增大的收益。"
        else:
            conclusion = (
                f"大缓冲档反而多丢 {-delta} 包（差值为负）；请检查两档容量差与测量噪声。"
            )
        verdict = "两项条件均满足（三小项），报告丢包差值。"
        drop_delta = delta
    else:
        conclusion = None
        verdict = "条件不足，不报告丢包差值。未满足：" + "；".join(failing)
        drop_delta = None

    warnings = _warnings(tiers)
    note = _round_snmp_warning(result)
    if note:
        warnings.append(note)
    return {
        "report_drop_delta": gate,
        "drop_delta": drop_delta,
        "drop_delta_meaning": "小缓冲档内核丢包 − 大缓冲档内核丢包（正数表示增大缓冲后少丢）",
        "conclusion": conclusion,
        "verdict": verdict,
        "conditions": conditions,
        "failing_conditions": failing,
        "warnings": warnings,
    }


_GLOBAL_BUDGET: BufferBudget | None = None
_GLOBAL_BUDGET_LOCK = threading.Lock()


def get_budget() -> BufferBudget:
    """Process-wide budget singleton, sized from UDP_RCVBUF_BUDGET_BYTES."""
    global _GLOBAL_BUDGET
    with _GLOBAL_BUDGET_LOCK:
        if _GLOBAL_BUDGET is None:
            _GLOBAL_BUDGET = BufferBudget(
                default_budget_bytes(), default_acquire_timeout_ms()
            )
        return _GLOBAL_BUDGET


def reset_budget(
    total_bytes: int | None = None,
    acquire_timeout_ms: int | None = None,
) -> BufferBudget:
    """Replace the process-wide budget (mainly for tests and reconfiguration)."""
    global _GLOBAL_BUDGET
    with _GLOBAL_BUDGET_LOCK:
        _GLOBAL_BUDGET = BufferBudget(
            default_budget_bytes() if total_bytes is None else total_bytes,
            default_acquire_timeout_ms() if acquire_timeout_ms is None else acquire_timeout_ms,
        )
        return _GLOBAL_BUDGET


def run_measurement(cfg: ProbeConfig, budget: BufferBudget | None = None) -> dict:
    cfg.validate()
    budget = budget or get_budget()
    run_id = random.getrandbits(64)
    skipped = parse_seq_spec(cfg.skip_spec, cfg.packet_count)
    items = [
        (seq, _build_packet(run_id, seq, cfg.payload_bytes))
        for seq in range(1, cfg.packet_count + 1)
        if seq not in skipped
    ]
    sysctl = {
        "rmem_max": read_sysctl("net.core.rmem_max"),
        "rmem_default": read_sysctl("net.core.rmem_default"),
        "rmem_max_path": "/proc/sys/net/core/rmem_max",
    }

    tier_specs = [
        ("小缓冲档", cfg.small_request),
        ("大缓冲档", cfg.large_request),
    ]

    # Phase 1 — open both receive sockets and read back the *actual* kernel
    # buffer sizes before any packet is sent.  If one tier alone exceeds the
    # whole budget, reject the entire round up front; nothing has been reserved
    # and no traffic has touched the wire.
    opened: list[dict] = []
    try:
        for label, request in tier_specs:
            recv_sock, actual, buffer_mode, buffer_note = _open_tier_socket(request)
            opened.append({
                "label": label,
                "request": request,
                "sock": recv_sock,
                "actual": actual,
                "buffer_mode": buffer_mode,
                "buffer_note": buffer_note,
            })
        for spec in opened:
            # Raises BudgetExceeded naming the offending tier and its size.
            budget.preflight(spec["actual"], spec["label"])

        # Phase 2 — run the two tiers concurrently on their own sockets.  Each
        # tier reserves its actual size before sending and releases it only
        # after its socket closes; when quota is temporarily short, acquire()
        # blocks inside the tier thread until another run returns memory, so
        # independent browser windows can measure in parallel up to the budget.
        tiers: list[dict | None] = [None, None]
        threads: list[threading.Thread] = []
        gate = RoundGate()
        start_barrier = threading.Barrier(2)
        # A BudgetTimeout means the round never started sending; propagate it to
        # the caller instead of dressing it up as a mid-round tier failure.
        pending_timeout: list[BudgetTimeout] = []

        def worker(index: int, spec: dict) -> None:
            try:
                # Both tiers reserve their quota and reach this barrier before
                # either sends, so the round-level SNMP sample brackets the
                # traffic of both parallel sockets.  The timeout mirrors the
                # budget wait so a tier that cannot get quota never deadlocks
                # the other one at the barrier.
                try:
                    start_barrier.wait(
                        timeout=(budget.acquire_timeout_ms / 1000.0) + 30.0
                    )
                except threading.BrokenBarrierError:
                    tiers[index] = _failed_tier(
                        spec["label"], spec["request"], spec["actual"],
                        BudgetTimeout("另一档未能就绪，本轮一起放弃"),
                    )
                    return
                tiers[index] = _run_tier(
                    spec["label"],
                    spec["request"],
                    items,
                    cfg,
                    run_id,
                    budget,
                    spec["sock"],
                    spec["actual"],
                    spec["buffer_mode"],
                    spec["buffer_note"],
                    round_gate=gate,
                )
            except BudgetTimeout as exc:
                # Quota never arrived: nothing was sent on this tier.  Surface
                # it to run_measurement so the API can answer 503 cleanly.
                _close_once(spec["sock"])
                pending_timeout.append(exc)
                start_barrier.abort()
            except Exception as exc:  # mid-round failure: mark, never kill peers
                # _run_tier closes the socket and releases quota in its
                # finally block; if the failure happened even earlier, close
                # the socket here so no reservation/socket leaks.
                _close_once(spec["sock"])
                tiers[index] = _failed_tier(
                    spec["label"], spec["request"], spec["actual"], exc
                )
                start_barrier.abort()

        for index, spec in enumerate(opened):
            thread = threading.Thread(
                target=worker,
                args=(index, spec),
                name=f"udp-tier-{spec['label']}",
                daemon=True,
            )
            threads.append(thread)
            thread.start()
        gate.snmp_before = read_udp_rcvbuf_errors()
        for thread in threads:
            thread.join()
        gate.snmp_after = read_udp_rcvbuf_errors()
        if pending_timeout:
            # No packet was sent; tell the caller quota never freed up.
            raise pending_timeout[0]
    finally:
        # Normal flow closes sockets inside _run_tier; this only reaps sockets
        # whose tier never started (e.g. preflight rejection).  _close_once makes
        # a duplicate close a no-op even if a worker already closed its socket.
        for spec in opened:
            _close_once(spec["sock"])

    socket_drops_sum = sum(
        t["kernel_drops"] for t in tiers
        if t.get("status", "ok") == "ok" and t.get("kernel_drops") is not None
    )
    result = {
        "run_id": run_id,
        "config": {
            "packet_count": cfg.packet_count,
            "skip_spec": cfg.skip_spec,
            "skipped_count": len(skipped),
            "skipped_sample": sorted(skipped)[:20],
            "pause_ms": cfg.pause_ms,
            "drain_quiet_ms": cfg.drain_quiet_ms,
            "payload_bytes": cfg.payload_bytes,
            "small_kib": cfg.small_kib,
            "large_kib": cfg.large_kib,
        },
        "sysctl": sysctl,
        "tiers": tiers,
        "budget": budget.snapshot(),
        # Namespace-wide counter for the whole parallel round; per-tier fields
        # stay null because a namespace counter cannot be split per socket.
        "snmp_rcvbuf_errors_round_delta": gate.snmp_delta,
        "socket_drops_round_sum": socket_drops_sum,
    }
    result.update(evaluate(result))
    return result


def main() -> None:
    import json
    import sys

    cfg = ProbeConfig()
    if len(sys.argv) > 1:
        with open(sys.argv[1], "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        cfg = ProbeConfig(**payload)
    print(json.dumps(run_measurement(cfg), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
