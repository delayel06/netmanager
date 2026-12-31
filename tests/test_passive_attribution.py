"""Tests for WinDivert 2.2 Layer.FLOW attribution and unconnected UDP/QUIC socket PID mapping."""

from __future__ import annotations

import socket
from types import SimpleNamespace
from unittest.mock import patch

from netmanager.aggregator.rollup_worker import RollupWorker
from netmanager.capture.passive_engine import (
    _EVENT_FLOW_DELETED,
    _EVENT_FLOW_ESTABLISHED,
    PassiveCaptureEngine,
)
from netmanager.db.store import RollupStore


def test_windivert_flow_event_constants_match_windivert_h():
    assert _EVENT_FLOW_ESTABLISHED == 1
    assert _EVENT_FLOW_DELETED == 2


def test_unconnected_udp_quic_sockets_attribute_to_owning_pid(tmp_path):
    store = RollupStore(tmp_path / "test.db")
    worker = RollupWorker(store, bucket_seconds=900, flush_interval_seconds=60.0)
    engine = PassiveCaptureEngine(worker, mode="none")

    # Simulate Brave's unconnected QUIC/UDP socket (empty raddr, just like Windows returns)
    fake_conns = [
        SimpleNamespace(
            laddr=SimpleNamespace(ip="0.0.0.0", port=54321),
            raddr=(),
            pid=4242,
            type=socket.SOCK_DGRAM,
        ),
        SimpleNamespace(
            laddr=SimpleNamespace(ip="192.168.1.10", port=55555),
            raddr=SimpleNamespace(ip="142.250.74.78", port=443),
            pid=4242,
            type=socket.SOCK_STREAM,
        ),
    ]

    with patch("netmanager.capture.passive_engine.psutil.net_connections", return_value=fake_conns):
        # On-demand lookup on cache miss must resolve both unconnected UDP/QUIC and TCP sockets
        assert engine._resolve_flow_pid((17, 54321, "142.250.74.78", 443)) == 4242
        assert engine._resolve_flow_pid((6, 55555, "142.250.74.78", 443)) == 4242
        assert engine._resolve_flow_pid((17, 9999, "1.1.1.1", 443)) is None

    store.close()
