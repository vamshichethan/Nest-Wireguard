# SPDX-License-Identifier: GPL-2.0-only
# Copyright (c) 2019-2024 NITK Surathkal

"""
Unit tests for WireGuard engine and topology APIs.

These tests use unittest.mock to avoid requiring actual WireGuard kernel
support on the test machine.  Integration / smoke tests that require root
and a Linux kernel ≥ 5.6 are in ``test_wg_integration.py``.

Run
---
    python3 -m pytest test_wireguard.py -v
"""

import os
import sys
import subprocess
from unittest.mock import MagicMock

os.geteuid = lambda: 0
os.environ["SUDO_UID"] = "1000"
os.environ["SUDO_GID"] = "1000"

orig_popen = subprocess.Popen
def mock_popen(*args, **kwargs):
    cmd = args[0] if isinstance(args[0], list) else args[0].split()
    if cmd[0] == 'ip' or cmd[0] == 'type':
        m = MagicMock()
        m.__enter__ = lambda s: s
        m.__exit__ = MagicMock(return_value=False)
        m.communicate.return_value = (b"ip utility, iproute2-ss190127", b"")
        m.returncode = 0
        return m
    return orig_popen(*args, **kwargs)
subprocess.Popen = mock_popen

import unittest
from unittest.mock import patch, MagicMock, call

# ---------------------------------------------------------------------------
# Engine-layer tests
# ---------------------------------------------------------------------------

class TestWireGuardEngine(unittest.TestCase):
    """Tests for nest.engine.wireguard low-level functions."""

    def _import_engine(self):
        """Import the engine module under test."""
        import importlib
        import sys

        # Stub exec_subprocess so no real shell calls are made
        stub = MagicMock(return_value=0)
        with patch.dict(
            "sys.modules",
            {"nest.engine.exec": MagicMock(exec_subprocess=stub)},
        ):
            import nest.engine.wireguard as wg_engine  # noqa: F401
        return wg_engine, stub

    # ------------------------------------------------------------------
    @patch("nest.engine.wireguard.exec_subprocess", return_value=0)
    def test_create_wireguard_interface(self, mock_exec):
        from nest.engine.wireguard import create_wireguard_interface

        ret = create_wireguard_interface("ns1", "wg0")
        self.assertEqual(ret, 0)
        mock_exec.assert_called_once_with(
            "ip netns exec ns1 ip link add wg0 type wireguard"
        )

    @patch("nest.engine.wireguard.exec_subprocess", return_value=0)
    def test_delete_wireguard_interface(self, mock_exec):
        from nest.engine.wireguard import delete_wireguard_interface

        ret = delete_wireguard_interface("ns1", "wg0")
        self.assertEqual(ret, 0)
        mock_exec.assert_called_once_with(
            "ip netns exec ns1 ip link delete wg0"
        )

    @patch("nest.engine.wireguard.exec_subprocess", return_value=0)
    def test_move_wireguard_interface(self, mock_exec):
        from nest.engine.wireguard import move_wireguard_interface

        ret = move_wireguard_interface("phys", "wg0", "init")
        self.assertEqual(ret, 0)
        mock_exec.assert_called_once_with(
            "ip netns exec phys ip link set wg0 netns init"
        )

    @patch("nest.engine.wireguard.exec_subprocess", return_value=0)
    def test_bring_up_down(self, mock_exec):
        from nest.engine.wireguard import bring_wireguard_up, bring_wireguard_down

        bring_wireguard_up("ns1", "wg0")
        bring_wireguard_down("ns1", "wg0")

        mock_exec.assert_any_call("ip netns exec ns1 ip link set wg0 up")
        mock_exec.assert_any_call("ip netns exec ns1 ip link set wg0 down")

    @patch("nest.engine.wireguard.exec_subprocess", return_value=0)
    def test_set_wireguard_ip(self, mock_exec):
        from nest.engine.wireguard import set_wireguard_ip

        ret = set_wireguard_ip("ns1", "wg0", "10.0.0.1/24")
        self.assertEqual(ret, 0)
        mock_exec.assert_called_once_with(
            "ip netns exec ns1 ip addr add 10.0.0.1/24 dev wg0"
        )

    @patch("nest.engine.wireguard.exec_subprocess", return_value=0)
    def test_set_wireguard_listen_port(self, mock_exec):
        from nest.engine.wireguard import set_wireguard_listen_port

        ret = set_wireguard_listen_port("ns1", "wg0", 51820)
        self.assertEqual(ret, 0)
        mock_exec.assert_called_once_with(
            "ip netns exec ns1 wg set wg0 listen-port 51820"
        )

    @patch("nest.engine.wireguard.exec_subprocess", return_value=0)
    def test_add_wireguard_peer_basic(self, mock_exec):
        from nest.engine.wireguard import add_wireguard_peer

        pub_key = "AAABBBCCC=="
        ret = add_wireguard_peer(
            "ns1", "wg0", pub_key, "1.2.3.4:51820", "10.0.0.2/32"
        )
        self.assertEqual(ret, 0)
        cmd = mock_exec.call_args[0][0]
        self.assertIn("peer", cmd)
        self.assertIn(pub_key, cmd)
        self.assertIn("endpoint 1.2.3.4:51820", cmd)
        self.assertIn("allowed-ips 10.0.0.2/32", cmd)
        # No keepalive clause when persistent_keepalive=0
        self.assertNotIn("persistent-keepalive", cmd)

    @patch("nest.engine.wireguard.exec_subprocess", return_value=0)
    def test_add_wireguard_peer_with_keepalive(self, mock_exec):
        from nest.engine.wireguard import add_wireguard_peer

        add_wireguard_peer(
            "ns1", "wg0", "KEY==", "1.2.3.4:51820", "10.0.0.2/32",
            persistent_keepalive=25,
        )
        cmd = mock_exec.call_args[0][0]
        self.assertIn("persistent-keepalive 25", cmd)

    @patch("nest.engine.wireguard.exec_subprocess", return_value=0)
    def test_remove_wireguard_peer(self, mock_exec):
        from nest.engine.wireguard import remove_wireguard_peer

        ret = remove_wireguard_peer("ns1", "wg0", "KEY==")
        self.assertEqual(ret, 0)
        cmd = mock_exec.call_args[0][0]
        self.assertIn("remove", cmd)

    @patch("nest.engine.wireguard.exec_subprocess", return_value=0)
    def test_show_wireguard(self, mock_exec):
        from nest.engine.wireguard import show_wireguard

        show_wireguard("ns1", "wg0")
        mock_exec.assert_called_once_with(
            "ip netns exec ns1 wg show wg0"
        )

    def test_wg_genkey_returns_key(self):
        """wg_genkey uses Popen; mock it to return a fake key."""
        from unittest.mock import patch, MagicMock
        fake_key = b"FAKEPRIVKEY=="

        mock_proc = MagicMock()
        mock_proc.__enter__ = lambda s: s
        mock_proc.__exit__ = MagicMock(return_value=False)
        mock_proc.communicate.return_value = (fake_key, b"")
        mock_proc.returncode = 0

        with patch("nest.engine.wireguard.Popen", return_value=mock_proc):
            from nest.engine.wireguard import wg_genkey
            key = wg_genkey()

        self.assertEqual(key, "FAKEPRIVKEY==")

    def test_wg_genkey_failure(self):
        """wg_genkey should return empty string on failure."""
        mock_proc = MagicMock()
        mock_proc.__enter__ = lambda s: s
        mock_proc.__exit__ = MagicMock(return_value=False)
        mock_proc.communicate.return_value = (b"", b"error")
        mock_proc.returncode = 1

        with patch("nest.engine.wireguard.Popen", return_value=mock_proc):
            from nest.engine.wireguard import wg_genkey
            key = wg_genkey()

        self.assertEqual(key, "")


# ---------------------------------------------------------------------------
# Topology-layer tests
# ---------------------------------------------------------------------------

class MockNode:
    """Minimal NeST Node stub for topology tests."""

    def __init__(self, name, ns_id):
        self.name = name
        self.id = ns_id


def _make_wg_interface(if_name="wg0", node_name="n1", ns_id="ns-abc",
                       ip="10.0.0.1/30", port=51820):
    """Helper: create a WireGuardInterface with all engine calls mocked."""
    node = MockNode(node_name, ns_id)

    patches = {
        "nest.topology.wireguard.is_dependency_installed": MagicMock(return_value=True),
        "nest.topology.wireguard.engine.wg_genkey": MagicMock(return_value="PRIV=="),
        "nest.topology.wireguard.engine.wg_pubkey": MagicMock(return_value="PUB=="),
        "nest.topology.wireguard.engine.create_wireguard_interface": MagicMock(return_value=0),
        "nest.topology.wireguard.engine.set_wireguard_private_key": MagicMock(return_value=0),
        "nest.topology.wireguard.engine.set_wireguard_listen_port": MagicMock(return_value=0),
        "nest.topology.wireguard.engine.set_wireguard_ip": MagicMock(return_value=0),
        "nest.topology.wireguard.engine.bring_wireguard_up": MagicMock(return_value=0),
        "nest.topology.wireguard.engine.add_wireguard_peer": MagicMock(return_value=0),
        "nest.topology.wireguard.engine.remove_wireguard_peer": MagicMock(return_value=0),
        "nest.topology.wireguard.engine.bring_wireguard_down": MagicMock(return_value=0),
        "nest.topology.wireguard.engine.delete_wireguard_interface": MagicMock(return_value=0),
        "nest.topology.wireguard.engine.show_wireguard": MagicMock(return_value=0),
        "nest.topology.wireguard.engine.exec_subprocess": MagicMock(return_value=0),
    }
    return node, patches


class TestWireGuardInterface(unittest.TestCase):
    """Tests for nest.topology.wireguard.WireGuardInterface."""

    def _create(self, **kwargs):
        node, patches = _make_wg_interface(**kwargs)
        from contextlib import ExitStack
        with ExitStack() as stack:
            for k, v in patches.items():
                stack.enter_context(unittest.mock.patch(k, v))
            from nest.topology.wireguard import WireGuardInterface
            wg = WireGuardInterface(
                if_name="wg0",
                node=node,
                ip_address="10.0.0.1/30",
                listen_port=51820,
            )
        return wg, patches

    def test_properties(self):
        node = MockNode("n1", "ns1")
        patches = _make_wg_interface()[1]
        from contextlib import ExitStack
        with ExitStack() as stack:
            for k, v in patches.items():
                stack.enter_context(unittest.mock.patch(k, v))
            from nest.topology.wireguard import WireGuardInterface
            wg = WireGuardInterface("wg0", node, "10.0.0.1/30", listen_port=51820)

        self.assertEqual(wg.name, "wg0")
        self.assertEqual(wg.ip_address, "10.0.0.1/30")
        self.assertEqual(wg.listen_port, 51820)
        self.assertEqual(wg.public_key, "PUB==")
        self.assertEqual(wg.private_key, "PRIV==")
        self.assertEqual(len(wg.peers), 0)

    def test_add_peer_success(self):
        node = MockNode("n1", "ns1")
        patches = _make_wg_interface()[1]
        from contextlib import ExitStack
        with ExitStack() as stack:
            for k, v in patches.items():
                stack.enter_context(unittest.mock.patch(k, v))
            from nest.topology.wireguard import WireGuardInterface
            wg = WireGuardInterface("wg0", node, "10.0.0.1/30")
            peer = wg.add_peer(
                peer_public_key="PEERPUB==",
                endpoint="1.2.3.4:51821",
                allowed_ips="10.0.0.2/32",
            )

        self.assertEqual(len(wg.peers), 1)
        self.assertEqual(peer.public_key, "PEERPUB==")
        self.assertEqual(peer.endpoint, "1.2.3.4:51821")
        self.assertEqual(peer.allowed_ips, "10.0.0.2/32")

    def test_remove_peer_success(self):
        node = MockNode("n1", "ns1")
        patches = _make_wg_interface()[1]
        from contextlib import ExitStack
        with ExitStack() as stack:
            for k, v in patches.items():
                stack.enter_context(unittest.mock.patch(k, v))
            from nest.topology.wireguard import WireGuardInterface
            wg = WireGuardInterface("wg0", node, "10.0.0.1/30")
            wg.add_peer("PEERPUB==", "1.2.3.4:51821", "10.0.0.2/32")
            result = wg.remove_peer("PEERPUB==")

        self.assertTrue(result)
        self.assertEqual(len(wg.peers), 0)

    def test_remove_nonexistent_peer(self):
        node = MockNode("n1", "ns1")
        patches = _make_wg_interface()[1]
        # Engine returns failure
        patches["nest.topology.wireguard.engine.remove_wireguard_peer"] = (
            MagicMock(return_value=1)
        )
        from contextlib import ExitStack
        with ExitStack() as stack:
            for k, v in patches.items():
                stack.enter_context(unittest.mock.patch(k, v))
            from nest.topology.wireguard import WireGuardInterface
            wg = WireGuardInterface("wg0", node, "10.0.0.1/30")
            result = wg.remove_peer("DOESNOTEXIST==")

        self.assertFalse(result)

    def test_missing_dependency_raises(self):
        node = MockNode("n1", "ns1")
        with patch(
            "nest.topology.wireguard.is_dependency_installed",
            return_value=False,
        ):
            from nest.topology.wireguard import WireGuardInterface
            with self.assertRaises(RuntimeError):
                WireGuardInterface("wg0", node, "10.0.0.1/30")

    def test_repr(self):
        node = MockNode("n1", "ns1")
        patches = _make_wg_interface()[1]
        from contextlib import ExitStack
        with ExitStack() as stack:
            for k, v in patches.items():
                stack.enter_context(unittest.mock.patch(k, v))
            from nest.topology.wireguard import WireGuardInterface
            wg = WireGuardInterface("wg0", node, "10.0.0.1/30")
        r = repr(wg)
        self.assertIn("wg0", r)
        self.assertIn("n1", r)


class TestWireGuardPeer(unittest.TestCase):
    """Tests for WireGuardPeer dataclass."""

    def test_defaults(self):
        from nest.topology.wireguard import WireGuardPeer
        p = WireGuardPeer("KEY==", "1.1.1.1:51820", "10.0.0.0/24")
        self.assertEqual(p.persistent_keepalive, 0)

    def test_repr(self):
        from nest.topology.wireguard import WireGuardPeer
        p = WireGuardPeer("KEY==", "1.1.1.1:51820", "10.0.0.0/24")
        self.assertIn("1.1.1.1:51820", repr(p))


if __name__ == "__main__":
    unittest.main()
