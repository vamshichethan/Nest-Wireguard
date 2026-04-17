# SPDX-License-Identifier: GPL-2.0-only
# Copyright (c) 2019-2024 NITK Surathkal

"""
High-level topology API for WireGuard support in NeST.

This module exposes :class:`WireGuardInterface` — the primary object that
NeST users interact with to set up WireGuard tunnels between nodes.

Key design decisions
--------------------
* Follows the same pattern used by ``Interface`` in ``nest.topology.interface``.
* Key generation is done automatically unless the user provides keys.
* A ``WireGuardInterface`` lives inside exactly one :class:`~nest.topology.node.Node`.
* Peers are added with :meth:`WireGuardInterface.add_peer` which also
  configures the route for the peer's ``allowed_ips``.

Typical usage
-------------
::

    from nest.topology import Node
    from nest.topology.wireguard import WireGuardInterface, WireGuardPeer

    n1 = Node("n1")
    n2 = Node("n2")

    wg1 = WireGuardInterface("wg0", n1, "10.200.0.1/24", listen_port=51820)
    wg2 = WireGuardInterface("wg0", n2, "10.200.0.2/24", listen_port=51821)

    # Manually exchange public keys and endpoints, then add peers
    wg1.add_peer(
        peer_public_key=wg2.public_key,
        endpoint="10.0.0.2:51821",
        allowed_ips="10.200.0.2/32",
    )
    wg2.add_peer(
        peer_public_key=wg1.public_key,
        endpoint="10.0.0.1:51820",
        allowed_ips="10.200.0.1/32",
    )
"""

import logging

from nest import engine
from nest.engine.util import is_dependency_installed

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Helper: dependency check
# ---------------------------------------------------------------------------

def _check_wireguard_tools():
    """Raise RuntimeError if ``wg`` or ``ip`` are not installed."""
    for tool in ("wg", "ip"):
        if not is_dependency_installed(tool):
            raise RuntimeError(
                f"'{tool}' is not installed. "
                "Install WireGuard tools with: sudo apt install wireguard-tools"
            )


# ---------------------------------------------------------------------------
# Peer dataclass
# ---------------------------------------------------------------------------

class WireGuardPeer:
    """
    Represents one remote WireGuard peer.

    Attributes
    ----------
    public_key : str
        Base64-encoded public key of the peer.
    endpoint : str
        ``host:port`` of the peer's UDP listener.
    allowed_ips : str
        Comma-separated CIDR list routed through this peer.
    persistent_keepalive : int
        Keepalive interval in seconds (0 = disabled).
    """

    def __init__(
        self,
        public_key: str,
        endpoint: str,
        allowed_ips: str,
        persistent_keepalive: int = 0,
    ):
        self.public_key = public_key
        self.endpoint = endpoint
        self.allowed_ips = allowed_ips
        self.persistent_keepalive = persistent_keepalive

    def __repr__(self):
        return (
            f"WireGuardPeer(endpoint={self.endpoint!r}, "
            f"allowed_ips={self.allowed_ips!r})"
        )


# ---------------------------------------------------------------------------
# WireGuardInterface
# ---------------------------------------------------------------------------

class WireGuardInterface:
    """
    A WireGuard network interface attached to a NeST :class:`~nest.topology.node.Node`.

    This class handles the complete lifecycle of a WireGuard interface:

    1. Dependency check (``wg``, ``ip`` binaries).
    2. Automatic private/public key generation (or accept user-supplied keys).
    3. Interface creation inside the node's network namespace.
    4. IP address assignment and optional listen-port configuration.
    5. Interface activation (``ip link set … up``).
    6. Peer addition / removal with automatic route injection.

    Parameters
    ----------
    if_name : str
        Name for the WireGuard interface (e.g. ``"wg0"``).
    node : Node
        The NeST node that will own this interface.
    ip_address : str
        CIDR address string assigned to the interface (e.g. ``"10.200.0.1/24"``).
    listen_port : int, optional
        UDP port the interface listens on (default ``51820``).
    private_key : str, optional
        Base64-encoded private key.  Generated automatically if not supplied.
    """

    def __init__(
        self,
        if_name: str,
        node,              # nest.topology.node.Node — typed as Any to avoid circular import
        ip_address: str,
        listen_port: int = 51820,
        private_key: str = "",
    ):
        _check_wireguard_tools()

        self._if_name = if_name
        self._node = node
        self._ip_address = ip_address
        self._listen_port = listen_port
        self._peers: list[WireGuardPeer] = []

        # ---------- key generation ----------
        if private_key:
            self._private_key = private_key
        else:
            self._private_key = engine.wg_genkey()
            if not self._private_key:
                raise RuntimeError(
                    f"Failed to generate WireGuard private key for {if_name}"
                )

        self._public_key = engine.wg_pubkey(self._private_key)
        if not self._public_key:
            raise RuntimeError(
                f"Failed to derive WireGuard public key for {if_name}"
            )

        logger.info(
            "WireGuard: created keys for interface %s on node %s",
            if_name,
            node.name,
        )

        # ---------- interface setup ----------
        self._setup()

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def name(self) -> str:
        """Name of the WireGuard interface (e.g. ``wg0``)."""
        return self._if_name

    @property
    def node(self):
        """The NeST node that owns this interface."""
        return self._node

    @property
    def ip_address(self) -> str:
        """CIDR address assigned to this interface."""
        return self._ip_address

    @property
    def listen_port(self) -> int:
        """UDP listen port."""
        return self._listen_port

    @property
    def private_key(self) -> str:
        """Base64-encoded private key (keep secret!)."""
        return self._private_key

    @property
    def public_key(self) -> str:
        """Base64-encoded public key (safe to share with peers)."""
        return self._public_key

    @property
    def peers(self) -> list:
        """List of :class:`WireGuardPeer` objects added to this interface."""
        return list(self._peers)

    # ------------------------------------------------------------------
    # Internal setup
    # ------------------------------------------------------------------

    def _setup(self):
        """Create, configure and bring up the WireGuard interface."""
        ns = self._node.id

        # 1. Create interface inside the node's namespace
        ret = engine.create_wireguard_interface(ns, self._if_name)
        if ret != 0:
            raise RuntimeError(
                f"Failed to create WireGuard interface {self._if_name} "
                f"in namespace {ns} (rc={ret})"
            )
        logger.debug("Created wg interface %s in ns %s", self._if_name, ns)

        # 2. Set private key
        ret = engine.set_wireguard_private_key(ns, self._if_name, self._private_key)
        if ret != 0:
            raise RuntimeError(
                f"Failed to set private key on {self._if_name} (rc={ret})"
            )

        # 3. Set listen port
        ret = engine.set_wireguard_listen_port(ns, self._if_name, self._listen_port)
        if ret != 0:
            raise RuntimeError(
                f"Failed to set listen port {self._listen_port} "
                f"on {self._if_name} (rc={ret})"
            )

        # 4. Assign IP address
        ret = engine.set_wireguard_ip(ns, self._if_name, self._ip_address)
        if ret != 0:
            raise RuntimeError(
                f"Failed to set IP {self._ip_address} "
                f"on {self._if_name} (rc={ret})"
            )

        # 5. Bring interface up
        ret = engine.bring_wireguard_up(ns, self._if_name)
        if ret != 0:
            raise RuntimeError(
                f"Failed to bring {self._if_name} up (rc={ret})"
            )

        logger.info(
            "WireGuard interface %s is up on node %s (ip=%s port=%d)",
            self._if_name,
            self._node.name,
            self._ip_address,
            self._listen_port,
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def add_peer(
        self,
        peer_public_key: str,
        endpoint: str,
        allowed_ips: str,
        persistent_keepalive: int = 0,
        add_route: bool = True,
    ):
        """
        Add a remote peer to this WireGuard interface.

        Parameters
        ----------
        peer_public_key : str
            Base64-encoded public key of the peer.
        endpoint : str
            ``host:port`` string of the peer's UDP listener, e.g.
            ``"192.168.1.2:51820"``.
        allowed_ips : str
            Comma-separated CIDR list whose traffic is routed through this
            peer, e.g. ``"10.200.0.2/32"`` or ``"0.0.0.0/0"``.
        persistent_keepalive : int, optional
            Keepalive interval in seconds (0 = disabled, default ``0``).
        add_route : bool, optional
            If ``True`` (default), automatically add kernel routes for each
            prefix in ``allowed_ips`` via this WireGuard interface.

        Returns
        -------
        WireGuardPeer
            The peer object that was added.

        Raises
        ------
        RuntimeError
            If the ``wg set peer`` command fails.
        """
        ns = self._node.id

        ret = engine.add_wireguard_peer(
            ns,
            self._if_name,
            peer_public_key,
            endpoint,
            allowed_ips,
            persistent_keepalive,
        )
        if ret != 0:
            raise RuntimeError(
                f"Failed to add WireGuard peer {peer_public_key[:8]}… "
                f"to {self._if_name} (rc={ret})"
            )

        peer = WireGuardPeer(
            public_key=peer_public_key,
            endpoint=endpoint,
            allowed_ips=allowed_ips,
            persistent_keepalive=persistent_keepalive,
        )
        self._peers.append(peer)

        logger.info(
            "Added WireGuard peer endpoint=%s allowed_ips=%s to %s on node %s",
            endpoint,
            allowed_ips,
            self._if_name,
            self._node.name,
        )

        # Optionally inject kernel routes for each allowed-IP prefix
        if add_route:
            for cidr in (s.strip() for s in allowed_ips.split(",")):
                if cidr:
                    self._add_route_for_prefix(cidr)

        return peer

    def remove_peer(self, peer_public_key: str):
        """
        Remove a WireGuard peer by public key.

        Parameters
        ----------
        peer_public_key : str
            Base64-encoded public key of the peer to remove.

        Returns
        -------
        bool
            ``True`` if the peer was found and removed, ``False`` otherwise.
        """
        ns = self._node.id
        ret = engine.remove_wireguard_peer(ns, self._if_name, peer_public_key)
        if ret != 0:
            logger.warning(
                "remove_peer returned rc=%d for key %s…",
                ret,
                peer_public_key[:8],
            )
            return False

        self._peers = [
            p for p in self._peers if p.public_key != peer_public_key
        ]
        logger.info(
            "Removed WireGuard peer %s… from %s on node %s",
            peer_public_key[:8],
            self._if_name,
            self._node.name,
        )
        return True

    def show(self):
        """
        Print WireGuard interface status using ``wg show``.

        Returns
        -------
        int
            Return code of the ``wg show`` command.
        """
        return engine.show_wireguard(self._node.id, self._if_name)

    def teardown(self):
        """
        Bring the interface down and delete it.

        Call this when the tunnel is no longer needed.

        Returns
        -------
        int
            Return code of the delete command.
        """
        ns = self._node.id
        engine.bring_wireguard_down(ns, self._if_name)
        ret = engine.delete_wireguard_interface(ns, self._if_name)
        if ret == 0:
            logger.info(
                "Deleted WireGuard interface %s from node %s",
                self._if_name,
                self._node.name,
            )
        else:
            logger.warning(
                "Failed to delete WireGuard interface %s (rc=%d)",
                self._if_name,
                ret,
            )
        return ret

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _add_route_for_prefix(self, cidr: str):
        """
        Add a kernel route for ``cidr`` via this WireGuard interface.

        Uses the NeST engine's ``ip route add`` equivalent.
        """
        ret = engine.exec_subprocess(
            f"ip netns exec {self._node.id} "
            f"ip route add {cidr} dev {self._if_name}"
        )
        if ret != 0:
            logger.warning(
                "Could not add route %s dev %s in ns %s (rc=%d) — "
                "route may already exist",
                cidr,
                self._if_name,
                self._node.id,
                ret,
            )
        else:
            logger.debug(
                "Added route %s dev %s in ns %s",
                cidr,
                self._if_name,
                self._node.id,
            )

    def __repr__(self):
        return (
            f"WireGuardInterface(name={self._if_name!r}, "
            f"node={self._node.name!r}, "
            f"ip={self._ip_address!r}, "
            f"port={self._listen_port}, "
            f"peers={len(self._peers)})"
        )


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_wireguard_tunnel(
    node_a,
    node_b,
    endpoint_a: str,
    endpoint_b: str,
    ip_a: str,
    ip_b: str,
    if_name_a: str = "wg0",
    if_name_b: str = "wg0",
    listen_port_a: int = 51820,
    listen_port_b: int = 51821,
    persistent_keepalive: int = 25,
):
    """
    Create a point-to-point WireGuard tunnel between two NeST nodes.

    This is a convenience wrapper that:

    1. Creates :class:`WireGuardInterface` objects on both nodes.
    2. Exchanges public keys and adds each node as the other's peer.
    3. Configures routes automatically.

    Parameters
    ----------
    node_a : Node
        First NeST node.
    node_b : Node
        Second NeST node.
    endpoint_a : str
        Physical ``host:port`` of node A (reachable by node B's underlay),
        e.g. ``"192.168.1.1:51820"``.
    endpoint_b : str
        Physical ``host:port`` of node B (reachable by node A's underlay).
    ip_a : str
        VPN CIDR address for node A, e.g. ``"10.200.0.1/30"``.
    ip_b : str
        VPN CIDR address for node B, e.g. ``"10.200.0.2/30"``.
    if_name_a : str, optional
        WireGuard interface name on node A (default ``"wg0"``).
    if_name_b : str, optional
        WireGuard interface name on node B (default ``"wg0"``).
    listen_port_a : int, optional
        UDP listen port for node A (default ``51820``).
    listen_port_b : int, optional
        UDP listen port for node B (default ``51821``).
    persistent_keepalive : int, optional
        Keepalive interval in seconds (default ``25``).

    Returns
    -------
    tuple[WireGuardInterface, WireGuardInterface]
        ``(wg_a, wg_b)`` — the two WireGuard interface objects.

    Examples
    --------
    ::

        from nest.topology import Node
        from nest.topology.wireguard import create_wireguard_tunnel

        n1 = Node("n1")
        n2 = Node("n2")

        # (assumes n1 and n2 have an underlay path via their regular interfaces)
        wg1, wg2 = create_wireguard_tunnel(
            n1, n2,
            endpoint_a="192.168.1.1:51820",
            endpoint_b="192.168.1.2:51821",
            ip_a="10.200.0.1/30",
            ip_b="10.200.0.2/30",
        )

        n1.ping("10.200.0.2")
    """
    # --- Derive per-peer allowed-ips (just the peer's host address) ---
    allowed_a = ip_a.split("/")[0] + "/32"
    allowed_b = ip_b.split("/")[0] + "/32"

    # --- Create both interfaces ---
    wg_a = WireGuardInterface(
        if_name_a, node_a, ip_a, listen_port=listen_port_a
    )
    wg_b = WireGuardInterface(
        if_name_b, node_b, ip_b, listen_port=listen_port_b
    )

    # --- Cross-peer registration ---
    wg_a.add_peer(
        peer_public_key=wg_b.public_key,
        endpoint=endpoint_b,
        allowed_ips=allowed_b,
        persistent_keepalive=persistent_keepalive,
    )
    wg_b.add_peer(
        peer_public_key=wg_a.public_key,
        endpoint=endpoint_a,
        allowed_ips=allowed_a,
        persistent_keepalive=persistent_keepalive,
    )

    return wg_a, wg_b
