# SPDX-License-Identifier: GPL-2.0-only
# Copyright (c) 2019-2024 NITK Surathkal

"""
Example 1 — Simple Point-to-Point WireGuard Tunnel
====================================================

Topology
--------

    n1 ──(eth)── router ──(eth)── n2
     └─────── WireGuard VPN ──────┘

Two hosts (n1, n2) connected via a router using regular veth interfaces.
A WireGuard tunnel is then established directly between n1 and n2 over
the underlay network.

Run (requires root)
-------------------
    sudo python3 wg_simple_p2p.py
"""

# NOTE: Replace `from nest ...` imports with the actual NeST package imports
# once this patch is merged upstream.  For standalone testing the topology
# module is imported directly.

from nest.topology import Node, connect

# WireGuard topology API (new)
from nest.topology.wireguard import WireGuardInterface

# -------------------------------------------------------------------------
# Build the underlay topology
# -------------------------------------------------------------------------

# Create nodes
n1 = Node("n1")
n2 = Node("n2")
router = Node("r1")

# Enable IP forwarding on the router
router.enable_ip_forwarding()

# Connect n1 <-> router (underlay)
(eth_n1, eth_r1) = connect(n1, router)
eth_n1.set_address("192.168.1.1/24")
eth_r1.set_address("192.168.1.254/24")

# Connect router <-> n2 (underlay)
(eth_r2, eth_n2) = connect(router, n2)
eth_r2.set_address("192.168.2.254/24")
eth_n2.set_address("192.168.2.1/24")

# Add underlay default routes
n1.add_route("DEFAULT", eth_n1)
n2.add_route("DEFAULT", eth_n2)

# -------------------------------------------------------------------------
# Configure WireGuard overlay
# -------------------------------------------------------------------------

# Underlay endpoints — these are the IPs that the WireGuard UDP packets use.
# n1's underlay IP as seen by n2 (via the router)
ENDPOINT_N1 = "192.168.1.1:51820"
# n2's underlay IP as seen by n1 (via the router)
ENDPOINT_N2 = "192.168.2.1:51821"

# Create WireGuard interfaces
wg1 = WireGuardInterface(
    if_name="wg0",
    node=n1,
    ip_address="10.200.0.1/30",
    listen_port=51820,
)

wg2 = WireGuardInterface(
    if_name="wg0",
    node=n2,
    ip_address="10.200.0.2/30",
    listen_port=51821,
)

# Exchange public keys and register peers
wg1.add_peer(
    peer_public_key=wg2.public_key,
    endpoint=ENDPOINT_N2,
    allowed_ips="10.200.0.2/32",
    persistent_keepalive=25,
)

wg2.add_peer(
    peer_public_key=wg1.public_key,
    endpoint=ENDPOINT_N1,
    allowed_ips="10.200.0.1/32",
    persistent_keepalive=25,
)

# -------------------------------------------------------------------------
# Validate the tunnel
# -------------------------------------------------------------------------

print("\n=== WireGuard interface status on n1 ===")
wg1.show()

print("\n=== WireGuard interface status on n2 ===")
wg2.show()

print("\n=== Ping n1 → n2 over WireGuard (VPN addresses) ===")
n1.ping("10.200.0.2", packets=5)

print("\n=== Ping n2 → n1 over WireGuard (VPN addresses) ===")
n2.ping("10.200.0.1", packets=5)
