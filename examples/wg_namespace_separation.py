# SPDX-License-Identifier: GPL-2.0-only
# Copyright (c) 2019-2024 NITK Surathkal

"""
Example 3 — WireGuard with Namespace-Separation (the "New Namespace Solution")
===============================================================================

This example demonstrates the advanced namespace technique documented at
https://www.wireguard.com/netns/ — "Routing All Your Traffic".

Topology (logical)
------------------

    ┌──────────────────────────────────────────────────┐
    │  "physical" namespace                            │
    │  eth0 (underlay, speaks to the outside world)   │
    │  wg0  (born here, UDP socket lives here)        │
    └──────────────────────────┬───────────────────────┘
                               │  wg0 moved to "init" ns
    ┌──────────────────────────▼───────────────────────┐
    │  "init" (default) namespace                      │
    │  wg0  (cleartext packets enter/leave here)       │
    └──────────────────────────────────────────────────┘

In NeST terms, we simulate this with two Node objects:

    physical_ns  – models the physical namespace
    init_ns      – models the (application) init namespace

The WireGuard interface is created inside ``physical_ns`` then moved to
``init_ns``, so its encrypted UDP socket remains in ``physical_ns``.

Run (requires root)
-------------------
    sudo python3 wg_namespace_separation.py
"""

from nest.topology import Node, connect
from nest import engine

# -------------------------------------------------------------------------
# Underlay nodes
# -------------------------------------------------------------------------

physical_ns = Node("phys")    # owns the "real" network link
init_ns = Node("init")        # application traffic flows through here
remote = Node("remote")       # simulated remote WireGuard endpoint

# Create a direct underlay link: physical_ns <-> remote
(eth_phys, eth_remote) = connect(physical_ns, remote)
eth_phys.set_address("192.168.0.1/24")
eth_remote.set_address("192.168.0.2/24")

# remote gets a default route via its underlay interface
remote.add_route("DEFAULT", eth_remote)

# -------------------------------------------------------------------------
# WireGuard on the remote end (ordinary setup)
# -------------------------------------------------------------------------

from nest.topology.wireguard import WireGuardInterface

REMOTE_LISTEN_PORT = 51820
LOCAL_LISTEN_PORT = 51820

wg_remote = WireGuardInterface(
    if_name="wg0",
    node=remote,
    ip_address="10.200.0.2/30",
    listen_port=REMOTE_LISTEN_PORT,
)

# -------------------------------------------------------------------------
# "New namespace solution": create wg0 in physical_ns, move it to init_ns
# -------------------------------------------------------------------------

# Step 1 — create wg0 inside physical_ns so its UDP socket is born there
ret = engine.create_wireguard_interface(physical_ns.id, "wg0")
assert ret == 0, "Failed to create wg0 in physical namespace"

# Step 2 — configure private key while still in physical_ns
priv_key = engine.wg_genkey()
pub_key = engine.wg_pubkey(priv_key)
engine.set_wireguard_private_key(physical_ns.id, "wg0", priv_key)
engine.set_wireguard_listen_port(physical_ns.id, "wg0", LOCAL_LISTEN_PORT)

# Step 3 — move wg0 from physical_ns into init_ns
#          (UDP socket stays in physical_ns — this is the key trick)
ret = engine.move_wireguard_interface(physical_ns.id, "wg0", init_ns.id)
assert ret == 0, "Failed to move wg0 to init namespace"

# Step 4 — configure wg0 from within init_ns
engine.set_wireguard_ip(init_ns.id, "wg0", "10.200.0.1/30")
engine.bring_wireguard_up(init_ns.id, "wg0")

# Step 5 — add the remote as a peer (wg set is run in init_ns)
engine.add_wireguard_peer(
    ns_name=init_ns.id,
    wg_if_name="wg0",
    peer_public_key=wg_remote.public_key,
    endpoint="192.168.0.2:51820",
    allowed_ips="10.200.0.2/32",
    persistent_keepalive=25,
)

# Step 6 — tell remote about init_ns's public key
wg_remote.add_peer(
    peer_public_key=pub_key,
    endpoint="192.168.0.1:51820",
    allowed_ips="10.200.0.1/32",
    persistent_keepalive=25,
)

# Add overlay route in init_ns
engine.exec_subprocess(
    f"ip netns exec {init_ns.id} ip route add 10.200.0.2/32 dev wg0"
)

# -------------------------------------------------------------------------
# Verify
# -------------------------------------------------------------------------

print("\n=== wg show in init_ns ===")
engine.show_wireguard(init_ns.id, "wg0")

print("\n=== wg show on remote ===")
wg_remote.show()

print("\n=== Ping init_ns → remote over WireGuard ===")
init_ns.ping("10.200.0.2", packets=5)
