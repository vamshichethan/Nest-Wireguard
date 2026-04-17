# SPDX-License-Identifier: GPL-2.0-only
# Copyright (c) 2019-2024 NITK Surathkal

"""
Example 2 — Multi-Peer WireGuard Hub-and-Spoke
===============================================

Topology (underlay)
-------------------

    client1 ──┐
    client2 ──┤── switch ── server
    client3 ──┘

Overlay (WireGuard VPN)
-----------------------

    server                 10.100.0.1/24
    client1                10.100.0.2/24
    client2                10.100.0.3/24
    client3                10.100.0.4/24

The server acts as a WireGuard hub; each client has a tunnel back to the
server.  This demonstrates how NeST can model larger VPN topologies.

Run (requires root)
-------------------
    sudo python3 wg_hub_spoke.py
"""

from nest.topology import Node, connect
from nest.topology.wireguard import WireGuardInterface

# -------------------------------------------------------------------------
# Underlay topology
# -------------------------------------------------------------------------

VPN_SERVER_PORT = 51820
VPN_SUBNET = "10.100.0"

server = Node("server")
clients = [Node(f"c{i}") for i in range(1, 4)]

all_nodes = [server] + clients

# Underlay: each client connects to the server through a dedicated link
underlay_server_ips = {}   # client_node -> server-side IP of the link
underlay_client_ips = {}   # client_node -> client-side IP of the link

for idx, client in enumerate(clients, start=1):
    subnet_base = f"10.{idx}.0"
    srv_ip = f"{subnet_base}.1/24"
    cli_ip = f"{subnet_base}.2/24"

    (eth_srv, eth_cli) = connect(server, client)
    eth_srv.set_address(srv_ip)
    eth_cli.set_address(cli_ip)

    underlay_server_ips[client] = f"{subnet_base}.1"
    underlay_client_ips[client] = f"{subnet_base}.2"

    # Clients route everything via the server by default
    client.add_route("DEFAULT", eth_cli)

# -------------------------------------------------------------------------
# WireGuard overlay on the server
# -------------------------------------------------------------------------

wg_server = WireGuardInterface(
    if_name="wg0",
    node=server,
    ip_address=f"{VPN_SUBNET}.1/24",
    listen_port=VPN_SERVER_PORT,
)

# -------------------------------------------------------------------------
# WireGuard overlay on each client
# -------------------------------------------------------------------------

wg_clients = []
for idx, client in enumerate(clients, start=2):
    wg_cli = WireGuardInterface(
        if_name="wg0",
        node=client,
        ip_address=f"{VPN_SUBNET}.{idx}/24",
        listen_port=VPN_SERVER_PORT,
    )

    server_endpoint = f"{underlay_server_ips[client]}:{VPN_SERVER_PORT}"
    client_vpn_ip = f"{VPN_SUBNET}.{idx}/32"
    server_vpn_ip = f"{VPN_SUBNET}.1/32"

    # Client → server
    wg_cli.add_peer(
        peer_public_key=wg_server.public_key,
        endpoint=server_endpoint,
        allowed_ips=f"{VPN_SUBNET}.0/24",   # all VPN traffic via server
        persistent_keepalive=25,
    )

    # Server → this client
    client_underlay_ip = underlay_client_ips[client]
    wg_server.add_peer(
        peer_public_key=wg_cli.public_key,
        endpoint=f"{client_underlay_ip}:{VPN_SERVER_PORT}",
        allowed_ips=client_vpn_ip,
        persistent_keepalive=25,
    )

    wg_clients.append(wg_cli)

# -------------------------------------------------------------------------
# Validate
# -------------------------------------------------------------------------

print("\n=== WireGuard server status ===")
wg_server.show()

for idx, (client, wg_cli) in enumerate(zip(clients, wg_clients), start=2):
    print(f"\n=== WireGuard client {client.name} status ===")
    wg_cli.show()

print("\n=== Ping: client1 → server VPN ===")
clients[0].ping(f"{VPN_SUBNET}.1", packets=3)

print("\n=== Ping: client2 → server VPN ===")
clients[1].ping(f"{VPN_SUBNET}.1", packets=3)

print("\n=== Ping: client3 → server VPN ===")
clients[2].ping(f"{VPN_SUBNET}.1", packets=3)
