# SPDX-License-Identifier: GPL-2.0-only
# Copyright (c) 2019-2024 NITK Surathkal

"""
Engine-layer WireGuard support.

All WireGuard kernel interactions (key generation, interface creation,
peer configuration, namespace movement) live here.  Higher-level topology
APIs import from this module via `nest.engine`.
"""

import logging

from .exec import exec_subprocess

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Key management
# ---------------------------------------------------------------------------

def wg_genkey():
    """
    Generate a WireGuard private key.

    Returns
    -------
    str
        Base64-encoded private key, or empty string on failure.
    """
    from subprocess import Popen, PIPE

    with Popen(["wg", "genkey"], stdout=PIPE, stderr=PIPE) as proc:
        stdout, stderr = proc.communicate()
        if proc.returncode != 0:
            logger.error("wg genkey failed: %s", stderr.decode().strip())
            return ""
        return stdout.decode().strip()


def wg_pubkey(private_key: str):
    """
    Derive the WireGuard public key from a private key.

    Parameters
    ----------
    private_key : str
        Base64-encoded private key.

    Returns
    -------
    str
        Base64-encoded public key, or empty string on failure.
    """
    from subprocess import Popen, PIPE

    with Popen(
        ["wg", "pubkey"], stdin=PIPE, stdout=PIPE, stderr=PIPE
    ) as proc:
        stdout, stderr = proc.communicate(input=private_key.encode())
        if proc.returncode != 0:
            logger.error("wg pubkey failed: %s", stderr.decode().strip())
            return ""
        return stdout.decode().strip()


# ---------------------------------------------------------------------------
# Interface lifecycle
# ---------------------------------------------------------------------------

def create_wireguard_interface(ns_name: str, wg_if_name: str):
    """
    Create a WireGuard interface *inside* a network namespace.

    When created inside a namespace the encrypted UDP socket is also
    bound to that namespace (its "birth namespace"), which is the
    recommended pattern from https://www.wireguard.com/netns/.

    Parameters
    ----------
    ns_name : str
        Name of the network namespace (NeST node id) where the interface
        will be born.
    wg_if_name : str
        Name to give the WireGuard interface (e.g. ``wg0``).

    Returns
    -------
    int
        Return code of the underlying ``ip`` call.
    """
    return exec_subprocess(
        f"ip netns exec {ns_name} ip link add {wg_if_name} type wireguard"
    )


def delete_wireguard_interface(ns_name: str, wg_if_name: str):
    """
    Delete a WireGuard interface from a network namespace.

    Parameters
    ----------
    ns_name : str
        Namespace that owns the interface.
    wg_if_name : str
        Name of the WireGuard interface to remove.

    Returns
    -------
    int
        Return code of the underlying ``ip`` call.
    """
    return exec_subprocess(
        f"ip netns exec {ns_name} ip link delete {wg_if_name}"
    )


def move_wireguard_interface(src_ns: str, wg_if_name: str, dst_ns: str):
    """
    Move a WireGuard interface from one namespace to another.

    The interface's "birth namespace" (where its UDP socket lives) does
    **not** change.  This is intentional and is described in
    https://www.wireguard.com/netns/.

    Parameters
    ----------
    src_ns : str
        Source namespace name.
    wg_if_name : str
        Name of the WireGuard interface.
    dst_ns : str
        Destination namespace name.

    Returns
    -------
    int
        Return code of the underlying ``ip`` call.
    """
    return exec_subprocess(
        f"ip netns exec {src_ns} ip link set {wg_if_name} netns {dst_ns}"
    )


# ---------------------------------------------------------------------------
# Interface configuration
# ---------------------------------------------------------------------------

def set_wireguard_ip(ns_name: str, wg_if_name: str, ip_addr: str):
    """
    Assign an IP address to a WireGuard interface.

    Parameters
    ----------
    ns_name : str
        Namespace containing the interface.
    wg_if_name : str
        WireGuard interface name.
    ip_addr : str
        CIDR address string, e.g. ``10.0.0.1/24``.

    Returns
    -------
    int
        Return code of the underlying ``ip`` call.
    """
    return exec_subprocess(
        f"ip netns exec {ns_name} ip addr add {ip_addr} dev {wg_if_name}"
    )


def set_wireguard_private_key(ns_name: str, wg_if_name: str, private_key: str):
    """
    Configure the private key of a WireGuard interface.

    The private key is written to a temporary file and read by ``wg set``
    so that it is not exposed in the process list.

    Parameters
    ----------
    ns_name : str
        Namespace containing the interface.
    wg_if_name : str
        WireGuard interface name.
    private_key : str
        Base64-encoded private key.

    Returns
    -------
    int
        Return code of the underlying command.
    """
    import tempfile
    import os

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".key", delete=False
    ) as tmp:
        tmp.write(private_key)
        tmp_path = tmp.name

    try:
        ret = exec_subprocess(
            f"ip netns exec {ns_name} wg set {wg_if_name} private-key {tmp_path}"
        )
    finally:
        os.unlink(tmp_path)

    return ret


def set_wireguard_listen_port(ns_name: str, wg_if_name: str, port: int):
    """
    Set the UDP listen port of a WireGuard interface.

    Parameters
    ----------
    ns_name : str
        Namespace containing the interface.
    wg_if_name : str
        WireGuard interface name.
    port : int
        UDP port number (1–65535).

    Returns
    -------
    int
        Return code of the ``wg set`` command.
    """
    return exec_subprocess(
        f"ip netns exec {ns_name} wg set {wg_if_name} listen-port {port}"
    )


def bring_wireguard_up(ns_name: str, wg_if_name: str):
    """
    Bring a WireGuard interface up.

    Parameters
    ----------
    ns_name : str
        Namespace containing the interface.
    wg_if_name : str
        WireGuard interface name.

    Returns
    -------
    int
        Return code of the underlying ``ip link set`` command.
    """
    return exec_subprocess(
        f"ip netns exec {ns_name} ip link set {wg_if_name} up"
    )


def bring_wireguard_down(ns_name: str, wg_if_name: str):
    """
    Bring a WireGuard interface down.

    Parameters
    ----------
    ns_name : str
        Namespace containing the interface.
    wg_if_name : str
        WireGuard interface name.

    Returns
    -------
    int
        Return code of the underlying ``ip link set`` command.
    """
    return exec_subprocess(
        f"ip netns exec {ns_name} ip link set {wg_if_name} down"
    )


# ---------------------------------------------------------------------------
# Peer management
# ---------------------------------------------------------------------------

def add_wireguard_peer(
    ns_name: str,
    wg_if_name: str,
    peer_public_key: str,
    endpoint: str,
    allowed_ips: str,
    persistent_keepalive: int = 0,
):
    """
    Add or update a WireGuard peer on an interface.

    Parameters
    ----------
    ns_name : str
        Namespace containing the interface.
    wg_if_name : str
        WireGuard interface name.
    peer_public_key : str
        Base64-encoded public key of the remote peer.
    endpoint : str
        ``host:port`` string of the remote peer's UDP endpoint.
    allowed_ips : str
        Comma-separated list of CIDR ranges whose traffic is routed through
        this peer, e.g. ``10.0.0.2/32``.
    persistent_keepalive : int, optional
        Seconds between keepalive packets (0 = disabled).

    Returns
    -------
    int
        Return code of the ``wg set peer`` command.
    """
    cmd = (
        f"ip netns exec {ns_name} wg set {wg_if_name} peer {peer_public_key}"
        f" endpoint {endpoint}"
        f" allowed-ips {allowed_ips}"
    )
    if persistent_keepalive > 0:
        cmd += f" persistent-keepalive {persistent_keepalive}"

    return exec_subprocess(cmd)


def remove_wireguard_peer(ns_name: str, wg_if_name: str, peer_public_key: str):
    """
    Remove a WireGuard peer from an interface.

    Parameters
    ----------
    ns_name : str
        Namespace containing the interface.
    wg_if_name : str
        WireGuard interface name.
    peer_public_key : str
        Base64-encoded public key of the peer to remove.

    Returns
    -------
    int
        Return code of the ``wg set peer remove`` command.
    """
    return exec_subprocess(
        f"ip netns exec {ns_name} wg set {wg_if_name}"
        f" peer {peer_public_key} remove"
    )


# ---------------------------------------------------------------------------
# Diagnostics
# ---------------------------------------------------------------------------

def show_wireguard(ns_name: str, wg_if_name: str = ""):
    """
    Print WireGuard interface status (``wg show``).

    Parameters
    ----------
    ns_name : str
        Namespace containing the interface.
    wg_if_name : str, optional
        Interface name.  If empty, all WireGuard interfaces are shown.

    Returns
    -------
    int
        Return code of the ``wg show`` command.
    """
    cmd = f"ip netns exec {ns_name} wg show"
    if wg_if_name:
        cmd += f" {wg_if_name}"
    return exec_subprocess(cmd)
