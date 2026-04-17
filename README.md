# NeST WireGuard Integration

This repository contains the WireGuard (Layer 3 VPN) integration for the [NeST (Network Stack Tester)](https://gitlab.com/nitk-nest/nest) framework. 

WireGuard is a modern, incredibly fast, and secure VPN protocol built directly into the Linux kernel (since v5.6). This integration brings native WireGuard capabilities into NeST's network namespaces, allowing network researchers and testers to model and evaluate encrypted WireGuard tunnels dynamically using simple Python APIs.

## Architecture & Implementation

The implementation completely mirrors the standard two-layer NeST design pattern:

1. **Engine Layer (`nest/engine/wireguard.py`)**: 
   A suite of low-level wrappers abstracting `ip netns` and the `wg` CLI tooling. Controls key generation, interface birth, namespace movement, and peer mappings safely.
2. **Topology Layer (`nest/topology/wireguard.py`)**: 
   A high-level, object-oriented API focused on user experience. Exposes the `WireGuardInterface` object and an extremely simple `create_wireguard_tunnel(...)` factory to provision tunnels between two emulated nodes seamlessly.

## Testing & Verification

Since macOS does not include Linux network namespaces or `libc` compatibility natively, NeST requires a Linux environment to run its test suite. 

To run the unit tests directly inside a lightweight Docker container, execute:
```bash
docker run --rm -v $(pwd):/workspace -w /workspace ubuntu:22.04 /bin/bash -c "apt-get update && apt-get install -y python3 python3-pip iproute2 wireguard-tools iputils-ping && pip3 install -r nest/requirements.txt && pip3 install pytest && python3 -m pytest tests/test_wireguard.py -v"
```

## Examples Included

The `examples/` directory contains complete topology simulations to get you started immediately. Run these using root inside a Linux machine (or `--privileged` docker container!):

1. **`wg_simple_p2p.py`**: A quick, point-to-point WireGuard tunnel connecting two simulated nodes over an underlay router.
2. **`wg_hub_spoke.py`**: A multi-peer WireGuard central hub, routing VPN traffic for multiple connected spokes securely. 
3. **`wg_namespace_separation.py`**: An advanced "Birth Namespace" technique where the encrypted UDP socket is isolated on a physical interface namespace whilst all cleartext data is handled in an isolated `init` application namespace!

![WireGuard built for NeST](https://www.wireguard.com/img/wireguard.svg)
