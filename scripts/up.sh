#!/usr/bin/env bash
set -euo pipefail
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

for ns in ns-client ns-lb ns-be1 ns-be2; do
  ip netns add "$ns" 2>/dev/null || true
done

if ! ip netns exec ns-lb ip link show veth-lb-cli >/dev/null 2>&1; then
  ip link del veth-cli-lb 2>/dev/null || true
      ip link add veth-cli-lb type veth peer name veth-lb-cli
  ip link set veth-cli-lb netns ns-client
  ip link set veth-lb-cli netns ns-lb
fi
if ! ip netns exec ns-lb ip link show veth-lb-be1 >/dev/null 2>&1; then
  ip link add veth-lb-be1 type veth peer name veth-be1
  ip link set veth-lb-be1 netns ns-lb
  ip link set veth-be1 netns ns-be1
fi
if ! ip netns exec ns-lb ip link show veth-lb-be2 >/dev/null 2>&1; then
  ip link add veth-lb-be2 type veth peer name veth-be2
  ip link set veth-lb-be2 netns ns-lb
  ip link set veth-be2 netns ns-be2
fi

ip netns exec ns-client ip link set lo up
ip netns exec ns-client ip addr replace 10.10.0.1/24 dev veth-cli-lb
ip netns exec ns-client ip link set veth-cli-lb up
ip netns exec ns-client ip route replace default via 10.10.0.2

ip netns exec ns-lb ip link set lo up
ip netns exec ns-lb ip addr replace 10.10.0.2/24 dev veth-lb-cli
ip netns exec ns-lb ip addr replace 10.10.1.1/24 dev veth-lb-be1
ip netns exec ns-lb ip addr replace 10.10.2.1/24 dev veth-lb-be2
ip netns exec ns-lb ip link set veth-lb-cli up
ip netns exec ns-lb ip link set veth-lb-be1 up
ip netns exec ns-lb ip link set veth-lb-be2 up
ip netns exec ns-lb sysctl -w net.ipv4.ip_forward=1 >/dev/null

ip netns exec ns-be1 ip link set lo up
ip netns exec ns-be1 ip addr replace 10.10.1.2/24 dev veth-be1
ip netns exec ns-be1 ip link set veth-be1 up
ip netns exec ns-be1 ip route replace default via 10.10.1.1

ip netns exec ns-be2 ip link set lo up
ip netns exec ns-be2 ip addr replace 10.10.2.2/24 dev veth-be2
ip netns exec ns-be2 ip link set veth-be2 up
ip netns exec ns-be2 ip route replace default via 10.10.2.1

# Warm ARP so bpf_fib_lookup does not return NO_NEIGH on first packets
ip netns exec ns-lb ping -c 1 -W 1 10.10.1.2 >/dev/null 2>&1 || true
ip netns exec ns-lb ping -c 1 -W 1 10.10.2.2 >/dev/null 2>&1 || true

mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true
rm -rf /sys/fs/bpf/xdp_lb
mkdir -p /sys/fs/bpf/xdp_lb
bpftool prog load "$REPO_DIR/bpf/xdp_lb.bpf.o" /sys/fs/bpf/xdp_lb/prog type xdp pinmaps /sys/fs/bpf/xdp_lb
nsenter --net=/var/run/netns/ns-lb ip link set dev veth-lb-cli xdp off 2>/dev/null || true
nsenter --net=/var/run/netns/ns-lb bpftool net attach xdp pinned /sys/fs/bpf/xdp_lb/prog dev veth-lb-cli

"$REPO_DIR/scripts/lb-ctl.sh" config set --vip 10.10.0.2 --port 8080
"$REPO_DIR/scripts/lb-ctl.sh" backend set --index 0 --ip 10.10.1.2 --weight 1
"$REPO_DIR/scripts/lb-ctl.sh" backend set --index 1 --ip 10.10.2.2 --weight 1
"$REPO_DIR/scripts/lb-ctl.sh" backend count --count 2
