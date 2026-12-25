# xdp-l4-lb

An XDP (eBPF) Layer 4 load balancer (`xdp_l4_dnat`) with pinned maps and a Rust CLI (`lb-ctl`) for live VIP/backend updates and per-CPU packet counters.

## Requirements

- Linux kernel with XDP support
- `clang`, `llvm`, `iproute2`, `bpftool`, and Rust (`cargo` / `rustc`) if building from source
- `sudo` / root privileges for loading XDP programs and managing network namespaces

## Quickstart (Build & Install)

```bash
git clone <your-repo-url>
cd xdp-l4-lb
sudo env "PATH=$PATH:$HOME/.cargo/bin" "RUSTUP_HOME=$HOME/.rustup" "CARGO_HOME=$HOME/.cargo" make install

## Demo (2-Minute Lab Walkthrough)

1. **Bring up namespaces, load `xdp_l4_dnat`, and seed maps**
   ```bash
   cd ~/xdp-l4-lb
   sudo ./scripts/up.sh
   ```
   ```text
   Updated lb_cfg_map[0]: vip=10.10.0.2 port=8080
   Updated backends_map[0]: ip=10.10.1.2 weight=1
   Updated backends_map[1]: ip=10.10.2.2 weight=1
   Updated backend_count_map[0]: count=2
   ```

2. **Send 10 UDP packets to the VIP and inspect counters**
   ```bash
   sudo ip netns exec ns-client bash -c 'for i in $(seq 1 10); do echo "p$i" > /dev/udp/10.10.0.2/8080; done'
   sudo lb-ctl stats --once
   ```
   ```text
   backend[0] (10.10.1.2) total pkts: 7
   backend[1] (10.10.2.2) total pkts: 3
   ```

3. **Verify XDP attachment and pinned BPF objects**
   ```bash
   sudo ip netns exec ns-lb ip link show veth-lb-cli
   ls -la /sys/fs/bpf/xdp_lb
   ```
   ```text
   prog/xdp id 151 name xdp_l4_dnat tag 6a620daf697d4549 jited
   backend_count_map  backends_map  lb_cfg_map  pkt_stats_map  prog
   ```

4. **Tear down namespaces and unpin maps**
   ```bash
   make demo-down
   ```
