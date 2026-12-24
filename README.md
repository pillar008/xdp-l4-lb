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
