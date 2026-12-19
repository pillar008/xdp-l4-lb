use anyhow::{Context, Result};
use aya::maps::{Array, Map, MapData, PerCpuArray};
use clap::{Parser, Subcommand};
use std::net::Ipv4Addr;
use std::path::Path;
use std::thread;
use std::time::Duration;

#[repr(C)]
#[derive(Clone, Copy)]
struct LbConfig {
    vip: u32,
    port: u16,
    pad: u16,
}
unsafe impl aya::Pod for LbConfig {}

#[repr(C)]
#[derive(Clone, Copy)]
struct BackendEntry {
    ip: u32,
    weight: u32,
}
unsafe impl aya::Pod for BackendEntry {}

#[derive(Parser)]
#[command(name = "lb-ctl", about = "Control plane for pinned XDP L4 load balancer maps")]
struct Cli {
    #[arg(long, default_value = "/sys/fs/bpf/xdp_lb")]
    pin_root: String,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    Backend {
        #[command(subcommand)]
        cmd: BackendCmd,
    },
    Stats {
        #[arg(long, default_value_t = 2)]
        interval: u64,
        #[arg(long)]
        once: bool,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    Set {
        #[arg(long)]
        vip: Ipv4Addr,
        #[arg(long)]
        port: u16,
    },
}

#[derive(Subcommand)]
enum BackendCmd {
    Set {
        #[arg(long)]
        index: u32,
        #[arg(long)]
        ip: Ipv4Addr,
        #[arg(long, default_value_t = 1)]
        weight: u32,
    },
    Count {
        #[arg(long)]
        count: u32,
    },
}

fn open_array<V: aya::Pod>(path: &Path) -> Result<Array<MapData, V>> {
    let data = MapData::from_pin(path)
        .with_context(|| format!("failed to open pinned map at {}", path.display()))?;
    Array::try_from(Map::Array(data)).context("failed to cast pinned map to Array")
}

fn open_percpu_array<V: aya::Pod>(path: &Path) -> Result<PerCpuArray<MapData, V>> {
    let data = MapData::from_pin(path)
        .with_context(|| format!("failed to open pinned map at {}", path.display()))?;
    PerCpuArray::try_from(Map::PerCpuArray(data))
        .context("failed to cast pinned map to PerCpuArray")
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let root = Path::new(&cli.pin_root);

    match cli.cmd {
        Command::Config {
            cmd: ConfigCmd::Set { vip, port },
        } => {
            let mut cfg_map: Array<_, LbConfig> = open_array(&root.join("lb_cfg_map"))?;
            let entry = LbConfig {
                vip: u32::from(vip).to_be(),
                port,
                pad: 0,
            };
            cfg_map.set(0, entry, 0)?;
            println!("Updated lb_cfg_map[0]: vip={vip} port={port}");
        }
        Command::Backend {
            cmd: BackendCmd::Set { index, ip, weight },
        } => {
            let mut backends_map: Array<_, BackendEntry> = open_array(&root.join("backends_map"))?;
            let entry = BackendEntry {
                ip: u32::from(ip).to_be(),
                weight,
            };
            backends_map.set(index, entry, 0)?;
            println!("Updated backends_map[{index}]: ip={ip} weight={weight}");
        }
        Command::Backend {
            cmd: BackendCmd::Count { count },
        } => {
            let mut count_map: Array<_, u32> = open_array(&root.join("backend_count_map"))?;
            count_map.set(0, count, 0)?;
            println!("Updated backend_count_map[0]: count={count}");
        }
        Command::Stats { interval, once } => {
            let count_map: Array<_, u32> = open_array(&root.join("backend_count_map"))?;
            let backends_map: Array<_, BackendEntry> = open_array(&root.join("backends_map"))?;
            let stats: PerCpuArray<_, u64> = open_percpu_array(&root.join("pkt_stats_map"))?;

            loop {
                let count = count_map.get(&0, 0).unwrap_or(0);
                for idx in 0..count {
                    let ip_str = backends_map
                        .get(&idx, 0)
                        .map(|b| Ipv4Addr::from(u32::from_be(b.ip)).to_string())
                        .unwrap_or_else(|_| "unknown".into());
                    let total: u64 = stats
                        .get(&idx, 0)
                        .map(|vals| vals.iter().copied().sum())
                        .unwrap_or(0);
                    println!("backend[{idx}] ({ip_str}) total pkts: {total}");
                }
                if once {
                    break;
                }
                thread::sleep(Duration::from_secs(interval));
            }
        }
    }

    Ok(())
}
