use anyhow::{Context, Result};
use aya::maps::{Array, Map, MapData, PerCpuArray};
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

fn open_array<V: aya::Pod>(path: &Path) -> Result<Array<MapData, V>> {
    let data = MapData::from_pin(path)
        .with_context(|| format!("failed to open pinned map at {}", path.display()))?;
    Array::try_from(Map::Array(data)).context("failed to cast pinned map to Array")
}

fn main() -> Result<()> {
    let pin_root = Path::new("/sys/fs/bpf/xdp_lb");

    let mut cfg_map: Array<_, LbConfig> = open_array(&pin_root.join("lb_cfg_map"))?;
    let mut backends_map: Array<_, BackendEntry> = open_array(&pin_root.join("backends_map"))?;
    let mut count_map: Array<_, u32> = open_array(&pin_root.join("backend_count_map"))?;

    let stats_data = MapData::from_pin(pin_root.join("pkt_stats_map"))?;
    let stats: PerCpuArray<_, u64> = PerCpuArray::try_from(Map::PerCpuArray(stats_data))?;

    let vip = u32::from(Ipv4Addr::new(10, 10, 0, 2)).to_be();
    cfg_map.set(0, LbConfig { vip, port: 8080, pad: 0 }, 0)?;

    let be_ips = [
        Ipv4Addr::new(10, 10, 1, 2),
        Ipv4Addr::new(10, 10, 2, 2),
    ];
    for (idx, ip) in be_ips.iter().enumerate() {
        backends_map.set(
            idx as u32,
            BackendEntry {
                ip: u32::from(*ip).to_be(),
                weight: 1,
            },
            0,
        )?;
    }
    count_map.set(0, be_ips.len() as u32, 0)?;

    println!("Seeded lb_cfg_map and {} backends", be_ips.len());
    loop {
        for idx in 0..be_ips.len() as u32 {
            if let Ok(vals) = stats.get(&idx, 0) {
                let total: u64 = vals.iter().copied().sum();
                println!("backend[{idx}] ({}) total pkts: {total}", be_ips[idx as usize]);
            }
        }
        thread::sleep(Duration::from_secs(2));
    }
}
