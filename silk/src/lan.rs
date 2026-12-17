//! Per-LAN-device policy (`lan:` config): write the device rules into the
//! kernel's LAN_V4 / LAN_V6 / LAN_MAC maps.
//!
//! The eBPF LAN ingress hook matches the *source* of forwarded packets: MAC
//! entries win over IP entries (a device keeps its policy when DHCP hands it
//! a new address), and IPv4/IPv6 use longest-prefix match so a bare IP is
//! simply a /32 (/128) entry. A rule's map value is `LAN_MODE_BYPASS` (never
//! captured, always direct) or the node verdict (`VERDICT_NODE_BASE + i`)
//! whose public traffic is forced through that node — same encoding and same
//! "block still wins, DNS hijack stays, local/private keeps its verdict"
//! semantics as the cgroup/uid forced path. Device addresses do not change
//! the config at runtime, so the maps are written once at startup.

use crate::config::LanRule;
use crate::route::StaticMaps;
use anyhow::{Context, Result};
use silk_ebpf_common::LAN_MODE_BYPASS;
use std::sync::Arc;
use tokio::sync::Mutex;

pub async fn start(
    rules: &[LanRule],
    nodes: &[String],
    maps: &Arc<Mutex<StaticMaps>>,
) -> Result<()> {
    let mut maps = maps.lock().await;
    let (mut bypass, mut forced) = (0usize, 0usize);
    for r in rules {
        let mode = crate::cgroup::parse_mode(
            &format!("lan {}", r.target_display()),
            &r.mode,
            nodes,
        )?;
        maps.insert_lan_rule(&r.target, mode)
            .with_context(|| format!("write lan rule {}", r.target_display()))?;
        if mode == LAN_MODE_BYPASS {
            bypass += 1;
        } else {
            forced += 1;
        }
        tracing::info!(
            device = r.target_display(),
            policy = if mode == LAN_MODE_BYPASS { "bypass" } else { r.mode.as_str() },
            verdict = mode,
            "lan device rule written to kernel"
        );
    }
    tracing::info!(
        bypass,
        forced_to_node = forced,
        "kernel lan device rules populated (forwarded LAN traffic only; MAC wins over IP)"
    );
    Ok(())
}
