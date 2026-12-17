//! Per-user policy by socket owner uid: write the `wan.user` rules into the
//! kernel's `UID_RULES` map.
//!
//! The eBPF side asks `bpf_get_socket_uid()` for the uid that owns the
//! packet's socket, so only host-originated traffic is affected (forwarded
//! packets have no local socket). A rule's map value is `UID_MODE_BYPASS`
//! (never captured) or the node verdict (`VERDICT_NODE_BASE + i`) the user's
//! public traffic is forced to. A cgroup rule that matches takes precedence.
//! Uids do not change at runtime, so the map is written once at startup.

use crate::config::UidRule;
use crate::route::StaticMaps;
use anyhow::{Context, Result};
use silk_ebpf_common::UID_MODE_BYPASS;
use std::sync::Arc;
use tokio::sync::Mutex;

pub async fn start(rules: &[UidRule], nodes: &[String], maps: &Arc<Mutex<StaticMaps>>) -> Result<()> {
    let mut maps = maps.lock().await;
    let (mut bypass, mut forced) = (0usize, 0usize);
    for r in rules {
        let mode = crate::cgroup::parse_mode(&format!("uid {}", r.uid), &r.mode, nodes)?;
        maps.uid_rules
            .insert(r.uid, mode, 0)
            .with_context(|| format!("write uid rule {}", r.uid))?;
        if mode == UID_MODE_BYPASS {
            bypass += 1;
        } else {
            forced += 1;
        }
        tracing::info!(
            uid = r.uid,
            policy = if mode == UID_MODE_BYPASS { "bypass" } else { r.mode.as_str() },
            verdict = mode,
            "uid rule written to kernel"
        );
    }
    tracing::info!(
        bypass,
        forced_to_node = forced,
        "kernel uid rules populated (host traffic only; a matching cgroup rule wins)"
    );
    Ok(())
}
