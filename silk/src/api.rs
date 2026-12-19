//! Minimal REST API + single-page panel.
//!
//! JSON endpoints backed by the kernel maps and shared engine state:
//!   GET  /api/overview     — interfaces, counters, per-node traffic, DNS stats
//!   GET  /api/connections  — the live FLOW_TRACK connection table
//!   GET  /api/logs?after=N — incremental log lines from the ring buffer
//!   GET  /api/groups       — `type: group` nodes, their members and selection
//!   POST /api/groups/select {"group": "...", "outbound": "..."}
//!                          — switch a group's active outbound (the only write)
//!
//! Auth: `general.api-secret` (optional; empty = no authentication).
//! `POST /login {"secret": ...}` sets an HttpOnly cookie; API clients may
//! also send `Authorization: Bearer <token>`. The token is random per run
//! and lives only in memory. The panel HTML is embedded via `include_str!`.
//!
//! The server never touches the datapath: map reads happen in
//! `spawn_blocking` while holding the same tokio Mutex as the janitor, so
//! they simply wait for it like any other reader.

use anyhow::{Context, Result};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, SET_COOKIE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{json, Value};
use silk_ebpf_common::{IPPROTO_TCP, IPPROTO_UDP, TCP_STATE_CLOSING, VERDICT_BLOCK, VERDICT_DIRECT, VERDICT_NODE_BASE, VERDICT_PROXY};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use crate::log_buffer::LogBuffer;
use crate::route::{ConfigKeys, StaticMaps};

/// Panel page, embedded at compile time.
use crate::api_panel::PANEL_HTML;

/// Login page shown when the panel is requested without a valid session.
const LOGIN_HTML: &str = r#"<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>silk 登录</title><style>
body{font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#111;color:#eee}
form{background:#1c1c1e;padding:2rem 2.5rem;border-radius:12px;display:grid;gap:.8rem;min-width:260px}
input{background:#2c2c2e;border:1px solid #48484a;border-radius:6px;padding:.5rem .7rem;color:#eee;font-size:14px}
button{background:#0a84ff;border:none;border-radius:6px;padding:.5rem;color:#fff;font-size:14px;cursor:pointer}
.err{color:#ff453a;font-size:12px;min-height:1em}</style></head><body>
<form onsubmit="return doLogin(event)">
<h2 style="margin:.2rem 0 0">silk</h2>
<input id="secret" type="password" placeholder="api-secret" autofocus>
<button>登录</button><div class="err" id="err"></div></form>
<script>
async function doLogin(e){e.preventDefault();
const r=await fetch('/login',{method:'POST',headers:{'content-type':'application/json'},
body:JSON.stringify({secret:document.getElementById('secret').value})});
if(r.ok){location.reload()}else{document.getElementById('err').textContent='密码错误'}}
</script></body></html>"#;

/// Everything the handlers need. Shared via `Arc`.
pub struct Api {
    secret: String,
    /// Random per-run token; equals the cookie / bearer value.
    token: String,
    maps: Arc<Mutex<StaticMaps>>,
    logs: Arc<LogBuffer>,
    dns: Option<Arc<crate::dns::DnsEngine>>,
    rules: crate::route::SharedRules,
    nodes: Arc<crate::outbound::Nodes>,
    /// Where group selections are remembered (None = memory only).
    store: Option<Arc<crate::store::Store>>,
    /// Static facts from the startup config.
    info: Info,
}

/// Read-only startup facts that never change between reloads.
pub struct Info {
    pub lan: Option<String>,
    pub wan: Option<String>,
    pub mark: Option<u32>,
    pub node_names: Vec<String>,
    pub final_verdict: String,
    pub rule_counts: RuleCounts,
}

pub struct RuleCounts {
    pub cidr_v4: usize,
    pub cidr_v6: usize,
    pub ports: usize,
    pub domain: usize,
}

impl From<&ConfigKeys> for RuleCounts {
    fn from(k: &ConfigKeys) -> Self {
        Self {
            cidr_v4: k.cidr_v4.len(),
            cidr_v6: k.cidr_v6.len(),
            ports: k.ports.len(),
            domain: 0, // filled from the live rules engine
        }
    }
}

/// Resolve `general.api` into a bindable `host:port`. Accepts `9095`,
/// `:9095` or a full `host:port`. With no host: 0.0.0.0 when a LAN
/// interface is configured, otherwise 127.0.0.1.
pub fn resolve_bind(spec: &str, has_lan: bool) -> Result<String> {
    let spec = spec.trim();
    let default_host = if has_lan { "0.0.0.0" } else { "127.0.0.1" };
    let port_only = spec.strip_prefix(':').unwrap_or(spec);
    if !port_only.is_empty() && port_only.bytes().all(|b| b.is_ascii_digit()) {
        let port: u16 = port_only
            .parse()
            .with_context(|| format!("general.api: invalid port {spec:?}"))?;
        return Ok(format!("{default_host}:{port}"));
    }
    match spec.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.parse::<u16>().is_ok() => Ok(spec.to_string()),
        _ => anyhow::bail!("general.api: expected a port, \":port\" or \"host:port\", got {spec:?}"),
    }
}

#[allow(clippy::too_many_arguments)]
/// Bind + serve forever. Called once at startup, after the datapath is up.
pub async fn serve(
    bind: String,
    secret: String,
    maps: Arc<Mutex<StaticMaps>>,
    logs: Arc<LogBuffer>,
    dns: Option<Arc<crate::dns::DnsEngine>>,
    rules: crate::route::SharedRules,
    nodes: Arc<crate::outbound::Nodes>,
    store: Option<Arc<crate::store::Store>>,
    info: Info,
) -> Result<()> {
    let mut token = [0u8; 16];
    rand::Rng::fill(&mut rand::thread_rng(), &mut token);
    let state = Arc::new(Api {
        secret,
        token: hex::encode(token),
        maps,
        logs,
        dns,
        rules,
        nodes,
        store,
        info,
    });
    let listener = TcpListener::bind(&bind)
        .await
        .with_context(|| format!("api: bind {bind}"))?;
    tracing::info!(bind = %bind, "api panel listening");
    loop {
        let (stream, _peer) = listener.accept().await?;
        // Panel traffic is tiny; a modest read timeout keeps sockets clean.
        let io = TokioIo::new(stream);
        let st = state.clone();
        tokio::spawn(async move {
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Some(Duration::from_secs(10)))
                .serve_connection(io, service_fn(move |req| {
                    let st = st.clone();
                    async move { handle(st, req).await }
                }))
                .await;
        });
    }
}

type Resp = Response<Full<Bytes>>;

async fn handle(state: Arc<Api>, req: Request<Incoming>) -> std::result::Result<Resp, std::convert::Infallible> {
    let path = req.uri().path();
    let method = req.method().as_str();

    let resp = match (method, path) {
        ("POST", "/login") => login(&state, req).await,
        _ if !authorized(&state, &req) => {
            if path.starts_with("/api/") {
                error(StatusCode::UNAUTHORIZED, "unauthorized")
            } else {
                html(StatusCode::OK, LOGIN_HTML)
            }
        }
        ("GET", "/") => html(StatusCode::OK, PANEL_HTML),
        ("GET", "/api/overview") => overview(&state).await,
        ("GET", "/api/connections") => connections(&state).await,
        ("GET", "/api/logs") => logs(&state, req.uri().query()),
        ("GET", "/api/groups") => groups(&state),
        ("POST", "/api/groups/select") => select_group(&state, req).await,
        _ => error(StatusCode::NOT_FOUND, "not found"),
    };
    Ok(resp)
}

// ---------- auth ----------

fn authorized<B>(state: &Api, req: &Request<B>) -> bool {
    // No api-secret configured: the panel is open.
    state.secret.is_empty() || token_ok(&state.token, req)
}

/// Token check, decoupled from the state so it is unit-testable without
/// the kernel maps.
fn token_ok<B>(token: &str, req: &Request<B>) -> bool {
    if let Some(v) = req.headers().get(AUTHORIZATION).and_then(|v| v.to_str().ok())
        && v.strip_prefix("Bearer ").is_some_and(|t| t == token)
    {
        return true;
    }
    req.headers()
        .get(COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|cookies| {
            cookies.split(';').find_map(|c| {
                let c = c.trim();
                c.strip_prefix("silk_api=").map(|t| t == token)
            })
        })
        .unwrap_or(false)
}

async fn login(state: &Api, req: Request<Incoming>) -> Resp {
    let body = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => return error(StatusCode::BAD_REQUEST, "bad body"),
    };
    let ok = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| v.get("secret").and_then(|s| s.as_str()).map(|s| s == state.secret))
        .unwrap_or(false);
    if !ok {
        return error(StatusCode::UNAUTHORIZED, "bad secret");
    }
    let mut resp = Response::new(Full::new(Bytes::from("{\"ok\":true}")));
    resp.headers_mut().insert(
        SET_COOKIE,
        format!("silk_api={}; Path=/; HttpOnly; SameSite=Strict", state.token)
            .parse()
            .unwrap(),
    );
    resp
}

// ---------- helpers ----------

fn html(code: StatusCode, body: &str) -> Resp {
    let mut resp = Response::new(Full::new(Bytes::from(body.to_string())));
    *resp.status_mut() = code;
    resp.headers_mut().insert(CONTENT_TYPE, "text/html; charset=utf-8".parse().unwrap());
    resp
}

fn json_resp(v: Value) -> Resp {
    let mut resp = Response::new(Full::new(Bytes::from(v.to_string())));
    resp.headers_mut().insert(CONTENT_TYPE, "application/json".parse().unwrap());
    resp
}

fn error(code: StatusCode, msg: &str) -> Resp {
    json_resp(json!({ "error": msg })).tap_status(code)
}

trait TapStatus {
    fn tap_status(self, code: StatusCode) -> Resp;
}
impl TapStatus for Resp {
    fn tap_status(mut self, code: StatusCode) -> Resp {
        *self.status_mut() = code;
        self
    }
}

/// `::ffff:a.b.c.d` → dotted quad; anything else prints as IPv6.
fn ip_str(bytes: &[u8; 16]) -> String {
    ip_addr(bytes).to_string()
}

/// FlowKey stores every address as a 16-byte IPv6 value, with IPv4 kept in
/// v4-mapped form. Recover the IpAddr so the DNS reverse map can look it up.
fn ip_addr(bytes: &[u8; 16]) -> IpAddr {
    let v6 = Ipv6Addr::from(*bytes);
    match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    }
}

fn proto_str(proto: u8) -> &'static str {
    match proto {
        IPPROTO_TCP => "tcp",
        IPPROTO_UDP => "udp",
        _ => "other",
    }
}

// ---------- endpoints ----------

async fn overview(state: &Api) -> Resp {
    let maps = state.maps.clone();
    let (stats, nodes, generation) = tokio::task::spawn_blocking(move || {
        let guard = maps.blocking_lock();
        let stats = crate::maintenance::aggregate(&guard.datapath_stats);
        let nodes = crate::maintenance::aggregate_nodes(&guard.node_stats);
        let generation = guard.route_generation.get(&0u32, 0).unwrap_or(0);
        (stats, nodes, generation)
    })
    .await
    .unwrap_or_else(|_| (silk_ebpf_common::StatsCounters::zeroed(), Vec::new(), 0));

    let mut node_list = Vec::new();
    for (verdict, n) in &nodes {
        let name = if *verdict >= VERDICT_NODE_BASE {
            state
                .info
                .node_names
                .get((*verdict - VERDICT_NODE_BASE) as usize)
                .cloned()
                .unwrap_or_else(|| format!("node#{}", verdict - VERDICT_NODE_BASE))
        } else {
            continue;
        };
        node_list.push(json!({
            "name": name,
            "tx_pkts": n.tx_pkts, "tx_bytes": n.tx_bytes,
            "rx_pkts": n.rx_pkts, "rx_bytes": n.rx_bytes,
        }));
    }
    node_list.sort_by_key(|v| -v["tx_bytes"].as_i64().unwrap_or(0));

    let domain_rules = state.rules.lock().await.domain_rule_count;
    let (dns_cache, fake_used, fake_cap, fake_on) = match &state.dns {
        Some(d) => {
            let (used, cap, on) = d.fakeip_stats();
            (d.cache_len().await, used, cap, on)
        }
        None => (0usize, 0u64, 0u64, false),
    };

    json_resp(json!({
        "datapath": {
            "lan": state.info.lan,
            "wan": state.info.wan,
            "mark": state.info.mark,
            "generation": generation,
            "final": state.info.final_verdict,
        },
        "counters": {
            "direct_pkts": stats.direct_pkts,
            "direct_bytes": stats.direct_bytes,
            "proxy_pkts": stats.proxy_pkts,
            "proxy_bytes": stats.proxy_bytes,
            "reply_pkts": stats.reply_pkts,
            "reply_bytes": stats.reply_bytes,
            "block_pkts": stats.block_pkts,
            "dns_tcp_pkts": stats.dns_tcp_pkts,
            "tcp_pinned": stats.tcp_pinned,
            "new_flow_limited": stats.new_flow_limited,
            "track_insert_failed": stats.track_insert_failed,
        },
        "nodes": node_list,
        "rules": {
            "cidr_v4": state.info.rule_counts.cidr_v4,
            "cidr_v6": state.info.rule_counts.cidr_v6,
            "ports": state.info.rule_counts.ports,
            "domain": domain_rules,
        },
        "dns": {
            "cache": dns_cache,
            "fakeip": { "enabled": fake_on, "used": fake_used, "capacity": fake_cap },
        },
    }))
}

async fn connections(state: &Api) -> Resp {
    let maps = state.maps.clone();
    // A group shows as "group → current outbound".
    let selected: std::collections::HashMap<String, String> = state
        .nodes
        .groups()
        .into_iter()
        .map(|g| (g.name, g.selected))
        .collect();
    let node_names: Vec<String> = state
        .info
        .node_names
        .iter()
        .map(|n| match selected.get(n) {
            Some(sel) => format!("{n} → {sel}"),
            None => n.clone(),
        })
        .collect();
    let dns = state.dns.clone();
    let rows = tokio::task::spawn_blocking(move || {
        let now = crate::maintenance::monotonic_ns();
        let guard = maps.blocking_lock();
        let mut out: Vec<Value> = Vec::new();
        for key in guard.flow_track.keys().filter_map(Result::ok) {
            let Ok(entry) = guard.flow_track.get(&key, 0) else {
                continue;
            };
            let verdict = entry.verdict;
            // Reverse-map the destination to a domain when DNS saw the name:
            // fake-IP pool for synthetic addresses, name cache for real ones.
            let host = dns
                .as_ref()
                .and_then(|d| d.domain_of(ip_addr(&key.dst_ip)))
                .unwrap_or_default();
            out.push(json!({
                "src": ip_str(&key.src_ip), "sport": key.sport,
                "dst": ip_str(&key.dst_ip), "dport": key.dport,
                "host": host,
                "proto": proto_str(key.proto),
                "verdict": verdict,
                "node": if verdict >= VERDICT_NODE_BASE {
                    node_names.get((verdict - VERDICT_NODE_BASE) as usize)
                        .cloned()
                        .unwrap_or_else(|| format!("node#{}", verdict - VERDICT_NODE_BASE))
                } else {
                    match verdict {
                        VERDICT_DIRECT => "direct".to_string(),
                        VERDICT_BLOCK => "block".to_string(),
                        VERDICT_PROXY => "proxy".to_string(),
                        _ => format!("verdict#{verdict}"),
                    }
                },
                "closing": entry.tcp_state == TCP_STATE_CLOSING,
                "age_s": now.saturating_sub(entry.last_seen_ns) / 1_000_000_000,
            }));
            if out.len() >= 5000 {
                break;
            }
        }
        out
    })
    .await
    .unwrap_or_default();
    json_resp(json!({ "connections": rows }))
}

fn groups(state: &Api) -> Resp {
    let list: Vec<Value> = state
        .nodes
        .groups()
        .into_iter()
        .map(|g| json!({ "name": g.name, "outbounds": g.members, "selected": g.selected }))
        .collect();
    json_resp(json!({ "groups": list }))
}

/// Largest accepted request body for the write endpoint.
const MAX_BODY: usize = 4096;

async fn select_group(state: &Api, req: Request<Incoming>) -> Resp {
    // Only JSON bodies: a cross-site <form> cannot send this content type
    // without a CORS preflight, which this server never grants. That keeps
    // the endpoint safe from CSRF when no api-secret is configured.
    let is_json = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().to_ascii_lowercase().starts_with("application/json"));
    if !is_json {
        return error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "content-type must be application/json");
    }
    let body = match http_body_util::Limited::new(req.into_body(), MAX_BODY).collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => return error(StatusCode::BAD_REQUEST, "bad or oversized body"),
    };
    let v: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid json"),
    };
    let (Some(group), Some(outbound)) = (
        v.get("group").and_then(Value::as_str),
        v.get("outbound").and_then(Value::as_str),
    ) else {
        return error(StatusCode::BAD_REQUEST, "expected {\"group\": ..., \"outbound\": ...}");
    };
    let chosen = match state.nodes.select(group, outbound) {
        Ok(c) => c,
        Err(e) => return error(StatusCode::BAD_REQUEST, &format!("{e:#}")),
    };
    tracing::info!(group = %group, outbound = %chosen, "group selection changed");
    // Answers cached under the old selection may have come from a different
    // resolver; start clean.
    if let Some(d) = &state.dns {
        d.clear_cache().await;
    }
    if let Some(store) = state.store.clone() {
        let (g, c) = (group.to_string(), chosen.clone());
        match tokio::task::spawn_blocking(move || store.group_set(&g, &c)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!(error = %crate::logsafe::err(&e), "group selection not saved"),
            Err(e) => tracing::warn!(error = %e, "group selection save task"),
        }
    }
    json_resp(json!({ "ok": true, "group": group, "selected": chosen }))
}

fn logs(state: &Api, query: Option<&str>) -> Resp {
    let after = parse_after(query);
    let lines = state.logs.after(after);
    let next = lines.last().map(|(id, _)| *id).unwrap_or(after);
    json_resp(json!({
        "next": next,
        "lines": lines.into_iter().map(|(id, line)| json!({ "id": id, "line": line })).collect::<Vec<_>>(),
    }))
}

/// `?after=<id>` (default 0); unknown keys and non-numeric values are
/// ignored so the panel never 500s on a stale cursor.
fn parse_after(query: Option<&str>) -> u64 {
    query
        .and_then(|q| {
            q.split('&').find_map(|kv| {
                let (k, v) = kv.split_once('=')?;
                (k == "after").then_some(v).and_then(|v| v.parse::<u64>().ok())
            })
        })
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_resolution() {
        assert_eq!(resolve_bind("9095", true).unwrap(), "0.0.0.0:9095");
        assert_eq!(resolve_bind(":9095", false).unwrap(), "127.0.0.1:9095");
        assert_eq!(resolve_bind("10.0.0.1:80", false).unwrap(), "10.0.0.1:80");
        assert_eq!(resolve_bind("[::]:9095", false).unwrap(), "[::]:9095");
        assert!(resolve_bind("abc", true).is_err());
        assert!(resolve_bind("99999", true).is_err());
    }

    fn req_with(headers: &[(&str, &str)]) -> Request<http_body_util::Empty<Bytes>> {
        let mut b = Request::builder();
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(http_body_util::Empty::<Bytes>::new()).unwrap()
    }

    #[test]
    fn auth_accepts_cookie_and_bearer_only() {
        assert!(token_ok("tok", &req_with(&[("cookie", "silk_api=tok")])));
        assert!(token_ok("tok", &req_with(&[("authorization", "Bearer tok")])));
        assert!(token_ok("tok", &req_with(&[("cookie", "other=1; silk_api=tok; x=y")])));
        assert!(!token_ok("tok", &req_with(&[])));
        assert!(!token_ok("tok", &req_with(&[("cookie", "silk_api=nope")])));
        assert!(!token_ok("tok", &req_with(&[("authorization", "Bearer nope")])));
        assert!(!token_ok("tok", &req_with(&[("cookie", "silk_api=tok2")])));
    }

    #[test]
    fn log_query_parses_after_only() {
        assert_eq!(parse_after(None), 0);
        assert_eq!(parse_after(Some("after=7")), 7);
        assert_eq!(parse_after(Some("foo=1&after=42")), 42);
        // Non-numeric / missing values fall back to 0 instead of erroring.
        assert_eq!(parse_after(Some("after=abc")), 0);
        assert_eq!(parse_after(Some("foo=1")), 0);
        // The ring buffer increments ids and serves `after` correctly.
        let buf = LogBuffer::new();
        buf.push("one");
        buf.push("two");
        let lines = buf.after(0);
        assert_eq!(lines.len(), 2);
        let last = lines[1].0;
        assert!(buf.after(last).is_empty());
        buf.push("three");
        assert_eq!(buf.after(last).len(), 1);
    }
}
