//! Configuration model (YAML, parsed with `serde_yaml_ng`).
//!
//! Outbounds are a named node list; `route` verdicts and cgroup policies
//! refer to nodes by name (or to the built-ins `direct` / `block`, which the
//! kernel handles without ever entering userspace).

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Deserializer};
use silk_ebpf_common::UDP_LISTENER_MAX;
use std::collections::BTreeMap;

pub const VERDICT_NAME_DIRECT: &str = "direct";
pub const VERDICT_NAME_BLOCK: &str = "block";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub general: General,
    /// Outbound nodes. Names are unique and referenced by `route` verdicts
    /// and cgroup policies. The same `type` may appear several times.
    #[serde(default, rename = "node")]
    pub nodes: Vec<NodeConfig>,
    pub dns: Dns,
    /// Optional; protocol sniffing + dial-by-domain for proxied TCP flows.
    #[serde(default)]
    pub sniff: Sniff,
    /// Policies for host-originated (WAN) traffic, written as `wan:` in the
    /// config with two optional sub-keys: `cgroups` (per-process, cgroup v2
    /// path) and `user` (per socket-owner uid). A matching cgroup rule wins
    /// over a user rule.
    #[serde(default)]
    pub wan: Wan,
    /// Optional per-device policy for forwarded LAN traffic, written as
    /// `lan:` in the config (sibling of `wan:`) and grouped by mode:
    /// `bypass | <node name>: [ip | cidr | mac, ...]`. Each entry matches the
    /// *source* of a packet arriving on the LAN ingress hook: a bare IP (v4
    /// or v6), an IP range in CIDR notation, or a MAC address. MAC rules win
    /// over IP rules; matching is enforced in the kernel (eBPF TC), so a
    /// bypassed device's traffic never reaches userspace.
    #[serde(default, rename = "lan")]
    pub lan: BTreeMap<String, Vec<String>>,
    /// `"kind,value,verdict"` lines plus the two-field `final,<verdict>`
    /// catch-all, first match wins (`final` is evaluated last by design).
    #[serde(default, rename = "route")]
    pub rules: Vec<Rule>,
}

/// `wan:` — host-originated (WAN) traffic policies. Both sub-keys are
/// optional and follow the same grouping: `bypass | <node name>: [targets]`.
/// A matching `cgroups` rule wins over a `user` rule.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wan {
    /// Per-process policy by cgroup v2 path (whole subtree, deepest match
    /// wins): `bypass | <node name>: [path, ...]`.
    #[serde(default, rename = "cgroup")]
    pub cgroups: BTreeMap<String, Vec<String>>,
    /// Per-user policy by socket owner uid: `bypass | <node name>:
    /// [uid | user name, ...]`.
    #[serde(default, rename = "user")]
    pub uids: BTreeMap<String, Vec<UidSpec>>,
}

/// One per-cgroup policy. `path` is absolute (under /sys/fs/cgroup) or
/// relative to the cgroup v2 root; the rule covers the whole subtree and the
/// deepest matching rule wins.
#[derive(Debug, Clone)]
pub struct CgroupRule {
    pub path: String,
    /// "bypass" (alias "direct") or a node name.
    pub mode: String,
}

/// A `user:` entry: a numeric uid or a user name (resolved at startup).
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum UidSpec {
    Num(u32),
    Name(String),
}

/// One per-uid policy.
#[derive(Debug, Clone)]
pub struct UidRule {
    pub uid: u32,
    /// "bypass" (alias "direct") or a node name.
    pub mode: String,
}

/// What a `lan:` entry matches on. Built by [`Config::lan_rules`] from the
/// textual form (bare IP, CIDR range or MAC address).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanTarget {
    /// Exact MAC address (matches L2 frames; wins over IP rules).
    Mac([u8; 6]),
    /// Exact IP: installed as a /32 (/128) prefix.
    Host(std::net::IpAddr),
    /// IP range in CIDR notation (the source address's longest prefix wins).
    Net(std::net::IpAddr, u8),
}

/// One per-LAN-device policy.
#[derive(Debug, Clone)]
pub struct LanRule {
    pub target: LanTarget,
    /// "bypass" (alias "direct") or a node name.
    pub mode: String,
}

/// Parse `aa:bb:cc:dd:ee:ff` / `aa-bb-cc-dd-ee-ff` into 6 bytes.
pub fn parse_mac(s: &str) -> Result<[u8; 6]> {
    let sep = if s.contains(':') {
        ':'
    } else if s.contains('-') {
        '-'
    } else {
        bail!("lan[{:?}]: not a MAC address (expected aa:bb:cc:dd:ee:ff)", s);
    };
    let parts: Vec<&str> = s.split(sep).collect();
    if parts.len() != 6 {
        bail!("lan[{:?}]: MAC needs 6 octets, got {}", s, parts.len());
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 1 && p.len() != 2 {
            bail!("lan[{:?}]: bad MAC octet {p:?}", s);
        }
        mac[i] = u8::from_str_radix(p, 16).map_err(|_| anyhow::anyhow!("lan[{s:?}]: bad MAC octet {p:?}"))?;
    }
    Ok(mac)
}

/// Classify a `lan:` entry: MAC address, bare IP or CIDR range.
pub fn parse_lan_target(s: &str) -> Result<LanTarget> {
    let s = s.trim();
    if s.contains(':') && !s.contains('/') && s.parse::<std::net::Ipv6Addr>().is_err() {
        return Ok(LanTarget::Mac(parse_mac(s)?));
    }
    if !s.contains(':') && !s.contains('/') && s.matches('-').count() == 5 {
        return Ok(LanTarget::Mac(parse_mac(s)?));
    }
    if let Some((addr, plen)) = s.split_once('/') {
        let ip: std::net::IpAddr = addr
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("lan[{s:?}]: bad CIDR address"))?;
        let plen: u8 = plen
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("lan[{s:?}]: bad prefix length"))?;
        let max = match ip {
            std::net::IpAddr::V4(_) => 32,
            std::net::IpAddr::V6(_) => 128,
        };
        if plen > max {
            bail!("lan[{s:?}]: prefix length {plen} exceeds /{max}");
        }
        return Ok(LanTarget::Net(ip, plen));
    }
    let ip: std::net::IpAddr = s
        .parse()
        .map_err(|_| anyhow::anyhow!("lan[{s:?}]: expected an IP, CIDR range or MAC address"))?;
    Ok(LanTarget::Host(ip))
}

/// MAC as `aa:bb:cc:dd:ee:ff` for logs and the API panel.
pub fn format_mac(m: [u8; 6]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// Canonical `ip/plen` key for conflict detection: the address is masked to
/// its prefix (a bare IP is a full-length prefix), so `192.168.1.5/24` and
/// `192.168.1.0/24` collide — inside the kernel's LPM trie they are the same
/// prefix and whichever is written last would silently win.
fn canonical_cidr(ip: std::net::IpAddr, plen: Option<u8>) -> String {
    let (max, octets, is_v4): (u8, [u8; 16], bool) = match ip {
        std::net::IpAddr::V4(a) => {
            let mut o = [0u8; 16];
            o[12..16].copy_from_slice(&u32::from(a).to_be_bytes());
            (32, o, true)
        }
        std::net::IpAddr::V6(a) => (128, a.octets(), false),
    };
    let plen = plen.unwrap_or(max);
    let mut addr = octets;
    // Mask host bits to the prefix length.
    for bit in plen as usize..addr.len() * 8 {
        let (byte, shift) = (bit / 8, 7 - (bit % 8));
        addr[byte] &= !(1 << shift);
    }
    let ip_str = if is_v4 {
        std::net::Ipv4Addr::new(addr[12], addr[13], addr[14], addr[15]).to_string()
    } else {
        std::net::Ipv6Addr::from(addr).to_string()
    };
    format!("{ip_str}/{plen}")
}

impl LanRule {
    /// Human-readable target for logs (MACs as `aa:bb:..`, hosts as CIDR).
    pub fn target_display(&self) -> String {
        match &self.target {
            LanTarget::Mac(m) => format_mac(*m),
            LanTarget::Host(ip) => format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }),
            LanTarget::Net(ip, plen) => format!("{ip}/{plen}"),
        }
    }
}

fn lookup_user(name: &str) -> Result<u32> {
    let c = std::ffi::CString::new(name).context("user name contains NUL")?;
    let mut buf = vec![0u8; 1024];
    loop {
        // SAFETY: plain libc call; every pointer outlives it.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut res: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwnam_r(c.as_ptr(), &mut pwd, buf.as_mut_ptr().cast(), buf.len(), &mut res)
        };
        if rc == libc::ERANGE && buf.len() < (1 << 20) {
            buf.resize(buf.len() * 4, 0);
            continue;
        }
        if rc != 0 || res.is_null() {
            bail!("unknown user {name:?}");
        }
        return Ok(pwd.pw_uid);
    }
}

impl UidSpec {
    pub fn resolve(&self) -> Result<u32> {
        let uid = match self {
            UidSpec::Num(n) => *n,
            UidSpec::Name(s) => match s.trim().parse::<u32>() {
                Ok(n) => n,
                Err(_) => lookup_user(s.trim())?,
            },
        };
        // (uid_t)-1 is "no uid" in the kernel.
        if uid == u32::MAX {
            bail!("invalid uid {uid}");
        }
        Ok(uid)
    }
}

impl Config {
    /// Resolve the file-path entries (`source`/`list`/`binary` ruleset files
    /// and `dns.store`) against `base`. Absolute paths and empty values pass
    /// through unchanged. Only `-d` runs call this: with `--config` the paths
    /// are used exactly as written.
    pub fn absolutize_paths(&mut self, base: &std::path::Path) {
        let join = |p: &str| -> String {
            if p.trim().is_empty() || std::path::Path::new(p).is_absolute() {
                return p.to_string();
            }
            base.join(p).to_string_lossy().into_owned()
        };
        for r in &mut self.rules {
            if matches!(r.kind.as_str(), "source" | "list" | "binary") {
                r.value = join(&r.value);
            }
        }
        if let Some(s) = &mut self.dns.store {
            *s = join(s);
        }
    }

    /// Per-uid rules with user names resolved to numeric uids.
    pub fn uid_rules(&self) -> Result<Vec<UidRule>> {
        let mut out = Vec::new();
        for (mode, specs) in &self.wan.uids {
            for s in specs {
                let uid = s.resolve().with_context(|| format!("wan.user[{}]", mode.trim()))?;
                out.push(UidRule { uid, mode: mode.trim().to_string() });
            }
        }
        Ok(out)
    }

    /// Per-LAN-device rules with each entry parsed into a MAC / host / net
    /// target. Bare IPs become /32 (/128) prefixes, so the kernel's
    /// longest-prefix match handles exact hosts and ranges with one surface.
    pub fn lan_rules(&self) -> Result<Vec<LanRule>> {
        let mut out = Vec::new();
        for (mode, entries) in &self.lan {
            for e in entries {
                let target = parse_lan_target(e)
                    .with_context(|| format!("lan[{}]", mode.trim()))?;
                out.push(LanRule { target, mode: mode.trim().to_string() });
            }
        }
        Ok(out)
    }

    /// Node names in config order (the index is the node id).
    pub fn node_names(&self) -> Vec<String> {
        self.nodes.iter().map(|n| n.name().trim().to_string()).collect()
    }

    /// The catch-all verdict: the `final` route entry's verdict when present,
    /// else `direct` (the historic default). Validation guarantees at most
    /// one `final` entry.
    pub fn final_verdict(&self, nodes: &[String]) -> Result<crate::route::Verdict> {
        let v = self
            .rules
            .iter()
            .find(|r| r.kind == "final")
            .map(|r| r.verdict.as_str())
            .unwrap_or(VERDICT_NAME_DIRECT);
        crate::route::Verdict::parse(v, nodes)
    }

    /// Cgroup rules with bare service names expanded
    /// (`qbittorrent` -> `system.slice/qbittorrent.service`).
    pub fn cgroup_rules(&self) -> Vec<CgroupRule> {
        self.wan.cgroups
            .iter()
            .flat_map(|(mode, paths)| {
                paths.iter().map(move |p| CgroupRule {
                    path: expand_cgroup_path(p),
                    mode: mode.trim().to_string(),
                })
            })
            .collect()
    }
}

fn expand_cgroup_path(key: &str) -> String {
    let key = key.trim();
    if key.contains('/') {
        return key.to_string();
    }
    let has_unit_suffix = [".service", ".scope", ".slice", ".socket", ".mount"]
        .iter()
        .any(|s| key.ends_with(s));
    if has_unit_suffix {
        format!("system.slice/{key}")
    } else {
        format!("system.slice/{key}.service")
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sniff {
    /// Peek at the first bytes of every proxied TCP flow for a TLS SNI or
    /// HTTP Host, and at the first datagram of every proxied UDP flow for a
    /// QUIC Initial SNI; re-run the domain rules on the name and dial by it.
    #[serde(default = "yes")]
    pub enable: bool,
    /// Dial the proxy exit with the domain (sniffed, or remembered from the
    /// DNS answer) instead of the bare IP, so the exit resolves it itself.
    #[serde(default = "yes")]
    pub dial_by_domain: bool,
}

impl Default for Sniff {
    fn default() -> Self {
        Sniff {
            enable: true,
            dial_by_domain: true,
        }
    }
}

fn yes() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct General {
    /// LAN capture interface (gateway mode): "auto", a name, or omitted /
    /// empty to disable LAN capture.
    #[serde(default)]
    pub lan: Option<String>,
    /// WAN capture interface (host mode), same forms as `lan`.
    #[serde(default)]
    pub wan: Option<String>,
    /// Skb mark steering traffic into the proxy namespace. Written into the
    /// kernel via `Param::mark` (tc steering + cb[0] check) and used by the
    /// `silkns` policy routing rule, so both sides always agree.
    #[serde(default)]
    pub mark: Option<u32>,
    /// Log level: off | error | warn | info | debug | trace (default info).
    /// The `RUST_LOG` environment variable, when set, overrides it.
    #[serde(default)]
    pub log: LogLevel,
    /// [方案一] 每流判决缓存（FLOW_DECISION）开关，默认开。关掉后每包
    /// 都跑完整规则判决，用于排查分流问题。
    #[serde(default = "yes")]
    pub flow_cache: bool,
    /// [方案二] 每个地址族并行 UDP 监听 socket 数（1..=4，默认 4）。
    /// 同时写进 PARAM.udp_workers 作为 sk_lookup 五元组哈希的模数。
    #[serde(default = "default_udp_workers")]
    pub udp_workers: u8,
    /// [方案六] 每个 LAN 源地址每秒允许建立的新流数（0 = 关闭，默认）。
    /// 计数表是 per-CPU 的，实际限额 = 该值 × CPU 数；DNS 查询与分片豁免。
    /// 用于抗 SYN/新流洪泛，正常场景保持 0。
    #[serde(default)]
    pub new_flow_limit: u32,
    /// [方案十二] LAN ingress 是否用 `bpf_redirect_peer` 直接投递到
    /// silk0peer（跳过 CPU backlog）。缺省（不写）= 自动：内核 >= 6.8 时
    /// 开启；`true` 强制开启（适用于已回移植 CVE-2025-37959 修复的发行版
    /// 内核）；`false` 关闭。
    #[serde(default)]
    pub redirect_peer: Option<bool>,
    /// Read-only API panel listen spec: a bare port (`api: 9095`), `":port"`
    /// or a full `"host:port"`. When no host is given it binds 0.0.0.0 if a
    /// LAN interface is configured, otherwise 127.0.0.1. Empty (default) =
    /// disabled. Serves the embedded single-page panel at `/` and JSON under
    /// `/api/*`.
    #[serde(default, deserialize_with = "de_string_or_int")]
    pub api: String,
    /// Optional panel password. Empty (default) = no authentication. When
    /// set, `POST /login` exchanges it for an HttpOnly cookie; API clients
    /// may also send `Authorization: Bearer`.
    #[serde(default, rename = "api-secret")]
    pub api_secret: String,
}

/// Accepts `api: 9095` (YAML integer) as well as `api: "9095"` / `":9095"`.
fn de_string_or_int<'de, D>(d: D) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum V {
        S(String),
        I(u64),
    }
    Ok(match V::deserialize(d)? {
        V::S(s) => s,
        V::I(i) => i.to_string(),
    })
}

fn default_udp_workers() -> u8 {
    UDP_LISTENER_MAX as u8
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Off,
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    /// The `tracing` filter directive for this level.
    pub fn directive(self) -> &'static str {
        match self {
            LogLevel::Off => "off",
            LogLevel::Error => "error",
            LogLevel::Warn => "warn",
            LogLevel::Info => "info",
            LogLevel::Debug => "debug",
            LogLevel::Trace => "trace",
        }
    }
}

/// One outbound node. `type` picks the protocol.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum NodeConfig {
    /// SOCKS5 (`socks` is an alias).
    #[serde(rename = "socks", alias = "socks5")]
    Socks(Socks5),
    #[serde(rename = "hysteria2", alias = "hy2")]
    Hysteria2(Hysteria2),
    #[serde(rename = "vless")]
    Vless(Box<Vless>),
    /// Policy group: a named selector over other nodes / `direct` / `block`.
    /// The active member is switched at runtime (API panel).
    #[serde(rename = "group")]
    Group(Group),
}

impl NodeConfig {
    pub fn name(&self) -> &str {
        match self {
            NodeConfig::Socks(c) => &c.name,
            NodeConfig::Hysteria2(c) => &c.name,
            NodeConfig::Vless(c) => &c.name,
            NodeConfig::Group(c) => &c.name,
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            NodeConfig::Socks(_) => "socks",
            NodeConfig::Hysteria2(_) => "hysteria2",
            NodeConfig::Vless(_) => "vless",
            NodeConfig::Group(_) => "group",
        }
    }

    pub fn server(&self) -> &str {
        match self {
            NodeConfig::Socks(c) => &c.server,
            NodeConfig::Hysteria2(c) => &c.server,
            NodeConfig::Vless(c) => &c.server,
            // A group dials nothing itself.
            NodeConfig::Group(_) => "",
        }
    }

    pub fn is_group(&self) -> bool {
        matches!(self, NodeConfig::Group(_))
    }
}

/// `type: group` — a selector over other outbounds.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub name: String,
    /// Selectable outbounds: names of non-group nodes, or the built-ins
    /// `direct` / `block`. (`members` is accepted as an alias.)
    #[serde(default, alias = "members")]
    pub outbounds: Vec<String>,
    /// Initially selected outbound (default: the first one). A selection
    /// changed from the panel is remembered in `dns.store` when configured,
    /// and wins over this value on restart.
    #[serde(default)]
    pub default: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Socks5 {
    pub name: String,
    /// "host:port"
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2 {
    pub name: String,
    /// "host:port" or "ip:port". Resolved via system DNS at startup.
    #[serde(default)]
    pub server: String,
    /// Auth credential (Hysteria-Auth header).
    #[serde(default, deserialize_with = "de_string")]
    pub password: String,
    /// TLS SNI; defaults to the server host.
    #[serde(default)]
    pub sni: String,
    /// Skip server certificate verification.
    #[serde(default)]
    pub insecure: bool,
    /// Local upload bandwidth ("100 Mbps", "80"); empty/"auto" = congestion control.
    #[serde(default, deserialize_with = "de_string")]
    pub up: String,
    /// Local download bandwidth; advertised to the server via Hysteria-CC-RX.
    #[serde(default, deserialize_with = "de_string")]
    pub down: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vless {
    pub name: String,
    /// VLESS server "host:port" or "ip:port" (hostname resolved via system
    /// DNS at startup, before the eBPF hooks are attached).
    #[serde(default)]
    pub server: String,
    /// VLESS user id (UUID).
    #[serde(default)]
    pub uuid: String,
    /// Transport: "tcp" | "ws" | "xhttp".
    #[serde(default = "default_network")]
    pub network: String,
    /// Wrap the transport in TLS (server must speak TLS on this port).
    #[serde(default)]
    pub tls: bool,
    /// TLS SNI; defaults to the server host.
    #[serde(default)]
    pub sni: String,
    /// Skip server certificate verification (self-signed servers).
    #[serde(default)]
    pub insecure: bool,
    /// WebSocket path (network = "ws"); defaults to "/".
    #[serde(default)]
    pub ws_path: String,
    /// WebSocket Host header; defaults to the SNI.
    #[serde(default)]
    pub ws_host: String,
    /// 流控 addon: "xtls-rprx-vision"（network = "tcp" 且 tls/reality）。
    #[serde(default)]
    pub flow: String,
    /// REALITY x25519 公钥（base64url, 43 字符）。设置后启用 REALITY。
    #[serde(default)]
    pub reality_public_key: String,
    /// REALITY shortId（hex, ≤16 字符）。
    #[serde(default)]
    pub reality_short_id: String,
    /// uTLS 浏览器指纹: chrome | firefox | safari | ios | android | edge |
    /// 360 | qq | random | randomized（空 = 标准 rustls ClientHello）。
    #[serde(default)]
    pub client_fingerprint: String,
    /// 显式 TLS ALPN（逗号分隔，如 "h2,http/1.1"）。
    #[serde(default)]
    pub alpn: String,
    /// xhttp Host 头 / 伪装域名；默认 SNI。
    #[serde(default)]
    pub xhttp_host: String,
    /// xhttp 路径（network = "xhttp"），可带 query："/xhttp?token=abc"。
    #[serde(default)]
    pub xhttp_path: String,
    /// xhttp 上行模式: auto（默认；reality→stream-one, 其他→packet-up）|
    /// stream-one | packet-up | stream-up。
    #[serde(default)]
    pub xhttp_mode: String,
}

fn default_network() -> String {
    "tcp".into()
}

/// Accept a YAML string, number or bool for a string field (`up: 80`,
/// `password: 123456`), so unquoted scalars do not fail to parse.
fn de_string<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Scalar {
        S(String),
        I(i64),
        U(u64),
        F(f64),
        B(bool),
    }
    Ok(match Option::<Scalar>::deserialize(d)? {
        None => String::new(),
        Some(Scalar::S(s)) => s,
        Some(Scalar::I(v)) => v.to_string(),
        Some(Scalar::U(v)) => v.to_string(),
        Some(Scalar::F(v)) => v.to_string(),
        Some(Scalar::B(v)) => v.to_string(),
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns {
    /// Domestic resolver, queried directly (control-plane marked socket).
    /// `1.1.1.1` / `udp://1.1.1.1` (UDP, port 53), `tcp://1.1.1.1` (53),
    /// `tls://1.1.1.1` (DoT, 853) or `https://1.1.1.1/dns-query` (DoH, 443);
    /// a `:port` overrides the default. Only UDP may omit the scheme.
    pub upstream: String,
    /// Optional overseas resolver (same forms as `upstream`), queried THROUGH
    /// the proxy node a domain routes to (the default node for unmatched
    /// domains). Unset = every domain is resolved by `upstream`.
    #[serde(default)]
    pub remote: Option<String>,
    /// Resolver for hostnames: node servers (`server: node.example.com:443`)
    /// and DNS upstreams written as domains (`tls://dns.alidns.com`). Must be
    /// a plain UDP/TCP resolver given as an IP (`223.5.5.5`). Unset: falls
    /// back to `upstream` when that is such a resolver; node server names are
    /// otherwise resolved by the system resolver.
    #[serde(default)]
    pub default: Option<String>,
    /// Optional redb file persisting the DNS cache and the fake-IP mappings
    /// across restarts. Unset = memory only.
    #[serde(default)]
    pub store: Option<String>,
    /// Optional fake-IP mode (off by default).
    #[serde(default)]
    pub fakeip: FakeIp,
}

/// Fake-IP: domains routed to a proxy node get an address from `range`
/// instead of a real answer; the relay maps it back to the name and dials
/// the exit by domain. Direct / blocked domains are unaffected.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FakeIp {
    #[serde(default)]
    pub enable: bool,
    /// IPv4 CIDR, prefix length 8..=30.
    #[serde(default = "default_fakeip_range")]
    pub range: String,
    /// Optional IPv6 range mirroring `range` (e.g. `fd00:198:18::/96`).
    /// Empty = AAAA for faked names stays an empty NOERROR (IPv4 only).
    /// The prefix needs at least as many host bits as `range` (a /15 range
    /// needs 17, so the prefix is at most /111).
    #[serde(default)]
    pub range6: String,
    /// TTL (seconds) of fake answers.
    #[serde(default = "default_fakeip_ttl")]
    pub ttl: u32,
    /// Domain suffixes that always get real answers (on top of the built-in
    /// local-name list).
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Optional whitelist: when non-empty only these suffixes get fake
    /// addresses.
    #[serde(default)]
    pub include: Vec<String>,
}

impl Default for FakeIp {
    fn default() -> Self {
        FakeIp {
            enable: false,
            range: default_fakeip_range(),
            range6: String::new(),
            ttl: default_fakeip_ttl(),
            exclude: Vec::new(),
            include: Vec::new(),
        }
    }
}

fn default_fakeip_range() -> String {
    "198.18.0.0/15".into()
}

fn default_fakeip_ttl() -> u32 {
    1
}

/// One routing rule, written as a `"kind,value,verdict"` line.
///
/// The list is evaluated in order and the first match on its surface wins.
/// Domain rules additionally drive the per-IP DOMAIN_ROUTE map published by
/// the DNS engine.
#[derive(Debug, Clone)]
pub struct Rule {
    /// "cidr" | "domain" | "port" | "source" | "binary" | "final"
    pub kind: String,
    /// CIDR, domain suffix, port, or a ruleset file path for source/binary.
    /// Empty for `final` (the catch-all has no matcher).
    pub value: String,
    /// "direct" | "block" | a node name
    pub verdict: String,
}

impl Rule {
    pub fn parse(line: &str) -> Result<Rule> {
        let line = line.trim();
        let (kind, rest) = line
            .split_once(',')
            .with_context(|| format!("route {line:?}: expected \"kind,value,verdict\""))?;
        let kind = kind.trim().to_ascii_lowercase();
        // `final,<verdict>` is the two-field catch-all: no matcher, just the
        // verdict for everything the rules above did not match.
        if kind == "final" {
            let verdict = rest.trim();
            if verdict.is_empty() {
                bail!("route {line:?}: empty verdict");
            }
            return Ok(Rule { kind, value: String::new(), verdict: verdict.to_string() });
        }
        // The verdict is the last field; the value may itself contain commas.
        let (value, verdict) = rest
            .rsplit_once(',')
            .with_context(|| format!("route {line:?}: expected \"kind,value,verdict\""))?;
        let rule = Rule {
            kind,
            value: value.trim().to_string(),
            verdict: verdict.trim().to_string(),
        };
        if rule.value.is_empty() || rule.verdict.is_empty() {
            bail!("route {line:?}: empty value or verdict");
        }
        Ok(rule)
    }
}

impl<'de> Deserialize<'de> for Rule {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Rule, D::Error> {
        let s = String::deserialize(d)?;
        Rule::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Parse and validate a config document.
pub fn parse(text: &str) -> Result<Config> {
    let config: Config = serde_yaml_ng::from_str(text).context("parse yaml")?;
    validate(&config)?;
    Ok(config)
}

/// What one rule source contributed to the kernel's CIDR (LPM) maps.
#[derive(Debug, Clone)]
pub struct RulesetReport {
    /// Ruleset file name (no directory), or `config.route` for inline rules.
    pub name: String,
    /// `binary` (ARST), `source` (plain list / sing-box JSON) or `inline`.
    pub format: &'static str,
    pub verdict: String,
    pub ipv4: usize,
    pub ipv6: usize,
}

impl RulesetReport {
    /// Log this source's contribution; `what` says how far it got
    /// (`written to kernel` / `committed to kernel`).
    pub fn log(&self, what: &str) {
        // A domain-only ruleset has nothing for the kernel: keep it quiet.
        if self.ipv4 + self.ipv6 == 0 {
            tracing::debug!(ruleset = %self.name, "no ip entries for the kernel");
            return;
        }
        tracing::info!(
            ruleset = %self.name,
            format = self.format,
            verdict = %self.verdict,
            ipv4 = self.ipv4,
            ipv6 = self.ipv6,
            "ip ruleset {what}"
        );
    }
}

/// Expand `source` rules into concrete cidr/domain rules.
///
/// - `source`: plain list **or** sing-box JSON. Domains stay as ordinary
///   domain rules (Vec match at runtime — **no FST built at startup**).
///   A file carrying the ARST magic is rewritten to `binary` (FST).
/// - `binary`: the ARST file is kept for the domain FSTs (loaded by
///   `route.rs`) **and** its CIDR sections become ordinary `cidr` rules, so
///   the IP part of the ruleset reaches the kernel maps like any other.
///
/// Returns the expanded rules and how many IPv4 / IPv6 CIDR entries each
/// ruleset (and the inline `cidr` rules) will put into the kernel.
pub fn expand_rules_report(config: &Config) -> Result<(Vec<Rule>, Vec<RulesetReport>)> {
    let mut out = Vec::new();
    let mut reports: Vec<RulesetReport> = Vec::new();
    let mut inline: std::collections::BTreeMap<String, (usize, usize)> = Default::default();
    for rule in &config.rules {
        if !matches!(rule.kind.as_str(), "source" | "list" | "binary") {
            if rule.kind == "cidr" {
                let e = inline.entry(rule.verdict.clone()).or_default();
                if crate::route::parse_v4_cidr(&rule.value).is_ok() {
                    e.0 += 1;
                } else if crate::route::parse_v6_cidr(&rule.value).is_ok() {
                    e.1 += 1;
                }
            }
            out.push(rule.clone());
            continue;
        }
        let name = crate::logsafe::file_label(&rule.value).to_string();

        let raw = std::fs::read(&rule.value)
            .with_context(|| format!("read ruleset {}", rule.value))?;

        if rule.kind == "binary" && !(raw.len() >= 4 && &raw[0..4] == b"ARST") {
            bail!("binary ruleset {} is not an ARST file (use `source` for plain lists)", rule.value);
        }

        if raw.len() >= 4 && &raw[0..4] == b"ARST" {
            out.push(Rule {
                kind: "binary".into(),
                value: rule.value.clone(),
                verdict: rule.verdict.clone(),
            });
            // The domain FSTs are loaded by `route.rs`; the CIDR sections have
            // to become ordinary `cidr` rules so they reach the kernel maps.
            let (v4, v6) = crate::ruleset::read_ars_cidrs(&raw)
                .with_context(|| format!("parse binary ruleset {}", rule.value))?;
            reports.push(RulesetReport {
                name: name.clone(),
                format: "binary",
                verdict: rule.verdict.clone(),
                ipv4: v4.len(),
                ipv6: v6.len(),
            });
            let compiled = crate::ruleset::CompiledRuleSet {
                ipv4_cidrs: v4,
                ipv6_cidrs: v6,
                ..Default::default()
            };
            out.extend(crate::ruleset::compiled_to_rules(&compiled, &rule.verdict));
            continue;
        }

        let compiled = crate::ruleset::parse_source_bytes(&raw)
            .with_context(|| format!("parse source ruleset {}", rule.value))?;
        reports.push(RulesetReport {
            name: name.clone(),
            format: "source",
            verdict: rule.verdict.clone(),
            ipv4: compiled.ipv4_cidrs.len(),
            ipv6: compiled.ipv6_cidrs.len(),
        });
        tracing::debug!(
            ruleset = %name,
            domains = compiled.domains.len(),
            suffixes = compiled.domain_suffixes.len(),
            "source ruleset imported (no FST; use --convert-ruleset for binary)"
        );
        out.extend(crate::ruleset::compiled_to_rules(&compiled, &rule.verdict));
    }
    for (verdict, (ipv4, ipv6)) in inline {
        if ipv4 + ipv6 > 0 {
            reports.push(RulesetReport {
                name: "config.route".into(),
                format: "inline",
                verdict,
                ipv4,
                ipv6,
            });
        }
    }
    Ok((out, reports))
}

/// Whether `name` is a verdict the kernel resolves on its own.
pub fn is_builtin_verdict(name: &str) -> bool {
    name.eq_ignore_ascii_case(VERDICT_NAME_DIRECT) || name.eq_ignore_ascii_case(VERDICT_NAME_BLOCK)
}

/// Static validation: node definitions and every verdict reference.
pub fn validate(config: &Config) -> Result<()> {
    if config.nodes.len() > (u8::MAX - silk_ebpf_common::VERDICT_NODE_BASE) as usize {
        bail!("too many nodes (max {})", u8::MAX - silk_ebpf_common::VERDICT_NODE_BASE);
    }

    if config.dns.fakeip.enable {
        if config.nodes.is_empty() {
            bail!("dns.fakeip needs at least one node");
        }
        let range = config.dns.fakeip.range.trim();
        let (_, plen) = crate::route::parse_v4_cidr(range)
            .with_context(|| format!("dns.fakeip.range {range:?} must be an IPv4 CIDR"))?;
        if !(8..=30).contains(&plen) {
            bail!("dns.fakeip.range {range}: prefix length must be 8..=30");
        }
        let range6 = config.dns.fakeip.range6.trim();
        if !range6.is_empty() {
            let (_, plen6) = crate::route::parse_v6_cidr(range6)
                .with_context(|| format!("dns.fakeip.range6 {range6:?} must be an IPv6 CIDR"))?;
            let max6 = 128 - (32 - plen as u32);
            if plen6 < 8 || plen6 as u32 > max6 {
                bail!("dns.fakeip.range6 {range6}: prefix length must be 8..={max6} for range {range}");
            }
        }
    }

    let mut seen = std::collections::HashSet::new();
    for n in &config.nodes {
        let name = n.name().trim();
        if name.is_empty() {
            bail!("a {} node has an empty name", n.type_name());
        }
        if is_builtin_verdict(name) || name.eq_ignore_ascii_case("bypass") {
            bail!("node name {name:?} is reserved");
        }
        if name.contains(',') {
            bail!("node name {name:?} must not contain ','");
        }
        if !seen.insert(name.to_string()) {
            bail!("duplicate node name {name:?}");
        }
        if !n.is_group() && n.server().trim().is_empty() {
            bail!("node {name:?} ({}): server is empty", n.type_name());
        }
        if let NodeConfig::Vless(v) = n {
            if v.uuid.trim().is_empty() {
                bail!("node {name:?} (vless): uuid is empty");
            }
            let network = v.network.trim().to_lowercase();
            if network != "tcp" && network != "ws" && network != "xhttp" {
                bail!("node {name:?} (vless): network must be \"tcp\", \"ws\" or \"xhttp\" (got {network:?})");
            }
            let flow = v.flow.trim();
            if !flow.is_empty() && flow != "xtls-rprx-vision" {
                bail!("node {name:?} (vless): flow must be \"xtls-rprx-vision\" (got {flow:?})");
            }
            if !flow.is_empty() && network != "tcp" {
                bail!("node {name:?} (vless): flow requires network \"tcp\"");
            }
            if !flow.is_empty() && !v.tls && v.reality_public_key.trim().is_empty() {
                bail!("node {name:?} (vless): flow requires tls or reality_public_key");
            }
            if !v.reality_public_key.trim().is_empty() && network == "ws" {
                bail!("node {name:?} (vless): reality does not support network \"ws\"");
            }
            let mode = v.xhttp_mode.trim().to_lowercase();
            if network != "xhttp" && !mode.is_empty() {
                bail!("node {name:?} (vless): xhttp_mode set but network is not \"xhttp\"");
            }
            if network == "xhttp"
                && !mode.is_empty()
                && mode != "auto"
                && mode != "stream-one"
                && mode != "packet-up"
                && mode != "stream-up"
            {
                bail!("node {name:?} (vless): xhttp_mode must be auto, stream-one, packet-up or stream-up (got {mode:?})");
            }
            if network == "xhttp"
                && !v.reality_public_key.trim().is_empty()
                && (mode == "packet-up" || mode == "stream-up")
            {
                bail!("node {name:?} (vless): reality only supports xhttp stream-one (got {mode:?})");
            }
        }
    }

    // Groups: members must be built-ins or real (non-group) nodes.
    for n in &config.nodes {
        let NodeConfig::Group(g) = n else { continue };
        let name = g.name.trim();
        if g.outbounds.is_empty() {
            bail!("group {name:?}: outbounds is empty");
        }
        let mut members = std::collections::HashSet::new();
        for m in &g.outbounds {
            let m = m.trim();
            let is_real = config
                .nodes
                .iter()
                .any(|x| !x.is_group() && x.name().trim() == m);
            if !(is_builtin_verdict(m) || is_real) {
                if seen.contains(m) {
                    bail!("group {name:?}: member {m:?} is a group (groups cannot be nested)");
                }
                bail!("group {name:?}: unknown member {m:?} (expected direct, block or a node name)");
            }
            if !members.insert(m.to_ascii_lowercase()) {
                bail!("group {name:?}: duplicate member {m:?}");
            }
        }
        let d = g.default.trim();
        if !d.is_empty() && !g.outbounds.iter().any(|m| m.trim().eq_ignore_ascii_case(d)) {
            bail!("group {name:?}: default {d:?} is not one of its outbounds");
        }
    }

    let check = |what: &str, verdict: &str| -> Result<()> {
        let v = verdict.trim();
        if is_builtin_verdict(v) || seen.contains(v) {
            Ok(())
        } else {
            bail!("{what}: unknown verdict/node {v:?} (expected direct, block or a node name)")
        }
    };
    // `final` is the catch-all: at most one, and its verdict must be valid.
    if config.rules.iter().filter(|r| r.kind == "final").count() > 1 {
        bail!("route: at most one final entry (it is the catch-all)");
    }
    for r in &config.rules {
        check(&format!("route {},{}", r.kind, r.value), &r.verdict)?;
    }
    let mut cg_paths: std::collections::HashMap<String, &str> = std::collections::HashMap::new();
    for (mode, paths) in &config.wan.cgroups {
        let m = mode.trim();
        if !(m.eq_ignore_ascii_case("bypass") || seen.contains(m)) {
            bail!("wan.cgroup[{m}]: unknown mode/node (expected bypass or a node name)");
        }
        for p in paths {
            if p.trim().is_empty() {
                bail!("wan.cgroup[{m}]: empty cgroup path");
            }
            // The same cgroup under two modes would be ambiguous.
            if let Some(prev) = cg_paths.insert(expand_cgroup_path(p), m) {
                bail!("wan.cgroup: {p:?} is listed under both {prev:?} and {m:?}");
            }
        }
    }

    let mut uid_modes: std::collections::HashMap<u32, &str> = std::collections::HashMap::new();
    for (mode, specs) in &config.wan.uids {
        let m = mode.trim();
        if !(m.eq_ignore_ascii_case("bypass") || seen.contains(m)) {
            bail!("wan.user[{m}]: unknown mode/node (expected bypass or a node name)");
        }
        for s in specs {
            let uid = s.resolve().with_context(|| format!("wan.user[{m}]"))?;
            // The same uid under two modes would be ambiguous.
            if let Some(prev) = uid_modes.insert(uid, m)
                && prev != m
            {
                bail!("wan.user: {uid} is listed under both {prev:?} and {m:?}");
            }
        }
    }

    // `lan:` entries must parse and no target may carry two policies.
    // Conflicts are checked on the *canonical* form (MAC bytes / CIDR with
    // the host bits masked), so `AA:BB:..` and `aa:bb:..` collide as intended.
    let mut lan_seen: std::collections::HashMap<String, &str> = std::collections::HashMap::new();
    for (mode, entries) in &config.lan {
        let m = mode.trim();
        if !(m.eq_ignore_ascii_case("bypass") || seen.contains(m)) {
            bail!("lan[{m}]: unknown mode/node (expected bypass or a node name)");
        }
        for e in entries {
            let target = parse_lan_target(e).with_context(|| format!("lan[{m}]"))?;
            let key = match &target {
                LanTarget::Mac(mac) => format!("mac={}", format_mac(*mac)),
                LanTarget::Host(ip) => canonical_cidr(*ip, None),
                LanTarget::Net(ip, plen) => canonical_cidr(*ip, Some(*plen)),
            };
            if let Some(prev) = lan_seen.insert(key, m)
                && prev != m
            {
                bail!("lan: {e:?} is listed under both {prev:?} and {m:?}");
            }
        }
    }

    // Fail early on a malformed panel listen spec.
    if !config.general.api.trim().is_empty() {
        crate::api::resolve_bind(&config.general.api, false)?;
    }

    // Parses upstream / remote / default (schemes, ports, hostnames).
    crate::dnsup::DnsSpec::from_config(&config.dns)?;

    if config
        .dns
        .remote
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
        && config.nodes.is_empty()
    {
        bail!("dns.remote is set but no nodes are configured");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `lan:` entries parse into MAC / host / net targets, modes are
    /// validated, and the same target cannot carry two policies.
    #[test]
    fn lan_rules_parse_and_conflict() {
        let base = "general: {}\ndns: {upstream: '1.1.1.1:53'}\nnode: [{type: socks, server: '1.2.3.4:1080', name: n}]\n";
        // All three forms parse; bare IPs become full-length prefixes.
        let c = parse(&format!(
            "{base}lan:\n  bypass: [192.168.1.10, 10.0.5.0/24, 'aa:bb:cc:dd:ee:ff']\n  n: ['11-22-33-44-55-66', 2001:db8::1, 'fd00::/8']\n"
        ))
        .unwrap();
        let rules = c.lan_rules().unwrap();
        assert!(rules.iter().any(|r| r.target == LanTarget::Host("192.168.1.10".parse().unwrap()) && r.mode == "bypass"));
        assert!(rules.iter().any(|r| r.target == LanTarget::Net("10.0.5.0".parse().unwrap(), 24) && r.mode == "bypass"));
        assert!(rules.iter().any(|r| r.target == LanTarget::Mac([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]) && r.mode == "bypass"));
        assert!(rules.iter().any(|r| r.target == LanTarget::Mac([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]) && r.mode == "n"));
        assert!(rules.iter().any(|r| r.target == LanTarget::Host("2001:db8::1".parse().unwrap()) && r.mode == "n"));
        assert!(rules.iter().any(|r| r.target == LanTarget::Net("fd00::".parse().unwrap(), 8) && r.mode == "n"));
        // Display forms are stable.
        let disp = rules.iter().find(|r| r.mode == "n").unwrap().target_display();
        assert_eq!(disp, "11:22:33:44:55:66");

        // Same device under two modes is rejected (case-insensitive for MACs).
        let err = parse(&format!(
            "{base}lan:\n  bypass: [192.168.1.10]\n  n: [192.168.1.10]\n"
        ))
        .err();
        assert!(err.is_some(), "conflicting lan modes must be rejected");
        let err = parse(&format!(
            "{base}lan:\n  bypass: ['AA:BB:CC:DD:EE:FF']\n  n: ['aa:bb:cc:dd:ee:ff']\n"
        ))
        .err();
        assert!(err.is_some(), "MAC conflicts must be case-insensitive");
        // Host bits are masked before comparing: 192.168.1.5/24 == 192.168.1.0/24.
        let err = parse(&format!(
            "{base}lan:\n  bypass: [192.168.1.5/24]\n  n: [192.168.1.0/24]\n"
        ))
        .err();
        assert!(err.is_some(), "overlapping CIDRs must be rejected");

        // Bad inputs are named, not silently ignored.
        assert!(parse(&format!("{base}lan:\n  bypass: [10.0.0.0/33]\n")).is_err());
        assert!(parse(&format!("{base}lan:\n  bypass: ['aa:bb:cc:dd:ee']\n")).is_err());
        assert!(parse(&format!("{base}lan:\n  bypass: [10.0.0.1]\n  nope: [10.0.0.2]\n")).is_err());
        // A single MAC with the IPv6-looking form still parses as MAC.
        let c = parse(&format!("{base}lan:\n  n: ['aa:bb:cc:dd:ee:ff']\n")).unwrap();
        assert!(matches!(c.lan_rules().unwrap()[0].target, LanTarget::Mac(_)));
    }

    /// `binary,<ars>,<verdict>` must put the ruleset's CIDRs into the kernel
    /// rules too (it used to carry only the domain FSTs).
    #[test]
    fn binary_rule_imports_its_cidrs() {
        let compiled = crate::ruleset::CompiledRuleSet {
            ipv4_cidrs: vec![("1.0.1.0".parse().unwrap(), 24), ("1.0.2.0".parse().unwrap(), 23)],
            ipv6_cidrs: vec![("2400:3200::".parse().unwrap(), 32)],
            ..Default::default()
        };
        let mut data = Vec::new();
        crate::ruleset::write_ars(&compiled, &mut data).unwrap();
        let dir = std::env::temp_dir().join(format!("silk-binrule-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("ip-cn");
        std::fs::write(&file, &data).unwrap();

        let mut cfg =
            parse("general: {}\ndns: {upstream: '1.1.1.1:53'}\n").unwrap();
        cfg.rules.push(Rule::parse(&format!("binary,{},direct", file.display())).unwrap());
        let (rules, reports) = expand_rules_report(&cfg).unwrap();

        assert_eq!(rules.iter().filter(|r| r.kind == "binary").count(), 1);
        assert_eq!(rules.iter().filter(|r| r.kind == "cidr").count(), 3);
        assert_eq!(reports.len(), 1);
        assert_eq!((reports[0].name.as_str(), reports[0].format), ("ip-cn", "binary"));
        assert_eq!((reports[0].ipv4, reports[0].ipv6), (2, 1));

        // A plain list under `binary` is rejected, not silently misread.
        std::fs::write(&file, "1.2.3.0/24\n").unwrap();
        assert!(expand_rules_report(&cfg).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    const SAMPLE: &str = r#"
general:
  lan: auto
  wan: auto
  mark: 0x2027
node:
  - type: socks
    server: 127.0.0.1:1080
    name: socks
    username: ""
    password: ""
  - type: hysteria2
    server: example.com:443
    name: hy2
    password: "xxxx"
    up: 80 Mbps
    down: 300 Mbps
  - type: vless
    name: vless
    server: example.com:443
    uuid: 00000000-0000-0000-0000-000000000000
    network: ws
    tls: true
    ws_path: /
dns:
  upstream: 223.5.5.5:53
  remote: 8.8.8.8:53
sniff:
  enable: true
  dial_by_domain: true
wan:
  cgroup:
    bypass:
      - system.slice/frps.service
    hy2:
      - qbittorrent
route:
  - cidr,10.0.0.0/8,direct
  - domain,cn,direct
  - source,/etc/silk/geosite-google.json,hy2
  - binary,/etc/silk/cn-domain,vless
  - port,25,block
  - final,hy2
"#;

    #[test]
    fn parses_sample() {
        let c = parse(SAMPLE).unwrap();
        assert_eq!(c.nodes.len(), 3);
        assert_eq!(c.general.mark, Some(0x2027));
        assert_eq!(c.rules.len(), 6);
        assert_eq!(c.rules[3].kind, "binary");
        assert_eq!(c.rules[3].verdict, "vless");
        // `final,hy2` is the catch-all.
        assert_eq!(c.rules[5].kind, "final");
        assert_eq!(c.rules[5].value, "");
        assert_eq!(c.rules[5].verdict, "hy2");
        assert_eq!(
            c.final_verdict(&c.node_names()).unwrap(),
            crate::route::Verdict::Node(1)
        );
        let cg = c.cgroup_rules();
        assert!(cg.iter().any(|r| r.path == "system.slice/qbittorrent.service" && r.mode == "hy2"));
        assert!(cg.iter().any(|r| r.path == "system.slice/frps.service" && r.mode == "bypass"));
    }

    #[test]
    fn final_rules() {
        let base = "general: {}\ndns: {upstream: '1.1.1.1:53'}\nnode:\n  - {type: socks, server: '127.0.0.1:1', name: hy2}\n";
        // No `final` entry: the catch-all defaults to direct.
        let c = parse(base).unwrap();
        assert_eq!(c.final_verdict(&c.node_names()).unwrap(), crate::route::Verdict::Direct);
        // `final` picks a node / block / direct.
        for (line, want) in [
            ("final,hy2", crate::route::Verdict::Node(0)),
            ("final,block", crate::route::Verdict::Block),
            ("final,direct", crate::route::Verdict::Direct),
        ] {
            let c = parse(&format!("{base}route:\n  - {line}\n")).unwrap();
            assert_eq!(c.final_verdict(&c.node_names()).unwrap(), want);
        }
        // At most one `final`; unknown verdicts are rejected; the short form
        // must not be read as kind,value,verdict.
        let two = format!("{base}route:\n  - final,hy2\n  - final,direct\n");
        assert!(parse(&two).is_err());
        let bad = format!("{base}route:\n  - final,nope\n");
        assert!(parse(&bad).is_err());
        let bare = format!("{base}route:\n  - final\n");
        assert!(parse(&bare).is_err());
        // `final` carries no matcher, so the kernel route maps ignore it.
        let compiled = crate::compiled::CompiledRules::compile(&parse(&format!("{base}route:\n  - final,hy2\n")).unwrap(), &["hy2".to_string()]).unwrap();
        assert_eq!(compiled.rule_count(), 0);
    }

    #[test]
    fn uids_grouped_by_mode() {
        let base = "general: {}\ndns: {upstream: '1.1.1.1:53'}\nnode:\n  - {type: socks, server: '127.0.0.1:1', name: hy2}\n";
        let c = parse(&format!("{base}wan:\n  user:\n    bypass: [0, '998']\n    hy2: [1000, root2]\n")).err();
        // `root2` is not a user: the whole config is rejected, naming the section.
        assert!(format!("{:#}", c.unwrap()).contains("wan.user[hy2]"));

        let c = parse(&format!("{base}wan:\n  user:\n    bypass: [999, '998']\n    hy2: [1000, root]\n")).unwrap();
        let r = c.uid_rules().unwrap();
        assert!(r.iter().any(|x| x.uid == 998 && x.mode == "bypass"));
        assert!(r.iter().any(|x| x.uid == 1000 && x.mode == "hy2"));
        assert!(r.iter().any(|x| x.uid == 0 && x.mode == "hy2")); // `root`
    }

    #[test]
    fn uids_conflicts_and_bad_modes() {
        let base = "general: {}\ndns: {upstream: '1.1.1.1:53'}\nnode:\n  - {type: socks, server: '127.0.0.1:1', name: hy2}\n";
        let u = |body: &str| format!("{base}wan:\n  user:\n    {body}");
        // Same uid under two modes (once by number, once by name).
        assert!(parse(&u("bypass: [0]\n    hy2: [root]")).is_err());
        // Unknown mode / node.
        assert!(parse(&u("nope: [1000]")).is_err());
        // Not a list.
        assert!(parse(&u("hy2: 1000")).is_err());
        // (uid_t)-1 is not a uid.
        assert!(parse(&u("hy2: [4294967295]")).is_err());
        // Same uid twice under one mode is harmless.
        assert!(parse(&u("hy2: [1000, '1000']")).is_ok());
        // No wan section at all.
        assert!(parse(base).unwrap().uid_rules().unwrap().is_empty());
    }

    #[test]
    fn cgroups_grouped_by_mode() {
        let base = "general: {}\ndns: {upstream: '1.1.1.1:53'}\nnode:\n  - {type: socks, server: '127.0.0.1:1', name: hy2}\n";
        let w = |body: &str| format!("{base}wan:\n  cgroup:\n    {body}");
        let ok = w("bypass:\n      - system.slice/frps.service\n      - user-1000.slice/session-c1.scope\n    hy2:\n      - qbittorrent\n      - machine.slice/docker-abc123.scope\n");
        let c = parse(&ok).unwrap();
        let cg = c.cgroup_rules();
        assert_eq!(cg.len(), 4);
        assert!(cg.iter().any(|r| r.path == "system.slice/frps.service" && r.mode == "bypass"));
        assert!(cg.iter().any(|r| r.path == "system.slice/qbittorrent.service" && r.mode == "hy2"));
        assert!(cg.iter().any(|r| r.path == "machine.slice/docker-abc123.scope" && r.mode == "hy2"));
        // unknown mode, duplicate path across modes, old path->mode form
        assert!(parse(&w("nope:\n      - a")).is_err());
        assert!(parse(&w("bypass: [qbittorrent]\n    hy2: [system.slice/qbittorrent.service]")).is_err());
        assert!(parse(&w("qbittorrent: hy2")).is_err());
    }

    #[test]
    fn absolutize_paths_only_touches_file_paths() {
        let base = std::path::Path::new("/etc/silk");
        let mut c = parse(
            "general: {}\ndns: {upstream: '1.1.1.1:53', store: cache.redb}\n\
             node: [{type: socks, server: '127.0.0.1:1', name: n}]\n\
             route:\n\
             - cidr,10.0.0.0/8,direct\n\
             - binary,cn-domain,n\n\
             - source,/abs/geosite.json,direct\n",
        )
        .unwrap();
        c.absolutize_paths(base);
        // Ruleset files: relative joined, absolute kept, cidr untouched.
        assert_eq!(c.rules[0].value, "10.0.0.0/8");
        assert_eq!(c.rules[1].value, "/etc/silk/cn-domain");
        assert_eq!(c.rules[2].value, "/abs/geosite.json");
        // dns.store joined.
        assert_eq!(c.dns.store.as_deref(), Some("/etc/silk/cache.redb"));
        // Absolute store path and empty value pass through.
        let mut c2 = parse("general: {}\ndns: {upstream: '1.1.1.1:53', store: /var/lib/silk.redb}\n").unwrap();
        c2.absolutize_paths(base);
        assert_eq!(c2.dns.store.as_deref(), Some("/var/lib/silk.redb"));
        let mut c3 = parse("general: {}\ndns: {upstream: '1.1.1.1:53'}\n").unwrap();
        c3.absolutize_paths(base);
        assert!(c3.dns.store.is_none());
    }

    #[test]
    fn api_secret_optional() {
        let ok = parse("general: {api: ':9095', api-secret: pw}\ndns: {upstream: '1.1.1.1:53'}\n").unwrap();
        assert_eq!(ok.general.api, ":9095");
        assert_eq!(ok.general.api_secret, "pw");
        // Secret is optional; a bare YAML integer port is accepted.
        let c = parse("general: {api: 9095}\ndns: {upstream: '1.1.1.1:53'}\n").unwrap();
        assert_eq!(c.general.api, "9095");
        assert!(c.general.api_secret.is_empty());
        // Malformed spec is rejected.
        assert!(parse("general: {api: 'abc'}\ndns: {upstream: '1.1.1.1:53'}\n").is_err());
        // Disabled by default and unknown fields rejected.
        assert!(parse("general: {}\ndns: {upstream: '1.1.1.1:53'}\n").unwrap().general.api.is_empty());
        assert!(parse("general: {api: ':9095', api-secret: pw, api-key: x}\ndns: {upstream: '1.1.1.1:53'}\n").is_err());
    }

    #[test]
    fn log_level() {
        let t = |l: &str| parse(&format!("general: {{mark: 1{l}}}\ndns: {{upstream: '1.1.1.1:53'}}\n"));
        assert_eq!(t("").unwrap().general.log, LogLevel::Info);
        for (s, v) in [("off", LogLevel::Off), ("error", LogLevel::Error), ("warn", LogLevel::Warn),
                       ("info", LogLevel::Info), ("debug", LogLevel::Debug), ("trace", LogLevel::Trace)] {
            assert_eq!(t(&format!(", log: {s}")).unwrap().general.log, v);
        }
        assert!(t(", log: verbose").is_err());
    }

    #[test]
    fn example_config_parses() {
        let c = parse(include_str!("../../config.example.yaml")).unwrap();
        assert_eq!(
            c.node_names(),
            ["socks", "hy2", "vless", "vless-xhttp", "vless-reality", "auto"]
        );
        assert_eq!(
            c.final_verdict(&c.node_names()).unwrap(),
            crate::route::Verdict::Node(1)
        );
        // fake-IP and the store ship commented out.
        assert!(!c.dns.fakeip.enable);
        assert!(c.dns.store.is_none());
    }

    #[test]
    fn fakeip_config() {
        let on = SAMPLE.replace(
            "upstream:",
            "store: /tmp/silk.redb\n  fakeip: {enable: true, range: 198.18.0.0/16, ttl: 5, exclude: [ntp.org]}\n  upstream:",
        );
        let c = parse(&on).unwrap();
        assert_eq!(c.dns.store.as_deref(), Some("/tmp/silk.redb"));
        assert!(c.dns.fakeip.enable);
        assert_eq!(c.dns.fakeip.range, "198.18.0.0/16");
        assert_eq!(c.dns.fakeip.ttl, 5);
        assert_eq!(c.dns.fakeip.exclude, ["ntp.org"]);

        // defaults
        let d = parse("general: {}\ndns: {upstream: '1.1.1.1:53'}\n").unwrap();
        assert!(!d.dns.fakeip.enable);
        assert_eq!(d.dns.fakeip.range, "198.18.0.0/15");
        assert_eq!(d.dns.fakeip.ttl, 1);

        // enabled without any node is rejected, as is a bad range
        let no_nodes = "general: {}\ndns: {upstream: '1.1.1.1:53', fakeip: {enable: true}}\n";
        assert!(parse(no_nodes).is_err());
        assert!(parse(&on.replace("198.18.0.0/16", "198.18.0.0/31")).is_err());
        assert!(parse(&on.replace("198.18.0.0/16", "fc00::/7")).is_err());

        // range6: optional, IPv6 only, leaves room for the v4 slot offsets
        assert!(d.dns.fakeip.range6.is_empty());
        let with6 = |r6: &str| on.replace("range: 198.18.0.0/16,", &format!("range: 198.18.0.0/16, range6: '{r6}',"));
        assert_eq!(parse(&with6("fd00:198:18::/96")).unwrap().dns.fakeip.range6, "fd00:198:18::/96");
        assert!(parse(&with6("fd00::/112")).is_ok()); // a /16 range has 16 host bits
        assert!(parse(&with6("fd00::/113")).is_err());
        assert!(parse(&with6("198.18.0.0/16")).is_err());
    }

    #[test]
    fn verdict_roundtrip() {
        use crate::route::Verdict;
        let names = vec!["a".to_string(), "b".to_string()];
        for (s, v) in [("direct", Verdict::Direct), ("block", Verdict::Block), ("a", Verdict::Node(0)), ("b", Verdict::Node(1))] {
            let parsed = Verdict::parse(s, &names).unwrap();
            assert_eq!(parsed, v);
            assert_eq!(Verdict::from_u8(parsed.to_u8()), Some(v));
        }
        assert!(Verdict::parse("c", &names).is_err());
        assert_eq!(Verdict::from_u8(silk_ebpf_common::VERDICT_PROXY), None);
    }

    #[test]
    fn unknown_verdict_rejected() {
        let bad = SAMPLE.replace("port,25,block", "port,25,nope");
        assert!(parse(&bad).is_err());
    }

    #[test]
    fn duplicate_node_rejected() {
        let bad = SAMPLE.replace("name: vless", "name: hy2");
        assert!(parse(&bad).is_err());
    }

    #[test]
    fn direct_only_needs_no_nodes() {
        let c = parse("general: {}\ndns: {upstream: '1.1.1.1:53'}\n").unwrap();
        assert!(c.nodes.is_empty());
    }

    #[test]
    fn rule_value_may_contain_comma() {
        let r = Rule::parse("source, /a,b.json ,hy2").unwrap();
        assert_eq!(r.value, "/a,b.json");
        assert_eq!(r.verdict, "hy2");
    }

    #[test]
    fn group_nodes_parse_and_validate() {
        let base = "general: {}\ndns: {upstream: '1.1.1.1:53'}\nnode:\n  - {type: socks, server: '1.2.3.4:1080', name: a}\n  - {type: socks, server: '1.2.3.5:1080', name: b}\n";
        let ok = parse(&format!(
            "{base}  - {{type: group, name: g, outbounds: [a, b, direct, block], default: b}}\nroute:\n  - domain,example.com,g\n  - final,g\n"
        ))
        .unwrap();
        assert_eq!(ok.node_names(), ["a", "b", "g"]);
        assert_eq!(ok.final_verdict(&ok.node_names()).unwrap(), crate::route::Verdict::Node(2));
        // `members` is an alias and a group may be used by wan/lan policies.
        parse(&format!(
            "{base}  - {{type: group, name: g, members: [a, direct]}}\nlan:\n  g: [192.168.1.5]\n"
        ))
        .unwrap();

        for (bad, why) in [
            ("{type: group, name: g, outbounds: []}", "empty"),
            ("{type: group, name: g}", "missing outbounds"),
            ("{type: group, name: g, outbounds: [a, nope]}", "unknown member"),
            ("{type: group, name: g, outbounds: [a, a]}", "duplicate member"),
            ("{type: group, name: g, outbounds: [a, DIRECT, direct]}", "duplicate builtin"),
            ("{type: group, name: g, outbounds: [a], default: b}", "default not a member"),
            ("{type: group, name: a, outbounds: [direct]}", "duplicate name"),
            ("{type: group, name: direct, outbounds: [a]}", "reserved name"),
            ("{type: group, name: g, outbounds: [a], server: x}", "unknown field"),
        ] {
            assert!(parse(&format!("{base}  - {bad}\n")).is_err(), "{why} must be rejected");
        }
        // No nesting, in either order.
        let nested = format!(
            "{base}  - {{type: group, name: g1, outbounds: [a]}}\n  - {{type: group, name: g2, outbounds: [g1, b]}}\n"
        );
        assert!(parse(&nested).is_err());
        // A group-only config (members direct/block) is fine.
        parse("general: {}\ndns: {upstream: '1.1.1.1:53'}\nnode:\n  - {type: group, name: g, outbounds: [direct, block]}\n").unwrap();
    }
}
