//! Outbound abstraction: SOCKS5, Hysteria2 or VLESS behind one TCP/UDP dial
//! surface, plus the named node table the datapath verdicts index into.

use crate::hysteria2::Hysteria2Client;
use crate::socks5::Socks5Client;
use crate::vless::VlessClient;
use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UdpSocket};

/// A bidirectional byte stream to the proxy exit.
pub trait ByteStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> ByteStream for T {}
pub type BoxStream = Box<dyn ByteStream>;

/// A selectable target inside a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Member {
    Direct,
    Block,
    /// Index into the node list (never a group: groups cannot nest).
    Node(u8),
}

/// A `type: group` node: a runtime-switchable selector.
pub struct Group {
    /// `(display name, target)`, in config order. Display names are the node
    /// name, or `direct` / `block`.
    members: Vec<(String, Member)>,
    selected: AtomicUsize,
}

impl Group {
    fn current(&self) -> Member {
        let i = self.selected.load(Ordering::Relaxed);
        self.members.get(i).map(|(_, m)| *m).unwrap_or(Member::Block)
    }
}

enum Entry {
    Out(Arc<Outbound>),
    Group(Group),
}

/// Where a flow bound for a node verdict actually goes, once groups are
/// resolved.
#[derive(Clone)]
pub enum Route {
    /// Dial through this outbound (`u8` = its node index, for logging).
    Proxy(u8, Arc<Outbound>),
    /// Relay locally from a control-plane marked socket.
    Direct,
    /// Drop.
    Block,
}

/// Snapshot of a group for the API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupView {
    pub name: String,
    pub members: Vec<String>,
    pub selected: String,
}

/// The configured nodes, in config order. A kernel verdict
/// `VERDICT_NODE_BASE + i` selects `nodes[i]`, which is either a real
/// outbound or a group that forwards to one of its members.
pub struct Nodes {
    list: Vec<(String, Entry)>,
}

impl Nodes {
    /// The real outbound at `idx` (`None` for a group or out of range).
    pub fn get(&self, idx: u8) -> Option<&Arc<Outbound>> {
        match self.list.get(idx as usize) {
            Some((_, Entry::Out(o))) => Some(o),
            _ => None,
        }
    }

    pub fn name(&self, idx: u8) -> &str {
        self.list
            .get(idx as usize)
            .map(|(n, _)| n.as_str())
            .unwrap_or("?")
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// Resolve node `idx` (following a group's selection) to a destination.
    fn resolve(&self, idx: u8) -> Option<Route> {
        match &self.list.get(idx as usize)?.1 {
            Entry::Out(o) => Some(Route::Proxy(idx, o.clone())),
            Entry::Group(g) => match g.current() {
                Member::Direct => Some(Route::Direct),
                Member::Block => Some(Route::Block),
                Member::Node(j) => match &self.list.get(j as usize)?.1 {
                    Entry::Out(o) => Some(Route::Proxy(j, o.clone())),
                    Entry::Group(_) => None,
                },
            },
        }
    }

    /// Resolve the destination for a flow: the chosen verdict if it names a
    /// node (or group), else the default, else the first real node.
    pub fn pick(&self, chosen: Option<crate::route::Verdict>, default: crate::route::Verdict) -> Result<Route> {
        use crate::route::Verdict;
        for v in [chosen, Some(default)].into_iter().flatten() {
            if let Verdict::Node(i) = v
                && let Some(r) = self.resolve(i)
            {
                return Ok(r);
            }
        }
        // Nothing names a node (e.g. the kernel record was evicted and the
        // default is `direct`): fall back to the first real node.
        match self.list.iter().enumerate().find_map(|(i, (_, e))| match e {
            Entry::Out(o) => Some(Route::Proxy(i as u8, o.clone())),
            Entry::Group(_) => None,
        }) {
            Some(r) => Ok(r),
            None => anyhow::bail!("proxy flow but no node configured"),
        }
    }

    /// A verdict with any group replaced by its current selection. Used by
    /// the DNS engine to choose a resolver; the *unresolved* verdict is still
    /// what gets published to the kernel, so a later switch applies at once.
    pub fn effective(&self, v: crate::route::Verdict) -> crate::route::Verdict {
        use crate::route::Verdict;
        if let Verdict::Node(i) = v
            && let Some((_, Entry::Group(g))) = self.list.get(i as usize)
        {
            return match g.current() {
                Member::Direct => Verdict::Direct,
                Member::Block => Verdict::Block,
                Member::Node(j) => Verdict::Node(j),
            };
        }
        v
    }

    /// All groups with their members and current selection.
    pub fn groups(&self) -> Vec<GroupView> {
        self.list
            .iter()
            .filter_map(|(name, e)| match e {
                Entry::Group(g) => Some(GroupView {
                    name: name.clone(),
                    members: g.members.iter().map(|(n, _)| n.clone()).collect(),
                    selected: g
                        .members
                        .get(g.selected.load(Ordering::Relaxed))
                        .map(|(n, _)| n.clone())
                        .unwrap_or_default(),
                }),
                Entry::Out(_) => None,
            })
            .collect()
    }

    /// Switch `group` to `member` (`direct` / `block` are case-insensitive).
    /// Returns the canonical member name.
    pub fn select(&self, group: &str, member: &str) -> Result<String> {
        let g = self
            .list
            .iter()
            .find_map(|(n, e)| match e {
                Entry::Group(g) if n == group => Some(g),
                _ => None,
            })
            .with_context(|| format!("unknown group {group:?}"))?;
        let want = member.trim();
        let idx = g
            .members
            .iter()
            .position(|(n, _)| n == want || (is_builtin_name(n) && n.eq_ignore_ascii_case(want)))
            .with_context(|| format!("group {group:?} has no outbound {want:?}"))?;
        g.selected.store(idx, Ordering::Relaxed);
        Ok(g.members[idx].0.clone())
    }

    /// Apply saved `(group, member)` selections; entries that no longer
    /// match the config are ignored. Returns how many were applied.
    pub fn restore_selections(&self, rows: &[(String, String)]) -> usize {
        rows.iter()
            .filter(|(g, m)| self.select(g, m).is_ok())
            .count()
    }

    /// Build every configured node. `servers[i]` is the pre-resolved address
    /// of node `i` (resolved before the eBPF hooks attach, so lookups never
    /// loop through the datapath); the entry of a group is ignored.
    pub fn build(config: &crate::config::Config, servers: &[SocketAddr]) -> Result<Nodes> {
        use crate::config::NodeConfig;
        let index_of = |name: &str| -> Option<u8> {
            config
                .nodes
                .iter()
                .position(|n| !n.is_group() && n.name().trim() == name)
                .map(|i| i as u8)
        };
        let mut list = Vec::new();
        for (node, &server) in config.nodes.iter().zip(servers) {
            let name = node.name().trim().to_string();
            let outbound = match node {
                NodeConfig::Socks(c) => Outbound::Socks5(Arc::new(Socks5Client {
                    server,
                    username: c.username.clone(),
                    password: c.password.clone(),
                })),
                NodeConfig::Hysteria2(c) => Outbound::Hysteria2(Arc::new(
                    Hysteria2Client::new(
                        server,
                        c.password.clone(),
                        c.sni.clone(),
                        c.insecure,
                        &c.up,
                        &c.down,
                    )
                    .with_context(|| format!("node {name}: hysteria2"))?,
                )),
                NodeConfig::Vless(c) => Outbound::Vless(Arc::new(
                    VlessClient::new(server, c).with_context(|| format!("node {name}: vless"))?,
                )),
                NodeConfig::Group(g) => {
                    let mut members = Vec::new();
                    for m in &g.outbounds {
                        let m = m.trim();
                        let entry = if m.eq_ignore_ascii_case("direct") {
                            ("direct".to_string(), Member::Direct)
                        } else if m.eq_ignore_ascii_case("block") {
                            ("block".to_string(), Member::Block)
                        } else {
                            let i = index_of(m)
                                .with_context(|| format!("group {name}: unknown member {m:?}"))?;
                            (m.to_string(), Member::Node(i))
                        };
                        members.push(entry);
                    }
                    let d = g.default.trim();
                    let selected = if d.is_empty() {
                        0
                    } else {
                        members
                            .iter()
                            .position(|(n, _)| n.eq_ignore_ascii_case(d))
                            .with_context(|| format!("group {name}: default {d:?} not in outbounds"))?
                    };
                    tracing::info!(
                        group = %name,
                        selected = %members.get(selected).map(|(n, _)| n.as_str()).unwrap_or("?"),
                        members = members.len(),
                        "group ready"
                    );
                    list.push((
                        name,
                        Entry::Group(Group { members, selected: AtomicUsize::new(selected) }),
                    ));
                    continue;
                }
            };
            tracing::info!(node = %name, kind = node.type_name(), "node ready");
            list.push((name, Entry::Out(Arc::new(outbound))));
        }
        Ok(Nodes { list })
    }
}

fn is_builtin_name(n: &str) -> bool {
    n == "direct" || n == "block"
}

pub enum Outbound {
    Socks5(Arc<Socks5Client>),
    Hysteria2(Arc<Hysteria2Client>),
    Vless(Arc<VlessClient>),
}

impl Outbound {
    /// Open a TCP connection to `dst` through the outbound. With `domain`
    /// the exit is asked to connect to `domain:port(dst)` (and resolve it
    /// itself) instead of the bare IP.
    pub async fn connect_tcp(&self, dst: SocketAddr, domain: Option<&str>) -> Result<BoxStream> {
        match self {
            Outbound::Socks5(c) => Ok(Box::new(c.connect_tcp(dst, domain).await?)),
            Outbound::Hysteria2(c) => Ok(Box::new(c.connect_tcp(dst, domain).await?)),
            Outbound::Vless(c) => c.connect_tcp(dst, domain).await,
        }
    }

    /// Establish a UDP relay channel. The returned handle carries both
    /// directions; drop it to tear the flow down.
    pub async fn udp_session(&self) -> Result<UdpUpstream> {
        match self {
            Outbound::Socks5(c) => {
                let (control, sock) = c.associate_udp().await?;
                Ok(UdpUpstream::Socks5 {
                    _control: control,
                    sock,
                })
            }
            Outbound::Hysteria2(c) => Ok(UdpUpstream::Hy2(c.udp_session().await?)),
            Outbound::Vless(c) => Ok(UdpUpstream::Vless(c.udp_session().await?)),
        }
    }
}

pub enum UdpUpstream {
    Socks5 {
        /// ASSOCIATE control connection; dropped with the flow.
        _control: TcpStream,
        sock: UdpSocket,
    },
    Hy2(crate::hysteria2::UdpSession),
    Vless(crate::vless::VlessUdpSession),
    /// Userspace direct path: a control-plane marked socket connected to the
    /// flow's destination (used when a sniffed name routes `direct`).
    Direct(UdpSocket),
}

impl UdpUpstream {
    /// A direct (non-proxied) channel to `dst` from a control-plane marked
    /// socket, so the datapath lets it through.
    pub async fn direct(dst: SocketAddr) -> Result<Self> {
        use std::os::fd::FromRawFd;
        let family = if dst.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
        let fd = unsafe { libc::socket(family, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            anyhow::bail!("socket: {}", std::io::Error::last_os_error());
        }
        // Own the fd immediately so every error path closes it.
        let std_sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
        crate::datapath::mark_global_control(fd)?;
        std_sock.set_nonblocking(true)?;
        let sock = UdpSocket::from_std(std_sock)?;
        crate::bpf_raw::udp_connect(&sock, dst)?;
        Ok(UdpUpstream::Direct(sock))
    }

    /// Send one datagram to `dst` through the outbound. With `domain` the
    /// exit is asked to send to `domain:port(dst)` (resolving it itself)
    /// instead of the bare IP. A direct channel is connected to its
    /// destination already and ignores both.
    pub async fn send(&self, payload: &[u8], dst: SocketAddr, domain: Option<&str>) -> Result<()> {
        let domain = domain.filter(|d| !d.is_empty() && d.len() <= 255);
        match self {
            UdpUpstream::Socks5 { sock, .. } => {
                let mut pkt = vec![0u8, 0, 0];
                match domain {
                    // ATYP 3: length-prefixed domain name.
                    Some(d) => {
                        pkt.push(3);
                        pkt.push(d.len() as u8);
                        pkt.extend_from_slice(d.as_bytes());
                        pkt.extend_from_slice(&dst.port().to_be_bytes());
                    }
                    None => push_udp_addr(&mut pkt, dst),
                }
                pkt.extend_from_slice(payload);
                sock.send(&pkt).await?;
                Ok(())
            }
            UdpUpstream::Hy2(s) => s.send(payload, dst, domain).await,
            UdpUpstream::Vless(s) => s.send(payload, dst, domain).await,
            UdpUpstream::Direct(sock) => {
                sock.send(payload).await?;
                Ok(())
            }
        }
    }

    /// Receive one relayed datagram into `buf`, returning its length.
    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        match self {
            UdpUpstream::Socks5 { sock, .. } => {
                let n = sock.recv(buf).await?;
                if n < 4 {
                    anyhow::bail!("short UDP relay packet");
                }
                let atyp = buf[3];
                let hdr_len = match atyp {
                    1 => 10,
                    4 => 22,
                    3 => {
                        if n < 5 {
                            anyhow::bail!("short UDP relay header");
                        }
                        4 + 1 + buf[4] as usize + 2
                    }
                    other => anyhow::bail!("UDP relay ATYP {other}"),
                };
                if n < hdr_len {
                    anyhow::bail!("short UDP relay header");
                }
                buf.copy_within(hdr_len..n, 0);
                Ok(n - hdr_len)
            }
            UdpUpstream::Hy2(s) => s.recv(buf).await,
            UdpUpstream::Vless(s) => s.recv(buf).await,
            UdpUpstream::Direct(sock) => Ok(sock.recv(buf).await?),
        }
    }
}

fn push_udp_addr(buf: &mut Vec<u8>, addr: SocketAddr) {
    match addr {
        SocketAddr::V4(a) => {
            buf.push(1);
            buf.extend_from_slice(&a.ip().octets());
            buf.extend_from_slice(&a.port().to_be_bytes());
        }
        SocketAddr::V6(a) => {
            buf.push(4);
            buf.extend_from_slice(&a.ip().octets());
            buf.extend_from_slice(&a.port().to_be_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::Verdict;

    fn nodes(yaml_nodes: &str) -> Nodes {
        let yaml = format!("general: {{}}\ndns: {{upstream: '127.0.0.1:53'}}\nnode:\n{yaml_nodes}");
        let cfg = crate::config::parse(&yaml).unwrap();
        let servers: Vec<SocketAddr> = cfg
            .nodes
            .iter()
            .map(|_| "127.0.0.1:1080".parse().unwrap())
            .collect();
        Nodes::build(&cfg, &servers).unwrap()
    }

    const BASE: &str = "  - {type: socks, server: '127.0.0.1:1080', name: a}\n  - {type: socks, server: '127.0.0.1:1081', name: b}\n";

    #[test]
    fn group_resolves_to_selection_and_switches() {
        let n = nodes(&format!(
            "{BASE}  - {{type: group, name: g, outbounds: [a, b, direct, block]}}\n"
        ));
        let g = Verdict::Node(2);
        // Defaults to the first member.
        assert!(matches!(n.pick(Some(g), Verdict::Direct).unwrap(), Route::Proxy(0, _)));
        assert_eq!(n.effective(g), Verdict::Node(0));

        assert_eq!(n.select("g", "b").unwrap(), "b");
        assert!(matches!(n.pick(Some(g), Verdict::Direct).unwrap(), Route::Proxy(1, _)));
        assert_eq!(n.effective(g), Verdict::Node(1));

        // Built-ins are case-insensitive and canonicalised.
        assert_eq!(n.select("g", "Direct").unwrap(), "direct");
        assert!(matches!(n.pick(Some(g), Verdict::Direct).unwrap(), Route::Direct));
        assert_eq!(n.effective(g), Verdict::Direct);

        assert_eq!(n.select("g", "BLOCK").unwrap(), "block");
        assert!(matches!(n.pick(Some(g), Verdict::Direct).unwrap(), Route::Block));
        assert_eq!(n.effective(g), Verdict::Block);

        // Real nodes and static verdicts are untouched.
        assert_eq!(n.effective(Verdict::Node(0)), Verdict::Node(0));
        assert_eq!(n.effective(Verdict::Direct), Verdict::Direct);

        // Bad requests are refused and leave the selection alone.
        assert!(n.select("g", "nope").is_err());
        assert!(n.select("a", "b").is_err(), "a real node is not a group");
        assert!(n.select("missing", "a").is_err());
        assert!(matches!(n.pick(Some(g), Verdict::Direct).unwrap(), Route::Block));

        let v = n.groups();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].name, "g");
        assert_eq!(v[0].members, ["a", "b", "direct", "block"]);
        assert_eq!(v[0].selected, "block");
    }

    #[test]
    fn group_default_and_restore() {
        let n = nodes(&format!(
            "{BASE}  - {{type: group, name: g, members: [a, direct], default: direct}}\n"
        ));
        assert_eq!(n.groups()[0].selected, "direct");
        let applied = n.restore_selections(&[
            ("g".into(), "a".into()),
            ("gone".into(), "a".into()),
            ("g".into(), "stale".into()),
        ]);
        assert_eq!(applied, 1);
        assert_eq!(n.groups()[0].selected, "a");
    }

    #[test]
    fn pick_fallback_skips_groups() {
        // Group first in the list: the "first node" fallback must still be a
        // real outbound.
        let n = nodes(&format!(
            "  - {{type: socks, server: '127.0.0.1:1080', name: a}}\n  - {{type: group, name: g, outbounds: [block, a]}}\n{}",
            ""
        ));
        assert!(matches!(n.pick(None, Verdict::Direct).unwrap(), Route::Proxy(0, _)));
        assert!(matches!(n.pick(Some(Verdict::Node(1)), Verdict::Direct).unwrap(), Route::Block));
    }
}
