//! Keep private data out of the terminal log.
//!
//! Log policy (see README "Logging"):
//!
//! * Never log what a client asked for or talked to: domain names, client /
//!   destination addresses, SNI, URLs, proxy server addresses. Per-flow events
//!   carry only non-identifying facts (node name, record counts, lengths).
//! * Errors coming from sockets, resolvers and TLS stacks often embed an
//!   address or a host name in their text (`connect 203.0.113.7:443: refused`).
//!   Those are passed through [`err`] / [`scrub`] before they are logged.

use std::fmt::Display;
use std::net::IpAddr;

/// Extensions that look like a TLD but are file names; never masked.
const FILE_EXTS: &[&str] = &[
    "yaml", "yml", "json", "redb", "rs", "so", "ars", "txt", "conf", "log", "sock", "toml", "lock", "db",
    "bin", "o", "der", "pem", "crt", "key",
];

/// File name without its directory: enough to tell files apart in the log
/// without printing where they live.
pub fn file_label(path: &str) -> &str {
    std::path::Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("?")
}

/// Format an error with its cause chain (`{:#}`) and mask addresses / hosts.
pub fn err<E: Display + ?Sized>(e: &E) -> String {
    scrub(&format!("{e:#}"))
}

/// Replace IP literals (with optional port) and dotted host names in `s` by
/// `<addr>` / `<host>`. Everything else is kept verbatim.
pub fn scrub(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut token = String::new();
    for c in s.chars() {
        if is_token_char(c) {
            token.push(c);
        } else {
            flush(&mut out, &mut token);
            out.push(c);
        }
    }
    flush(&mut out, &mut token);
    out
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_' | '[' | ']' | '%')
}

fn flush(out: &mut String, token: &mut String) {
    if token.is_empty() {
        return;
    }
    out.push_str(&mask(token));
    token.clear();
}

fn mask(tok: &str) -> String {
    // Trailing punctuation belongs to the sentence, not the address.
    let core = tok.trim_end_matches(['.', ':', '-']);
    let tail = &tok[core.len()..];
    if core.is_empty() {
        return tok.to_string();
    }
    if is_ip_or_socket(core) {
        return format!("<addr>{tail}");
    }
    if is_hostname(core) {
        return format!("<host>{tail}");
    }
    tok.to_string()
}

fn is_ip_or_socket(s: &str) -> bool {
    if s.parse::<IpAddr>().is_ok() || s.parse::<std::net::SocketAddr>().is_ok() {
        return true;
    }
    // `[v6]` or `[v6]:port` without scope handling above.
    if let Some(inner) = s.strip_prefix('[') {
        let host = inner.split(']').next().unwrap_or("");
        return host.parse::<IpAddr>().is_ok();
    }
    // `v4:port` is covered by SocketAddr; bare IPv6 with `%scope`.
    if let Some((ip, _)) = s.split_once('%') {
        return ip.parse::<IpAddr>().is_ok();
    }
    false
}

fn is_hostname(s: &str) -> bool {
    // Optional `:port`.
    let host = match s.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) => return false,
        None => s,
    };
    if !host.contains('.') || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().any(|l| l.is_empty() || l.len() > 63) {
        return false;
    }
    if !labels
        .iter()
        .all(|l| l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    {
        return false;
    }
    let tld = labels[labels.len() - 1].to_ascii_lowercase();
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    !FILE_EXTS.contains(&tld.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_ip_and_socket() {
        assert_eq!(scrub("connect 203.0.113.7:443 failed"), "connect <addr> failed");
        assert_eq!(scrub("to [2001:db8::1]:853: refused"), "to <addr>: refused");
        assert_eq!(scrub("peer 2001:db8::1 gone"), "peer <addr> gone");
    }

    #[test]
    fn masks_hostnames() {
        assert_eq!(scrub("resolve node.example.com failed"), "resolve <host> failed");
        assert_eq!(scrub("dial www.example.org:443"), "dial <host>");
        assert_eq!(scrub("lookup a.b.c.example.net."), "lookup <host>.");
    }

    #[test]
    fn keeps_plain_text_and_files() {
        assert_eq!(scrub("operation timed out (os error 110)"), "operation timed out (os error 110)");
        assert_eq!(scrub("open state.redb: busy"), "open state.redb: busy");
        assert_eq!(scrub("config.yaml bad"), "config.yaml bad");
        assert_eq!(scrub("version 1.2 ok"), "version 1.2 ok");
    }

    #[test]
    fn err_walks_the_chain() {
        let e = anyhow::anyhow!("refused").context("connect 198.51.100.9:443");
        assert_eq!(err(&e), "connect <addr>: refused");
    }
}
