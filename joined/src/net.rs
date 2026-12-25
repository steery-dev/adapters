//! Network-boundary guards against SSRF, plaintext downgrades, and DNS rebinding for both
//! HTTP and WebSocket connections.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs as _};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::net::TcpStream;
use url::Url;

/// Explicit localhost dev opt-in from the host environment (never from adapter settings).
pub fn allow_localhost_from_env() -> bool {
    matches!(
        std::env::var("STEERY_ALLOW_LOCALHOST").as_deref(),
        Ok("1" | "true" | "TRUE")
    )
}

/// Validates an HTTP(S) URL: HTTPS-only by default (HTTP allowed only for explicit
/// localhost dev), no embedded credentials, and no loopback, RFC1918, link-local, or
/// metadata targets.
pub fn validate_url(raw: &str, label: &str, allow_localhost: bool) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|_| format!("{label} is not a URL"))?;
    validate_parsed(&url, label, allow_localhost, false)?;
    Ok(url)
}

/// Validates an already-parsed WebSocket (`wss://`, or `ws://` for explicit localhost dev) URL.
pub fn validate_ws(url: &Url, label: &str, allow_localhost: bool) -> Result<(), String> {
    validate_parsed(url, label, allow_localhost, true)
}

fn validate_parsed(
    url: &Url,
    label: &str,
    allow_localhost: bool,
    websocket: bool,
) -> Result<(), String> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("{label} must not contain credentials"));
    }
    let host = url
        .host_str()
        .filter(|host| !host.is_empty())
        .ok_or_else(|| format!("{label} has no host"))?;
    let loopback_host = is_loopback_host(host);
    match (websocket, url.scheme()) {
        (false, "https") | (true, "wss") => {}
        (false, "http") | (true, "ws") if allow_localhost && loopback_host => {}
        (false, "http") => {
            return Err(format!(
                "{label} must use https:// (http:// requires explicit localhost dev)"
            ));
        }
        (true, "ws") => {
            return Err(format!(
                "{label} must use wss:// (ws:// requires explicit localhost dev)"
            ));
        }
        (false, _) => return Err(format!("{label} must use https://")),
        (true, _) => return Err(format!("{label} must use wss://")),
    }
    if let Some(ip) = parse_host_ip(host) {
        if !is_allowed_ip(ip, allow_localhost && loopback_host) {
            return Err(format!("{label} targets a disallowed IP address"));
        }
    } else {
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        if lower.is_empty() || lower.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(format!("{label} has an invalid host"));
        }
        if lower == "localhost" {
            if !allow_localhost {
                return Err(format!("{label} cannot target localhost"));
            }
        } else if lower.ends_with(".localhost")
            || lower.ends_with(".local")
            || lower.ends_with(".internal")
            || lower.ends_with(".home.arpa")
        {
            return Err(format!("{label} targets a disallowed internal host"));
        }
    }
    Ok(())
}

/// Resolves `url`, validates every returned IP against the SSRF policy, and dials a TCP
/// socket directly to a validated address (eliminating DNS rebinding on WebSockets).
pub async fn connect_validated(url: &Url, allow_localhost: bool) -> io::Result<TcpStream> {
    validate_ws(url, "WebSocket URL", allow_localhost)
        .map_err(|why| io::Error::new(io::ErrorKind::PermissionDenied, why))?;
    let host = url
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing host"))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing port"))?;
    let addrs = if let Some(ip) = parse_host_ip(host) {
        let allow_loopback = allow_localhost && is_loopback_host(host);
        if !is_allowed_ip(ip, allow_loopback) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refused connection to disallowed IP address",
            ));
        }
        vec![SocketAddr::new(ip, port)]
    } else {
        let host_owned = host.to_owned();
        let allow_loopback = allow_localhost && host.eq_ignore_ascii_case("localhost");
        let resolved: Vec<SocketAddr> = tokio::task::spawn_blocking(move || {
            (host_owned.as_str(), port)
                .to_socket_addrs()
                .map(Iterator::collect)
        })
        .await
        .map_err(|e| io::Error::other(format!("DNS lookup task failed: {e}")))??;
        if resolved.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "DNS lookup returned no addresses",
            ));
        }
        if resolved
            .iter()
            .any(|addr| !is_allowed_ip(addr.ip(), allow_loopback))
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refused connection to disallowed IP address",
            ));
        }
        resolved
    };
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no address")))
}

/// DNS resolver that rejects any hostname resolving to a disallowed IP address, closing DNS
/// rebinding and hostname-based SSRF.
pub struct SafeDnsResolver {
    allow_localhost: bool,
}

impl SafeDnsResolver {
    pub fn new(allow_localhost: bool) -> Self {
        Self { allow_localhost }
    }
}

impl Resolve for SafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let allow_loopback = self.allow_localhost && host.eq_ignore_ascii_case("localhost");
        Box::pin(async move {
            let resolved: Vec<SocketAddr> = tokio::task::spawn_blocking(move || {
                (host.as_str(), 0).to_socket_addrs().map(Iterator::collect)
            })
            .await
            .map_err(|e| io::Error::other(format!("DNS lookup task failed: {e}")))??;
            if resolved.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "DNS lookup returned no addresses",
                )
                .into());
            }
            if resolved
                .iter()
                .any(|addr| !is_allowed_ip(addr.ip(), allow_loopback))
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refused connection to disallowed IP address",
                )
                .into());
            }
            let addrs: Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

fn parse_host_ip(host: &str) -> Option<IpAddr> {
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
    } else {
        host.parse::<IpAddr>().ok()
    }
}

fn is_loopback_host(host: &str) -> bool {
    if let Some(ip) = parse_host_ip(host) {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        };
    }
    host.trim_end_matches('.').eq_ignore_ascii_case("localhost")
}

/// Whether `ip` is globally routable (or loopback when `allow_loopback` is explicitly set).
pub fn is_allowed_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_allowed_v4(v4, allow_loopback),
        IpAddr::V6(v6) => is_allowed_v6(v6, allow_loopback),
    }
}

fn is_allowed_v4(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    if ip.is_loopback() {
        return allow_loopback;
    }
    let o = ip.octets();
    let is_this_network = o[0] == 0;
    let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
    let is_ietf_protocol = o[0] == 192 && o[1] == 0 && o[2] == 0;
    let is_benchmark = o[0] == 198 && (o[1] & 0xfe) == 18;
    let is_reserved = o[0] >= 240;
    !(ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || is_this_network
        || is_cgnat
        || is_ietf_protocol
        || is_benchmark
        || is_reserved)
}

fn is_allowed_v6(ip: Ipv6Addr, allow_loopback: bool) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_allowed_v4(v4, allow_loopback);
    }
    if ip.is_loopback() {
        return allow_loopback;
    }
    let s = ip.segments();
    let is_unique_local = (s[0] & 0xfe00) == 0xfc00;
    let is_link_local = (s[0] & 0xffc0) == 0xfe80;
    let is_site_local = (s[0] & 0xffc0) == 0xfec0;
    let is_documentation = s[0] == 0x2001 && s[1] == 0x0db8;
    let is_discard = s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0;
    let is_ipv4_compat = s[0..6] == [0; 6];
    let is_nat64 = (s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0; 4])
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 1);
    let is_teredo = s[0] == 0x2001 && s[1] == 0;
    let is_bad_6to4 = s[0] == 0x2002 && {
        let embedded = Ipv4Addr::new(
            (s[1] >> 8) as u8,
            s[1] as u8,
            (s[2] >> 8) as u8,
            s[2] as u8,
        );
        !is_allowed_v4(embedded, false)
    };
    !(ip.is_unspecified()
        || ip.is_multicast()
        || is_unique_local
        || is_link_local
        || is_site_local
        || is_documentation
        || is_discard
        || is_ipv4_compat
        || is_nat64
        || is_teredo
        || is_bad_6to4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_https_and_blocks_ssrf_targets() {
        assert!(validate_url("https://steery.dev", "STEERY_URL", false).is_ok());
        for bad in [
            "http://steery.dev",
            "http://localhost:3000",
            "https://127.0.0.1:3000",
            "https://[::1]:3000",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.1",
            "https://172.16.0.1",
            "https://192.168.1.1",
            "https://[fe80::1]",
            "https://[fd00:ec2::254]",
            "https://[::ffff:169.254.169.254]",
            "https://metadata.google.internal",
            "https://user:pass@steery.dev",
        ] {
            assert!(
                validate_url(bad, "STEERY_URL", false).is_err(),
                "must reject {bad}"
            );
        }
        assert!(validate_url("http://localhost:3000", "STEERY_URL", true).is_ok());
        assert!(validate_url("http://127.0.0.1:3000", "STEERY_URL", true).is_ok());
        assert!(validate_url("http://169.254.169.254", "STEERY_URL", true).is_err());
        assert!(validate_url("http://steery.dev", "STEERY_URL", true).is_err());
    }
}
