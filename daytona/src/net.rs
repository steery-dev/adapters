//! Network-boundary guards against SSRF, plaintext downgrades, and cross-domain token leaks.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs as _};

use reqwest::Url;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

/// Explicit localhost dev opt-in from the host environment (never from adapter settings).
pub fn allow_localhost_from_env() -> bool {
    matches!(
        std::env::var("STEERY_ALLOW_LOCALHOST").as_deref(),
        Ok("1" | "true" | "TRUE")
    )
}

/// Validates a URL before any HTTP call: HTTPS-only by default (HTTP allowed only for explicit
/// localhost dev), no embedded credentials, and no loopback, RFC1918, link-local, or metadata IPs.
pub fn validate_url(raw: &str, label: &str, allow_localhost: bool) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|_| format!("{label} is not a URL"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("{label} must not contain credentials"));
    }
    let host = url
        .host_str()
        .filter(|host| !host.is_empty())
        .ok_or_else(|| format!("{label} has no host"))?;
    let loopback_host = is_loopback_host(host);
    match url.scheme() {
        "https" => {}
        "http" if allow_localhost && loopback_host => {}
        "http" => {
            return Err(format!(
                "{label} must use https:// (http:// requires explicit localhost dev)"
            ));
        }
        _ => return Err(format!("{label} must use https://")),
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
    Ok(url)
}

/// Whether `target` shares `api`'s scheme and domain boundary before sending a Bearer token.
pub fn same_domain(api: &Url, target: &Url) -> bool {
    if api.scheme() != target.scheme() {
        return false;
    }
    let (Some(a), Some(b)) = (api.host_str(), target.host_str()) else {
        return false;
    };
    if let (Some(ip_a), Some(ip_b)) = (parse_host_ip(a), parse_host_ip(b)) {
        return ip_a == ip_b;
    }
    if parse_host_ip(a).is_some() || parse_host_ip(b).is_some() {
        return false;
    }
    let a = a.trim_end_matches('.').to_ascii_lowercase();
    let b = b.trim_end_matches('.').to_ascii_lowercase();
    if a == b || b.ends_with(&format!(".{a}")) {
        return true;
    }
    // Daytona Cloud serves its control API at `app.daytona.io` and regional toolbox proxies
    // at `proxy.app.daytona.io` / `proxy.app-eu.daytona.io`.
    (a == "app.daytona.io" || a.ends_with(".daytona.io")) && b.ends_with(".daytona.io")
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
        assert!(validate_url("https://app.daytona.io/api", "api", false).is_ok());
        for bad in [
            "http://app.daytona.io/api",
            "http://localhost:8080",
            "https://localhost:8080",
            "https://127.0.0.1/api",
            "https://[::1]/api",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.1/api",
            "https://172.16.0.1/api",
            "https://192.168.1.1/api",
            "https://100.100.100.200/latest",
            "https://0.0.0.0/api",
            "https://[fe80::1]/api",
            "https://[fd00:ec2::254]/api",
            "https://[::ffff:169.254.169.254]/api",
            "https://metadata.google.internal/computeMetadata",
            "https://user:pass@app.daytona.io/api",
            "ftp://app.daytona.io/api",
        ] {
            assert!(validate_url(bad, "api", false).is_err(), "must reject {bad}");
        }
        assert!(validate_url("http://localhost:8080", "api", true).is_ok());
        assert!(validate_url("http://127.0.0.1:8080", "api", true).is_ok());
        assert!(validate_url("http://[::1]:8080", "api", true).is_ok());
        assert!(validate_url("http://169.254.169.254", "api", true).is_err());
        assert!(validate_url("http://10.0.0.1", "api", true).is_err());
        assert!(validate_url("http://app.daytona.io/api", "api", true).is_err());
    }

    #[test]
    fn constrains_toolbox_proxy_domain() {
        let cloud = Url::parse("https://app.daytona.io/api").unwrap();
        assert!(same_domain(
            &cloud,
            &Url::parse("https://proxy.app.daytona.io/toolbox").unwrap()
        ));
        assert!(same_domain(
            &cloud,
            &Url::parse("https://proxy.app-eu.daytona.io/toolbox").unwrap()
        ));
        assert!(!same_domain(
            &cloud,
            &Url::parse("http://proxy.app.daytona.io/toolbox").unwrap()
        ));
        assert!(!same_domain(
            &cloud,
            &Url::parse("https://evil.example/toolbox").unwrap()
        ));
        assert!(!same_domain(
            &cloud,
            &Url::parse("https://daytona.io.evil.example/toolbox").unwrap()
        ));
        assert!(!same_domain(
            &cloud,
            &Url::parse("https://evil-daytona.io/toolbox").unwrap()
        ));

        let self_hosted = Url::parse("https://daytona.acme.example/api").unwrap();
        assert!(same_domain(
            &self_hosted,
            &Url::parse("https://daytona.acme.example/toolbox").unwrap()
        ));
        assert!(same_domain(
            &self_hosted,
            &Url::parse("https://proxy.daytona.acme.example/toolbox").unwrap()
        ));
        assert!(!same_domain(
            &self_hosted,
            &Url::parse("https://other.acme.example/toolbox").unwrap()
        ));
    }
}
