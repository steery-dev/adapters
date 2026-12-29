//! Shared network-boundary guards for Steery's remote-host adapters.
//!
//! Enforces HTTPS-only public endpoints by default (safe for `steery-hosts` cloud runner),
//! disables HTTP proxy SSRF by default (`.no_proxy()`), disables HTTP redirects, validates
//! DNS answers at dial time, and enforces the derived-URL rule: secondary targets returned
//! by an API (`toolbox_proxy_url`, `execd`, SSH targets) may reach private/loopback
//! addresses only when the member-configured API base URL itself is private/loopback under
//! explicit `STEERY_ALLOW_PRIVATE_NET=1`.

#[cfg(feature = "ssh")]
pub mod ssh;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
#[cfg(feature = "ws")]
use tokio::net::TcpStream;
use url::Url;

/// Host-environment opt-in allowing loopback and RFC1918/private/local endpoints on a
/// member's own computer. Never set on server-side `steery-hosts`.
pub const ALLOW_PRIVATE_ENV: &str = "STEERY_ALLOW_PRIVATE_NET";

/// Host-environment opt-in allowing `HTTP_PROXY`/`HTTPS_PROXY` instead of `.no_proxy()`.
pub const ALLOW_PROXY_ENV: &str = "STEERY_ALLOW_HTTP_PROXY";

/// Maximum HTTP response body buffered by remote-host adapters (2 MiB).
pub const HTTP_BODY_MAX: usize = 2 * 1024 * 1024;

/// Maximum WebSocket message and frame size accepted by remote-host adapters (4 MiB).
pub const WS_FRAME_MAX: usize = 4 * 1024 * 1024;

/// Maximum number of pagination pages fetched by a single `list` call.
pub const MAX_LIST_PAGES: usize = 100;

/// Failure while reading a bounded HTTP response body.
#[derive(Debug)]
pub enum BodyReadError {
    /// Declared `Content-Length` or streamed bytes exceeded `max_bytes`.
    TooLarge { max_bytes: usize },
    /// Transport failure while streaming the response body.
    Transport(reqwest::Error),
}

/// Reads an HTTP response body up to `max_bytes`, failing before buffering oversized replies
/// whether announced by `Content-Length` or streamed via chunked transfer encoding.
pub async fn read_bounded_body(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, BodyReadError> {
    if let Some(len) = response.content_length()
        && len > max_bytes as u64
    {
        return Err(BodyReadError::TooLarge { max_bytes });
    }
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(BodyReadError::Transport)? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(BodyReadError::TooLarge { max_bytes });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Hostnames that always target cloud metadata services and are blocked under every policy.
const METADATA_HOSTS: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
];

/// Network boundary policy read from the host process environment (never adapter settings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub allow_private: bool,
    pub allow_proxy: bool,
}

impl Policy {
    pub fn from_env() -> Self {
        Self {
            allow_private: env_enabled(ALLOW_PRIVATE_ENV),
            allow_proxy: env_enabled(ALLOW_PROXY_ENV),
        }
    }

    pub const fn strict() -> Self {
        Self {
            allow_private: false,
            allow_proxy: false,
        }
    }

    pub const fn private() -> Self {
        Self {
            allow_private: true,
            allow_proxy: false,
        }
    }
}

fn env_enabled(name: &str) -> bool {
    matches!(
        std::env::var(name).as_deref(),
        Ok("1" | "true" | "TRUE")
    )
}

/// Effective address scope for a single target check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetScope {
    /// Only globally routable public unicast addresses and encrypted schemes.
    PublicOnly,
    /// Loopback and private/local addresses are allowed (link-local and cloud metadata stay blocked).
    AllowPrivate,
}

/// Classification of an IP address for SSRF enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpKind {
    /// Globally routable public unicast IP.
    Public,
    /// Loopback, RFC1918, non-AWS ULA, or non-metadata CGNAT address.
    PrivateOrLoopback,
    /// Link-local, cloud metadata, unspecified, multicast, broadcast, documentation,
    /// SIIT, or unassigned/non-unicast address: always blocked.
    AlwaysBlocked,
}

/// Environment variables checked for configured HTTP(S) proxy hostnames when
/// `STEERY_ALLOW_HTTP_PROXY=1` is explicitly enabled.
const PROXY_ENV_VARS: &[&str] = &[
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// Guard bound to one configured API base URL, shared across HTTP, WebSocket, and SSH checks.
#[derive(Debug, Clone)]
pub struct Guard {
    policy: Policy,
    base_url: Url,
    base_host: String,
    base_is_private: Arc<AtomicBool>,
    proxy_hosts: Arc<Vec<String>>,
}

impl Guard {
    /// Validates a member-configured API base URL (`DAYTONA_API_URL`, `BOAT_API_URL`,
    /// `OPENSANDBOX_URL`, `STEERY_URL`) under `policy`.
    pub fn new(raw: &str, label: &str, policy: Policy) -> Result<Self, String> {
        let proxy_hosts = if policy.allow_proxy {
            configured_proxy_hosts()?
        } else {
            Vec::new()
        };
        Self::with_proxy_hosts(raw, label, policy, proxy_hosts)
    }

    fn with_proxy_hosts(
        raw: &str,
        label: &str,
        policy: Policy,
        proxy_hosts: Vec<String>,
    ) -> Result<Self, String> {
        for host in &proxy_hosts {
            validate_proxy_host(host, "configured HTTP proxy")?;
        }
        let scope = if policy.allow_private {
            NetScope::AllowPrivate
        } else {
            NetScope::PublicOnly
        };
        let (mut base_url, is_private) = validate_http_url(raw, label, scope, true)?;
        base_url.set_query(None);
        base_url.set_fragment(None);
        let base_host = normalized_host(&base_url).ok_or_else(|| format!("{label} has no host"))?;
        Ok(Self {
            policy,
            base_url,
            base_host,
            base_is_private: Arc::new(AtomicBool::new(is_private)),
            proxy_hosts: Arc::new(proxy_hosts),
        })
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    pub fn base_host(&self) -> &str {
        &self.base_host
    }

    /// Scope for secondary addresses returned by the API (`toolbox_proxy_url`, `execd`, SSH).
    /// Private/loopback targets are permitted only when both `STEERY_ALLOW_PRIVATE_NET=1`
    /// is enabled AND the configured API base URL itself is private/loopback.
    pub fn derived_scope(&self) -> NetScope {
        if self.policy.allow_private && self.base_is_private.load(Ordering::Acquire) {
            NetScope::AllowPrivate
        } else {
            NetScope::PublicOnly
        }
    }

    /// Builds a `reqwest::ClientBuilder` with redirects disabled, safe DNS resolution, and
    /// proxy bypass disabled unless `STEERY_ALLOW_HTTP_PROXY=1` is explicitly set.
    pub fn client_builder(&self) -> reqwest::ClientBuilder {
        let builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(self.dns_resolver()));
        if self.policy.allow_proxy {
            builder
        } else {
            builder.no_proxy()
        }
    }

    fn dns_resolver(&self) -> SafeDnsResolver {
        SafeDnsResolver {
            policy: self.policy,
            base_host: self.base_host.clone(),
            base_is_private: Arc::clone(&self.base_is_private),
            proxy_hosts: Arc::clone(&self.proxy_hosts),
        }
    }

    /// Validates a secondary HTTP(S) URL returned by the API under the derived-URL rule and
    /// refuses any `https://` -> `http://` downgrade.
    pub fn validate_derived_url(&self, raw: &str, label: &str) -> Result<Url, String> {
        let scope = self.derived_scope();
        let (url, _) = validate_http_url(raw, label, scope, false)?;
        if self.base_url.scheme() == "https" && url.scheme() != "https" {
            return Err(format!("{label} must use https://"));
        }
        // The resolver's proxy exemption is keyed by hostname: only a proxy dial may use it.
        if scope == NetScope::PublicOnly
            && normalized_host(&url).is_some_and(|host| self.proxy_hosts.contains(&host))
        {
            return Err(format!("{label} targets the configured HTTP proxy"));
        }
        Ok(url)
    }

    /// Validates a WebSocket target URL and dials a validated TCP connection directly
    /// (preventing DNS rebinding on WebSocket upgrades).
    #[cfg(feature = "ws")]
    pub async fn connect_ws(&self, url: &Url, label: &str) -> io::Result<TcpStream> {
        let host = normalized_host(url)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("{label} has no host")))?;
        let is_base = host == self.base_host;
        let scope = if is_base {
            if self.policy.allow_private {
                NetScope::AllowPrivate
            } else {
                NetScope::PublicOnly
            }
        } else {
            self.derived_scope()
        };
        validate_ws_url(url, label, scope, self.base_url.scheme() == "https")
            .map_err(|why| io::Error::new(io::ErrorKind::PermissionDenied, why))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("{label} has no port")))?;
        let addrs = resolve_checked(&host, port, scope).await?;
        if is_base {
            update_base_private(&self.base_is_private, &addrs);
        }
        let mut last_err = None;
        for addr in addrs {
            match TcpStream::connect(addr).await {
                Ok(stream) => return Ok(stream),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err
            .unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no address")))
    }
}

fn update_base_private(flag: &AtomicBool, addrs: &[SocketAddr]) {
    let all_private = !addrs.is_empty()
        && addrs
            .iter()
            .all(|addr| classify_ip(addr.ip()) == IpKind::PrivateOrLoopback);
    flag.store(all_private, Ordering::Release);
}

fn configured_proxy_hosts() -> Result<Vec<String>, String> {
    let mut hosts = Vec::new();
    for var in PROXY_ENV_VARS {
        let Ok(raw) = std::env::var(var) else {
            continue;
        };
        if let Some(host) = parse_proxy_host(&raw, var)?
            && !hosts.contains(&host)
        {
            hosts.push(host);
        }
    }
    Ok(hosts)
}

fn parse_proxy_host(raw: &str, label: &str) -> Result<Option<String>, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let host = extract_proxy_host(raw)
        .ok_or_else(|| format!("{label} is not a valid proxy URL"))?;
    validate_proxy_host(&host, label)?;
    Ok(Some(host))
}

fn validate_proxy_host(host: &str, label: &str) -> Result<(), String> {
    if let Some(ip) = parse_host_ip(host) {
        if classify_ip(ip) == IpKind::AlwaysBlocked {
            return Err(format!("{label} targets a disallowed IP address"));
        }
        return Ok(());
    }
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if METADATA_HOSTS.contains(&lower.as_str()) {
        return Err(format!("{label} targets a blocked metadata host"));
    }
    Ok(())
}

fn extract_proxy_host(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let parsed = if raw.contains("://") {
        Url::parse(raw).ok()?
    } else {
        Url::parse(&format!("http://{raw}")).ok()?
    };
    normalized_host(&parsed)
}

struct SafeDnsResolver {
    policy: Policy,
    base_host: String,
    base_is_private: Arc<AtomicBool>,
    proxy_hosts: Arc<Vec<String>>,
}

impl Resolve for SafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().trim_end_matches('.').to_ascii_lowercase();
        let is_base = host == self.base_host;
        let is_configured_proxy =
            self.policy.allow_proxy && self.proxy_hosts.iter().any(|p| p == &host);
        let scope = if is_base {
            if self.policy.allow_private {
                NetScope::AllowPrivate
            } else {
                NetScope::PublicOnly
            }
        } else if is_configured_proxy
            || (self.policy.allow_private && self.base_is_private.load(Ordering::Acquire))
        {
            NetScope::AllowPrivate
        } else {
            NetScope::PublicOnly
        };
        let base_is_private = Arc::clone(&self.base_is_private);
        Box::pin(async move {
            let resolved = resolve_checked(&host, 0, scope).await?;
            if is_base {
                update_base_private(&base_is_private, &resolved);
            }
            let addrs: Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

/// Resolves `host:port` (or checks an IP literal directly) and enforces `scope` on every
/// returned address. Fails closed on empty results or any disallowed IP.
pub async fn resolve_checked(host: &str, port: u16, scope: NetScope) -> io::Result<Vec<SocketAddr>> {
    if let Some(ip) = parse_host_ip(host) {
        if !is_allowed_ip(ip, scope) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                disallowed_ip_error("target", ip, scope),
            ));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    check_hostname_policy(&lower, "target", scope, false)
        .map_err(|why| io::Error::new(io::ErrorKind::PermissionDenied, why))?;
    let lookup = lower.clone();
    let resolved: Vec<SocketAddr> = tokio::task::spawn_blocking(move || {
        (lookup.as_str(), port)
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
    if let Some(bad) = resolved.iter().find(|addr| !is_allowed_ip(addr.ip(), scope)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            disallowed_ip_error("target", bad.ip(), scope),
        ));
    }
    Ok(resolved)
}

fn validate_http_url(
    raw: &str,
    label: &str,
    scope: NetScope,
    is_base: bool,
) -> Result<(Url, bool), String> {
    let url = Url::parse(raw).map_err(|_| format!("{label} is not a URL"))?;
    let is_private = validate_url_host(&url, label, scope, is_base)?;
    match url.scheme() {
        "https" => {}
        "http" if scope == NetScope::AllowPrivate && is_private => {}
        "http" => {
            return Err(if is_base && scope == NetScope::PublicOnly {
                format!(
                    "{label} must use https:// (set {ALLOW_PRIVATE_ENV}=1 on a member computer for local/private http://)"
                )
            } else {
                format!("{label} must use https://")
            });
        }
        _ => return Err(format!("{label} must use https://")),
    }
    Ok((url, is_private))
}

#[cfg(feature = "ws")]
fn validate_ws_url(
    url: &Url,
    label: &str,
    scope: NetScope,
    base_is_https: bool,
) -> Result<(), String> {
    let is_private = validate_url_host(url, label, scope, false)?;
    match url.scheme() {
        "wss" => Ok(()),
        "ws" if !base_is_https && scope == NetScope::AllowPrivate && is_private => Ok(()),
        _ => Err(format!("{label} must use wss://")),
    }
}

fn validate_url_host(
    url: &Url,
    label: &str,
    scope: NetScope,
    is_base: bool,
) -> Result<bool, String> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("{label} must not contain credentials"));
    }
    let host = url
        .host_str()
        .filter(|host| !host.is_empty())
        .ok_or_else(|| format!("{label} has no host"))?;
    if let Some(ip) = parse_host_ip(host) {
        if !is_allowed_ip(ip, scope) {
            return Err(disallowed_ip_error(label, ip, scope));
        }
        return Ok(classify_ip(ip) == IpKind::PrivateOrLoopback);
    }
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    check_hostname_policy(&lower, label, scope, is_base)
}

/// Checks hostname syntax and SSRF policy; returns `true` when the hostname is syntactically
/// local/private (`localhost`, `*.localhost`, `*.local`, `*.internal`, `*.home.arpa`, or bare
/// single-label host).
pub(crate) fn check_hostname_policy(
    lower: &str,
    label: &str,
    scope: NetScope,
    is_base: bool,
) -> Result<bool, String> {
    if lower.is_empty() || lower.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!("{label} has an invalid host"));
    }
    if METADATA_HOSTS.contains(&lower) {
        return Err(format!("{label} targets a blocked metadata host"));
    }
    let is_private = lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
        || !lower.contains('.');
    if is_private && scope == NetScope::PublicOnly {
        return Err(if is_base {
            format!(
                "{label} targets a local or private host (set {ALLOW_PRIVATE_ENV}=1 on a member computer to allow local/private endpoints)"
            )
        } else {
            format!("{label} targets a disallowed local or private host")
        });
    }
    Ok(is_private)
}

fn disallowed_ip_error(label: &str, ip: IpAddr, scope: NetScope) -> String {
    if classify_ip(ip) == IpKind::PrivateOrLoopback && scope == NetScope::PublicOnly {
        format!(
            "{label} targets a private or loopback IP address (set {ALLOW_PRIVATE_ENV}=1 on a member computer to allow local/private endpoints)"
        )
    } else {
        format!("{label} targets a disallowed IP address")
    }
}

pub fn normalized_host(url: &Url) -> Option<String> {
    let host = url.host_str().filter(|h| !h.is_empty())?;
    if let Some(ip) = parse_host_ip(host) {
        return Some(ip.to_string());
    }
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

pub fn parse_host_ip(host: &str) -> Option<IpAddr> {
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
    } else {
        host.parse::<IpAddr>().ok()
    }
}

pub fn is_allowed_ip(ip: IpAddr, scope: NetScope) -> bool {
    match classify_ip(ip) {
        IpKind::Public => true,
        IpKind::PrivateOrLoopback => scope == NetScope::AllowPrivate,
        IpKind::AlwaysBlocked => false,
    }
}

pub fn classify_ip(ip: IpAddr) -> IpKind {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> IpKind {
    let o = ip.octets();
    let is_this_network = o[0] == 0;
    let is_azure_imds = ip == Ipv4Addr::new(168, 63, 129, 16);
    let is_alibaba_imds = ip == Ipv4Addr::new(100, 100, 100, 200);
    let is_ietf_protocol = o[0] == 192 && o[1] == 0 && o[2] == 0;
    let is_benchmark = o[0] == 198 && (o[1] & 0xfe) == 18;
    let is_reserved = o[0] >= 240;
    if is_this_network
        || ip.is_link_local()
        || is_azure_imds
        || is_alibaba_imds
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || is_ietf_protocol
        || is_benchmark
        || is_reserved
    {
        return IpKind::AlwaysBlocked;
    }
    let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
    if ip.is_loopback() || ip.is_private() || is_cgnat {
        return IpKind::PrivateOrLoopback;
    }
    IpKind::Public
}

fn classify_v6(ip: Ipv6Addr) -> IpKind {
    if ip.is_loopback() {
        return IpKind::PrivateOrLoopback;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_v4(v4);
    }
    let s = ip.segments();
    // NAT64 well-known prefix (64:ff9b::/96): classify the embedded IPv4 address so
    // IPv6-only networks reaching public IPv4 destinations continue working.
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0; 4] {
        let embedded = Ipv4Addr::new(
            (s[6] >> 8) as u8,
            s[6] as u8,
            (s[7] >> 8) as u8,
            s[7] as u8,
        );
        return classify_v4(embedded);
    }
    // Unique local addresses (fc00::/7), keeping AWS EC2 IPv6 IMDS (fd00:ec2::/32) always blocked.
    if (s[0] & 0xfe00) == 0xfc00 {
        if s[0] == 0xfd00 && s[1] == 0x0ec2 {
            return IpKind::AlwaysBlocked;
        }
        return IpKind::PrivateOrLoopback;
    }
    // Allowlist global unicast (2000::/3) only; everything outside (including ::, ::/96,
    // ::ffff:0:0:0/96 RFC 2765 SIIT, 0100::/64, 4000::/3, 5f00::/16, fe80::/10, ff00::/8)
    // is unconditionally blocked.
    if (s[0] & 0xe000) != 0x2000 {
        return IpKind::AlwaysBlocked;
    }
    // Subtract IANA special-purpose blocks inside 2000::/3:
    // - 2001:0000::/23 (Teredo, IETF protocol assignments, benchmarking, ORCHID/ORCHIDv2)
    // - 2001:0db8::/32 (RFC 3849 documentation)
    // - 3fff::/20 (RFC 9637 documentation)
    let is_ietf_2001 = s[0] == 0x2001 && s[1] <= 0x01ff;
    let is_doc_2001 = s[0] == 0x2001 && s[1] == 0x0db8;
    let is_doc_3fff = s[0] == 0x3fff && (s[1] & 0xf000) == 0;
    if is_ietf_2001 || is_doc_2001 || is_doc_3fff {
        return IpKind::AlwaysBlocked;
    }
    // 6to4 (2002::/16): classify the embedded IPv4 address.
    if s[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (s[1] >> 8) as u8,
            s[1] as u8,
            (s[2] >> 8) as u8,
            s[2] as u8,
        );
        return classify_v4(embedded);
    }
    IpKind::Public
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_ipv4_and_ipv6_ranges_accurately() {
        for public in [
            "1.1.1.1",
            "51.254.44.205",
            "2606:4700:4700::1111",
            "64:ff9b::1.1.1.1",
            "::ffff:1.1.1.1",
        ] {
            let ip: IpAddr = public.parse().unwrap();
            assert_eq!(classify_ip(ip), IpKind::Public, "{public}");
            assert!(is_allowed_ip(ip, NetScope::PublicOnly), "{public}");
        }
        for private in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.10",
            "100.64.0.1",
            "::1",
            "fd12:3456::1",
            "64:ff9b::10.0.0.1",
            "::ffff:127.0.0.1",
        ] {
            let ip: IpAddr = private.parse().unwrap();
            assert_eq!(classify_ip(ip), IpKind::PrivateOrLoopback, "{private}");
            assert!(!is_allowed_ip(ip, NetScope::PublicOnly), "{private}");
            assert!(is_allowed_ip(ip, NetScope::AllowPrivate), "{private}");
        }
        for always_blocked in [
            "0.0.0.0",
            "0.1.2.3",
            "169.254.169.254",
            "168.63.129.16",
            "100.100.100.200",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:0:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1.1.1.1",
            "2001:db8::24",
            "3fff::1",
            "5f00::1",
            "4000::1",
            "2001::1",
            "2002:a9fe:a9fe::1",
        ] {
            let ip: IpAddr = always_blocked.parse().unwrap();
            assert_eq!(classify_ip(ip), IpKind::AlwaysBlocked, "{always_blocked}");
            assert!(!is_allowed_ip(ip, NetScope::PublicOnly), "{always_blocked}");
            assert!(!is_allowed_ip(ip, NetScope::AllowPrivate), "{always_blocked}");
        }
    }

    #[test]
    fn enforces_derived_url_rule_and_private_opt_in() {
        let strict_err = Guard::new("http://localhost:8080", "OPENSANDBOX_URL", Policy::strict())
            .unwrap_err();
        assert!(strict_err.contains(ALLOW_PRIVATE_ENV), "{strict_err}");

        // On a member machine with STEERY_ALLOW_PRIVATE_NET=1, local/private bases work,
        // including compose proxies like http://proxy.localhost:4000 and .local/.internal.
        for local_base in [
            "http://localhost:8080",
            "http://127.0.0.1:8080",
            "http://proxy.localhost:4000",
            "http://10.0.0.5:8080",
            "http://sandbox.local:8080",
            "https://daytona.internal/api",
        ] {
            let guard = Guard::new(local_base, "URL", Policy::private()).unwrap();
            assert_eq!(guard.derived_scope(), NetScope::AllowPrivate, "{local_base}");
        }

        // Metadata and public cleartext stay blocked even under Policy::private().
        for bad in [
            "http://app.daytona.io/api",
            "http://169.254.169.254/latest",
            "https://168.63.129.16/metadata",
            "https://metadata.google.internal/computeMetadata",
            "https://user:pass@app.daytona.io/api",
        ] {
            assert!(Guard::new(bad, "URL", Policy::private()).is_err(), "{bad}");
        }

        // Derived-URL rule: a public API base NEVER allows derived URLs to pivot to
        // loopback or RFC1918 even when STEERY_ALLOW_PRIVATE_NET=1 is set on a member Mac.
        let cloud = Guard::new("https://app.daytona.io/api", "DAYTONA_API_URL", Policy::private())
            .unwrap();
        assert_eq!(cloud.derived_scope(), NetScope::PublicOnly);
        for pivot in [
            "http://127.0.0.1:8080",
            "https://127.0.0.1:8080",
            "https://localhost:8080",
            "https://10.0.0.1/toolbox",
            "https://192.168.1.1/toolbox",
            "https://169.254.169.254/latest",
            "http://proxy.app.daytona.io/toolbox",
        ] {
            assert!(
                cloud.validate_derived_url(pivot, "derived").is_err(),
                "cloud API must not pivot to {pivot}"
            );
        }
        assert!(
            cloud
                .validate_derived_url("https://proxy.app.daytona.io/toolbox", "derived")
                .is_ok()
        );
    }

    #[test]
    fn base_is_private_requires_all_private_and_does_not_latch() {
        let flag = AtomicBool::new(false);
        let public = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let rfc1918 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 443);

        // Dual public + loopback record must NOT mark the base private.
        update_base_private(&flag, &[public, loopback]);
        assert!(!flag.load(Ordering::Acquire));

        // Purely private resolution marks the base private.
        update_base_private(&flag, &[loopback, rfc1918]);
        assert!(flag.load(Ordering::Acquire));

        // Subsequent public resolution clears the flag (no one-way latch).
        update_base_private(&flag, &[public]);
        assert!(!flag.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn allow_proxy_permits_configured_proxy_hostname_without_opening_other_private_hosts() {
        assert_eq!(
            extract_proxy_host("http://proxy.corp.local:3128").as_deref(),
            Some("proxy.corp.local")
        );
        assert_eq!(
            extract_proxy_host("localhost:8888").as_deref(),
            Some("localhost")
        );

        let policy = Policy {
            allow_private: false,
            allow_proxy: true,
        };
        let with_proxy = Guard::with_proxy_hosts(
            "https://app.daytona.io/api",
            "DAYTONA_API_URL",
            policy,
            vec!["localhost".to_owned()],
        )
        .unwrap();
        let resolver = with_proxy.dns_resolver();
        let localhost_name: Name = "localhost".parse().unwrap();
        let addrs: Vec<SocketAddr> = resolver.resolve(localhost_name).await.unwrap().collect();
        assert!(!addrs.is_empty());
        // Resolving a configured proxy must not unlock derived private URLs.
        assert_eq!(with_proxy.derived_scope(), NetScope::PublicOnly);

        // Without localhost in proxy_hosts, resolving localhost stays blocked.
        let without_proxy = Guard::with_proxy_hosts(
            "https://app.daytona.io/api",
            "DAYTONA_API_URL",
            policy,
            vec!["other-proxy.local".to_owned()],
        )
        .unwrap();
        let localhost_name: Name = "localhost".parse().unwrap();
        assert!(without_proxy.dns_resolver().resolve(localhost_name).await.is_err());
    }

    #[test]
    fn derived_url_rejects_configured_proxy_hostname_under_public_scope() {
        for allow_private in [false, true] {
            let policy = Policy {
                allow_private,
                allow_proxy: true,
            };
            let guard = Guard::with_proxy_hosts(
                "https://api.example.com/api",
                "URL",
                policy,
                vec!["localtest.me".to_owned()],
            )
            .unwrap();
            assert_eq!(guard.derived_scope(), NetScope::PublicOnly);
            let err = guard
                .validate_derived_url("https://localtest.me:8443/x", "execd endpoint")
                .unwrap_err();
            assert!(err.contains("configured HTTP proxy"), "{err}");
            assert!(
                guard
                    .validate_derived_url("https://localtest.me./x", "execd endpoint")
                    .is_err()
            );
            assert!(
                guard
                    .validate_derived_url("https://other.example.com/x", "execd endpoint")
                    .is_ok()
            );
        }
    }

    #[test]
    fn configured_proxy_rejects_always_blocked_ips_and_metadata_hosts() {
        assert_eq!(parse_proxy_host("", "HTTPS_PROXY").unwrap(), None);
        assert_eq!(
            parse_proxy_host("http://127.0.0.1:8888", "HTTPS_PROXY")
                .unwrap()
                .as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            parse_proxy_host("socks5h://proxy.corp.local:1080", "ALL_PROXY")
                .unwrap()
                .as_deref(),
            Some("proxy.corp.local")
        );
        for bad in [
            "http://169.254.169.254:80",
            "169.254.169.254:80",
            "http://168.63.129.16:80",
            "http://0.0.0.0:8080",
            "http://[fd00:ec2::254]:80",
            "http://[::ffff:169.254.169.254]:80",
            "http://[fe80::1]:80",
            "http://metadata.google.internal:80",
        ] {
            assert!(
                parse_proxy_host(bad, "HTTPS_PROXY").is_err(),
                "must reject proxy {bad}"
            );
        }
        let policy = Policy {
            allow_private: false,
            allow_proxy: true,
        };
        assert!(
            Guard::with_proxy_hosts(
                "https://api.example.com/api",
                "URL",
                policy,
                vec!["169.254.169.254".to_owned()],
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn read_bounded_body_enforces_limit_for_content_length_and_chunked() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        async fn serve_raw(raw_response: Vec<u8>) -> String {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut req = [0u8; 1024];
                    let _ = sock.read(&mut req).await;
                    let _ = sock.write_all(&raw_response).await;
                }
            });
            url
        }

        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // Exact limit succeeds.
        let exact_url = serve_raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd".to_vec(),
        )
        .await;
        let resp = client.get(&exact_url).send().await.unwrap();
        assert_eq!(read_bounded_body(resp, 4).await.unwrap(), b"abcd");

        // Declared Content-Length above limit is rejected before buffering.
        let cl_url = serve_raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nabcde".to_vec(),
        )
        .await;
        let resp = client.get(&cl_url).send().await.unwrap();
        assert!(matches!(
            read_bounded_body(resp, 4).await,
            Err(BodyReadError::TooLarge { max_bytes: 4 })
        ));

        // Chunked response without Content-Length exceeding limit is rejected while streaming.
        let chunked_url = serve_raw(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
                .to_vec(),
        )
        .await;
        let resp = client.get(&chunked_url).send().await.unwrap();
        assert!(matches!(
            read_bounded_body(resp, 4).await,
            Err(BodyReadError::TooLarge { max_bytes: 4 })
        ));
    }
}
