//! Daytona's published REST API, as far as this adapter calls it: the control plane
//! (`openapi.json`: hosts, their lifecycle, SSH access) and each host's toolbox
//! (`toolbox-openapi.json`: its files), reached through the toolbox proxy Daytona names.
//!
//! A host is what Daytona's API serves under `/sandbox`; that path is Daytona's word and is
//! sent as it is. Every item here is named by Steery's words: [`Host`] is one as Daytona
//! answers it.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use reqwest::{Method, RequestBuilder, Response, StatusCode, multipart};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use steery_adapter_netguard::{
    BodyReadError, Guard, HTTP_BODY_MAX, MAX_LIST_PAGES, NetScope, Policy, normalized_host,
    parse_host_ip, read_bounded_body, ssh,
};
use tokio::time::Instant;

/// Optional member-configured extra host (or `host:port`) allowed for Daytona toolbox
/// proxies and SSH gateways (`DAYTONA_ALLOWED_PROXY_DOMAINS`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedProxy {
    pub host: String,
    pub port: Option<u16>,
}

/// Parses `DAYTONA_ALLOWED_PROXY_DOMAINS`: comma- or whitespace-separated `host` or
/// `host:port` (or `[ipv6]:port`) entries.
pub fn parse_allowed_proxies(raw: Option<&str>) -> Result<Vec<AllowedProxy>, String> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for entry in raw
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|entry| !entry.is_empty())
    {
        if entry.contains("://") || entry.contains(['/', '?', '#', '@', '*']) {
            return Err(format!(
                "DAYTONA_ALLOWED_PROXY_DOMAINS entry {entry:?} must be host or host:port without scheme, path, or wildcard"
            ));
        }
        let (host, port) = if let Some(rest) = entry.strip_prefix('[') {
            let (ipv6, tail) = rest.split_once(']').ok_or_else(|| {
                format!("DAYTONA_ALLOWED_PROXY_DOMAINS entry {entry:?} has unclosed '['")
            })?;
            let port = match tail {
                "" => None,
                t => {
                    let p: u16 = t
                        .strip_prefix(':')
                        .and_then(|p| p.parse().ok())
                        .filter(|&p| p > 0)
                        .ok_or_else(|| {
                            format!("DAYTONA_ALLOWED_PROXY_DOMAINS entry {entry:?} has invalid port")
                        })?;
                    Some(p)
                }
            };
            (ipv6, port)
        } else if let Some((h, p)) = entry.rsplit_once(':') {
            if h.contains(':') {
                // Bare IPv6 address without port.
                (entry, None)
            } else {
                let port: u16 = p.parse().ok().filter(|&port| port > 0).ok_or_else(|| {
                    format!("DAYTONA_ALLOWED_PROXY_DOMAINS entry {entry:?} has invalid port")
                })?;
                (h, Some(port))
            }
        } else {
            (entry, None)
        };
        ssh::validate_host(host).map_err(|_| {
            format!("DAYTONA_ALLOWED_PROXY_DOMAINS entry {entry:?} has an invalid host")
        })?;
        let host = if let Some(ip) = parse_host_ip(host) {
            ip.to_string()
        } else {
            host.trim_end_matches('.').to_ascii_lowercase()
        };
        out.push(AllowedProxy { host, port });
    }
    Ok(out)
}

/// Whether `host` is a strict Daytona Cloud service subdomain under `.daytona.io`
/// (`<prefix>.daytona.io`, `<prefix>.<region>.daytona.io`, or `<prefix>-<region>.<app>.daytona.io`),
/// excluding arbitrary user sandbox subdomains such as `8080-sb.proxy.app.daytona.io`.
fn is_daytona_cloud_service_host(host: &str, prefix: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    if !(3..=4).contains(&labels.len()) {
        return false;
    }
    if labels[labels.len() - 2] != "daytona" || labels[labels.len() - 1] != "io" {
        return false;
    }
    let first = labels[0];
    first == prefix
        || first
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('-') && rest.len() > 1)
}

/// Daytona's own API, where the person names none.
pub const DEFAULT_API: &str = "https://app.daytona.io/api";

/// Most hosts one page of `GET /sandbox` holds.
const PAGE: u32 = 200;

/// How a call to Daytona failed.
#[derive(Debug)]
pub enum Fault {
    /// Daytona has no such host or file (HTTP 404).
    NotFound(String),
    /// Daytona refused the API key (HTTP 401, 403), and what it said: a key that does not
    /// heal by waiting, given again by the person.
    KeyRefused { status: u16, said: String },
    /// Daytona is down: not reached, a gateway that answers for it (HTTP 502, 503, 504),
    /// or a request that got no answer in its time.
    Offline(String),
    /// Daytona answered, and the host did not reach the state asked for in time.
    TimedOut(String),
    /// Daytona already has what was to be made: a host by that name (HTTP 409).
    Conflict(String),
    /// Anything else Daytona answered, or a host that ended in a state it was not asked for.
    Failed(String),
    /// Daytona holds the host in an error state (`error`, `build_failed`), and what it said
    /// of why. A host that Daytona cannot recover stays in it.
    Errored(String),
}

/// A host as Daytona answers it, as far as the adapter reads it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Host {
    pub id: String,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub labels: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub error_reason: Option<String>,
    /// Whether Daytona can recover the host from its error state, as `GET /sandbox/{id}`
    /// says (`recoverable`): absent where Daytona says nothing, which is not recoverable.
    #[serde(default)]
    pub recoverable: Option<bool>,
    #[serde(default)]
    pub toolbox_proxy_url: Option<String>,
}

impl Host {
    /// Its state, `unknown` where Daytona names none.
    pub fn state(&self) -> &str {
        self.state.as_deref().unwrap_or("unknown")
    }

    /// Why Daytona holds it in an error state, in Daytona's own words.
    pub fn reason(&self) -> &str {
        self.error_reason.as_deref().unwrap_or("no reason given")
    }

    /// Whether Daytona says that it can recover the host from its error state.
    pub fn recoverable(&self) -> bool {
        self.recoverable == Some(true)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    items: Vec<Host>,
    #[serde(default)]
    next_cursor: Option<String>,
}

/// What a host is made from, as `POST /sandbox` takes it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Create<'a> {
    pub name: &'a str,
    pub labels: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_info: Option<BuildInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<&'a str>,
    /// Disk in GiB. Daytona refuses resources with a snapshot (HTTP 400 "Cannot specify
    /// Sandbox resources when using a snapshot"), so it is set with `build_info` only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk: Option<u32>,
    #[serde(skip_serializing_if = "Env::is_empty")]
    pub env: &'a Env,
}

/// The environment every host is made with, as the person's `DAYTONA_ENV` names it. Its
/// values may be secrets: `Debug` shows the names only.
#[derive(Default, Serialize)]
#[serde(transparent)]
pub struct Env(pub BTreeMap<String, String>);

impl Env {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for Env {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

/// An image to build a host from: Daytona builds it from a Dockerfile.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildInfo {
    pub dockerfile_content: String,
}

impl BuildInfo {
    /// The image `reference` as it is.
    pub fn image(reference: &str) -> Self {
        Self {
            dockerfile_content: format!("FROM {reference}\n"),
        }
    }
}

/// SSH access to a host, as `POST /sandbox/{id}/ssh-access` answers it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshAccess {
    pub token: String,
    #[serde(default)]
    pub ssh_command: Option<String>,
}

#[derive(Deserialize)]
struct FileInfo {
    size: u64,
}

/// A port's preview, as `GET /sandbox/{id}/ports/{port}/preview-url` answers it. Its
/// `token` is unread: a public host's URL needs none.
#[derive(Deserialize)]
struct Preview {
    url: String,
}

/// A time by which a method answers.
#[derive(Clone, Copy)]
pub struct Deadline {
    at: Instant,
    seconds: u64,
}

impl Deadline {
    pub fn after(seconds: u64) -> Self {
        Self {
            at: Instant::now() + Duration::from_secs(seconds),
            seconds,
        }
    }

    pub fn seconds(&self) -> u64 {
        self.seconds
    }

    /// The time left, or none.
    pub fn left(&self) -> Option<Duration> {
        self.at
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
    }

    fn within(&self) -> Result<Duration, Fault> {
        self.left()
            .ok_or_else(|| Fault::TimedOut(format!("no answer within {} s", self.seconds)))
    }
}

/// A client of one Daytona organization, by its API key.
pub struct Daytona {
    http: reqwest::Client,
    api: String,
    guard: Guard,
    allowed_proxies: Vec<AllowedProxy>,
    key: String,
    target: Option<String>,
    env: Env,
    disk: u32,
}

impl Daytona {
    pub fn new(
        key: String,
        api: Option<&str>,
        target: Option<String>,
        env: Env,
        disk: u32,
        allowed_proxies: Vec<AllowedProxy>,
    ) -> Result<Self, String> {
        Self::with_policy(
            key,
            api,
            target,
            env,
            disk,
            allowed_proxies,
            Policy::from_env(),
        )
    }

    pub(crate) fn with_policy(
        key: String,
        api: Option<&str>,
        target: Option<String>,
        env: Env,
        disk: u32,
        allowed_proxies: Vec<AllowedProxy>,
        policy: Policy,
    ) -> Result<Self, String> {
        let raw = api.unwrap_or(DEFAULT_API).trim();
        let guard = Guard::new(raw, "DAYTONA_API_URL", policy)?;
        let api = guard.base_url().as_str().trim_end_matches('/').to_owned();
        let http = guard
            .client_builder()
            .user_agent(concat!(
                "steery-adapter-daytona/",
                env!("CARGO_PKG_VERSION")
            ))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            http,
            api,
            guard,
            allowed_proxies,
            key,
            target,
            env,
            disk,
        })
    }

    /// Whether this client targets Daytona Cloud (`*.daytona.io`).
    pub fn is_daytona_cloud(&self) -> bool {
        self.guard.base_host().ends_with(".daytona.io")
    }

    /// Network scope for secondary URLs and SSH targets returned by Daytona.
    pub fn derived_scope(&self) -> NetScope {
        self.guard.derived_scope()
    }

    /// Validates an SSH gateway host and port returned by Daytona against the derived-URL
    /// scope and the same strict domain policy used for `toolbox_proxy_url`.
    pub fn validate_ssh_gateway(&self, host: &str, port: u16) -> Result<(), String> {
        ssh::validate_target_host(host, self.derived_scope())?;
        let lower = if let Some(ip) = parse_host_ip(host) {
            ip.to_string()
        } else {
            host.trim_end_matches('.').to_ascii_lowercase()
        };
        let api_host = self.guard.base_host();
        let allowed = lower == api_host
            || (parse_host_ip(api_host).is_none() && lower == format!("ssh.{api_host}"))
            || (self.is_daytona_cloud() && is_daytona_cloud_service_host(&lower, "ssh"))
            || self
                .allowed_proxies
                .iter()
                .any(|entry| entry.host == lower && entry.port.is_none_or(|p| p == port));
        if !allowed {
            return Err(format!(
                "Daytona SSH gateway {host:?} (port {port}) is outside DAYTONA_API_URL's domain (add it to DAYTONA_ALLOWED_PROXY_DOMAINS if this is an expected regional gateway)"
            ));
        }
        Ok(())
    }

    /// Validates the SSH gateway domain/port/scope and verifies its DNS-resolved IPs before
    /// `ssh`, returning the verified IP to dial directly without DNS-rebinding TOCTOU.
    pub async fn verify_ssh_gateway(&self, host: &str, port: u16) -> Result<IpAddr, String> {
        self.validate_ssh_gateway(host, port)?;
        ssh::verify_target_host(host, port, self.derived_scope()).await
    }

    /// The API key, to keep out of every line.
    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn target(&self) -> Option<&str> {
        self.target.as_deref()
    }

    pub fn env(&self) -> &Env {
        &self.env
    }

    /// The disk in GiB of each host made from an image.
    pub fn disk(&self) -> u32 {
        self.disk
    }

    fn request(&self, method: Method, url: &str, within: Duration) -> RequestBuilder {
        self.http
            .request(method, url)
            .bearer_auth(&self.key)
            .timeout(within)
    }

    fn control(
        &self,
        method: Method,
        path: &str,
        deadline: Deadline,
    ) -> Result<RequestBuilder, Fault> {
        Ok(self.request(method, &format!("{}{path}", self.api), deadline.within()?))
    }

    /// Every host carrying all of `labels`, page by page. Daytona's listing is an index
    /// that may lag a change by a second or more.
    pub async fn list(
        &self,
        labels: &BTreeMap<String, String>,
        deadline: Deadline,
    ) -> Result<Vec<Host>, Fault> {
        let labels = serde_json::to_string(labels).map_err(|e| Fault::Failed(e.to_string()))?;
        let limit = PAGE.to_string();
        let mut found = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_LIST_PAGES {
            let mut query = vec![("labels", labels.clone()), ("limit", limit.clone())];
            if let Some(cursor) = cursor.take() {
                query.push(("cursor", cursor));
            }
            let page: Page = json(
                send(
                    self.control(Method::GET, "/sandbox", deadline)?
                        .query(&query),
                )
                .await?,
            )
            .await?;
            found.extend(page.items);
            match page.next_cursor.filter(|next| !next.is_empty()) {
                Some(next) => cursor = Some(next),
                None => return Ok(found),
            }
        }
        Err(Fault::Failed(format!(
            "list hosts exceeded {MAX_LIST_PAGES} page limit"
        )))
    }

    pub async fn get(&self, id: &str, deadline: Deadline) -> Result<Host, Fault> {
        json(send(self.control(Method::GET, &host_path(id, ""), deadline)?).await?).await
    }

    pub async fn create(&self, create: &Create<'_>, deadline: Deadline) -> Result<Host, Fault> {
        json(
            send(
                self.control(Method::POST, "/sandbox", deadline)?
                    .json(create),
            )
            .await?,
        )
        .await
    }

    /// `POST /sandbox/{id}/{action}`: `start`, `stop`, `archive`, `last-activity`,
    /// `public/true`.
    pub async fn act(&self, id: &str, action: &str, deadline: Deadline) -> Result<(), Fault> {
        send(self.control(Method::POST, &host_path(id, action), deadline)?)
            .await
            .map(drop)
    }

    pub async fn delete(&self, id: &str, deadline: Deadline) -> Result<(), Fault> {
        send(self.control(Method::DELETE, &host_path(id, ""), deadline)?)
            .await
            .map(drop)
    }

    /// `GET /sandbox/{id}/ports/{port}/preview-url`: the URL Daytona's proxy reaches `port`
    /// of host `id` by.
    pub async fn preview(&self, id: &str, port: u16, deadline: Deadline) -> Result<String, Fault> {
        let path = host_path(id, &format!("ports/{port}/preview-url"));
        let preview: Preview =
            json(send(self.control(Method::GET, &path, deadline)?).await?).await?;
        self.validate_preview_url(&preview.url)
    }

    /// Validates a Daytona preview URL under the derived-URL rule (blocking IMDS,
    /// private/loopback pivots, non-HTTP schemes, cleartext downgrades, embedded
    /// credentials, and query/fragment pollution).
    fn validate_preview_url(&self, raw: &str) -> Result<String, Fault> {
        let url = self
            .guard
            .validate_derived_url(raw.trim(), "Daytona preview URL")
            .map_err(Fault::Failed)?;
        if url.query().is_some() || url.fragment().is_some() {
            return Err(Fault::Failed(
                "Daytona preview URL must not contain query or fragment".into(),
            ));
        }
        Ok(url.as_str().trim_end_matches('/').to_owned())
    }

    pub async fn ssh_access(
        &self,
        id: &str,
        minutes: u32,
        deadline: Deadline,
    ) -> Result<SshAccess, Fault> {
        let request = self
            .control(Method::POST, &host_path(id, "ssh-access"), deadline)?
            .query(&[("expiresInMinutes", minutes)]);
        json(send(request).await?).await
    }

    /// Polls `id` until it is in one of `targets`, every `every`. A state in `fails` is
    /// [`Fault::Errored`], and `destroyed` where it is not a target fails; a host Daytona no
    /// longer has is `destroyed`. A failed reading is read again until the deadline, as
    /// Daytona's own clients do, but a refused key or a missing host is final.
    pub async fn wait(
        &self,
        id: &str,
        targets: &[&str],
        fails: &[&str],
        what: &str,
        every: Duration,
        deadline: Deadline,
    ) -> Result<String, Fault> {
        loop {
            let reading = match self.get(id, deadline).await {
                Ok(host) => Ok(host),
                Err(Fault::NotFound(_)) if targets.contains(&"destroyed") => {
                    return Ok("destroyed".into());
                }
                Err(fault @ (Fault::NotFound(_) | Fault::KeyRefused { .. })) => return Err(fault),
                Err(fault) => Err(fault),
            };
            let still = match reading {
                Ok(host) => {
                    let state = host.state();
                    if targets.contains(&state) {
                        return Ok(state.to_owned());
                    }
                    if fails.contains(&state) {
                        return Err(Fault::Errored(format!(
                            "host {id} failed to {what}: {state}: {}",
                            host.reason()
                        )));
                    }
                    if state == "destroyed" {
                        return Err(Fault::Failed(format!(
                            "host {id} failed to {what}: {state}: {}",
                            host.reason()
                        )));
                    }
                    state.to_owned()
                }
                // The last reading's own fault: Daytona down to the end is offline.
                Err(fault) if deadline.left().is_none() => return Err(fault),
                Err(fault) => {
                    eprintln!("daytona: reading host {id} again: {fault:?}");
                    "unread".to_owned()
                }
            };
            let Some(left) = deadline.left() else {
                return Err(Fault::TimedOut(format!(
                    "host {id} still {still} after {} s, not {what}",
                    deadline.seconds()
                )));
            };
            tokio::time::sleep(every.min(left)).await;
        }
    }

    /// The base of `host`'s toolbox API, constrained to `DAYTONA_API_URL`'s exact origin,
    /// strict Daytona Cloud regional proxy (`proxy.<region>.daytona.io:443`), or explicit
    /// `DAYTONA_ALLOWED_PROXY_DOMAINS` before any request carries the Bearer token.
    pub fn toolbox(&self, host: &Host) -> Result<String, Fault> {
        let proxy = host
            .toolbox_proxy_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .ok_or_else(|| Fault::Failed(format!("host {} has no toolbox URL", host.id)))?;
        let proxy_url = self
            .guard
            .validate_derived_url(proxy, "Daytona toolbox URL")
            .map_err(Fault::Failed)?;
        if proxy_url.query().is_some() || proxy_url.fragment().is_some() {
            return Err(Fault::Failed(
                "Daytona toolbox URL must not contain query or fragment".into(),
            ));
        }
        let api_url = self.guard.base_url();
        if proxy_url.scheme() != api_url.scheme() {
            return Err(Fault::Failed(
                "Daytona toolbox URL scheme does not match DAYTONA_API_URL".into(),
            ));
        }
        let proxy_host = normalized_host(&proxy_url)
            .ok_or_else(|| Fault::Failed("Daytona toolbox URL has no host".into()))?;
        let proxy_port = proxy_url.port_or_known_default();
        let api_port = api_url.port_or_known_default();
        let scheme_default_port = match proxy_url.scheme() {
            "https" => Some(443),
            "http" => Some(80),
            _ => None,
        };
        let exact_origin = proxy_host == self.guard.base_host() && proxy_port == api_port;
        let cloud_proxy = self.is_daytona_cloud()
            && proxy_port == Some(443)
            && is_daytona_cloud_service_host(&proxy_host, "proxy");
        let explicit_proxy = self.allowed_proxies.iter().any(|entry| {
            entry.host == proxy_host && entry.port.or(scheme_default_port) == proxy_port
        });
        if !(exact_origin || cloud_proxy || explicit_proxy) {
            return Err(Fault::Failed(format!(
                "Daytona toolbox URL {proxy_host} does not match DAYTONA_API_URL origin or Daytona proxy domain (configure DAYTONA_ALLOWED_PROXY_DOMAINS for a custom proxy)"
            )));
        }
        Ok(format!(
            "{}/{}",
            proxy_url.as_str().trim_end_matches('/'),
            segment(&host.id)
        ))
    }

    /// `POST /files/upload-v2`: `content` as the file `path`.
    pub async fn upload(
        &self,
        toolbox: &str,
        path: &str,
        content: Vec<u8>,
        within: Duration,
    ) -> Result<(), Fault> {
        let name = path.rsplit('/').next().unwrap_or(path).to_owned();
        let form =
            multipart::Form::new().part("file", multipart::Part::bytes(content).file_name(name));
        let request = self
            .request(Method::POST, &format!("{toolbox}/files/upload-v2"), within)
            .query(&[("path", path)])
            .multipart(form);
        send(request).await.map(drop)
    }

    /// `GET /files/info`: the size of the file `path`.
    pub async fn size(&self, toolbox: &str, path: &str, within: Duration) -> Result<u64, Fault> {
        let request = self
            .request(Method::GET, &format!("{toolbox}/files/info"), within)
            .query(&[("path", path)]);
        Ok(json::<FileInfo>(send(request).await?).await?.size)
    }

    /// `POST /files/permissions`: the file `path` given `mode`.
    pub async fn chmod(
        &self,
        toolbox: &str,
        path: &str,
        mode: u32,
        within: Duration,
    ) -> Result<(), Fault> {
        let request = self
            .request(
                Method::POST,
                &format!("{toolbox}/files/permissions"),
                within,
            )
            .query(&[("path", path), ("mode", &format!("{mode:o}"))]);
        send(request).await.map(drop)
    }

    /// `DELETE /files`: the file `path`.
    pub async fn remove(&self, toolbox: &str, path: &str, within: Duration) -> Result<(), Fault> {
        let request = self
            .request(Method::DELETE, &format!("{toolbox}/files"), within)
            .query(&[("path", path)]);
        send(request).await.map(drop)
    }
}

/// A path segment, percent-encoded.
fn segment(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

/// The control plane's path of host `id`, and of its `action` where one is named.
fn host_path(id: &str, action: &str) -> String {
    let id = segment(id);
    if action.is_empty() {
        format!("/sandbox/{id}")
    } else {
        format!("/sandbox/{id}/{action}")
    }
}

/// Sends `request`; an answer outside 2xx is a fault, with Daytona's own JSON message.
/// Non-JSON error bodies are stripped so internal or proxy payloads never leak.
async fn send(request: RequestBuilder) -> Result<Response, Fault> {
    let response = request.send().await.map_err(transport)?;
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let body = match read_bounded_body(response, HTTP_BODY_MAX).await {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(BodyReadError::TooLarge { max_bytes }) => {
            return Err(Fault::Failed(format!(
                "server response exceeded {max_bytes} byte limit (HTTP {})",
                status.as_u16()
            )));
        }
        Err(BodyReadError::Transport(_)) => String::new(),
    };
    let message = said(&body)
        .unwrap_or_else(|| status.canonical_reason().unwrap_or("error").to_owned());
    Err(fault(status, message))
}

/// The fault an answer outside 2xx is, `message` being what Daytona said.
fn fault(status: StatusCode, message: String) -> Fault {
    let line = format!("{message} (HTTP {})", status.as_u16());
    match status {
        StatusCode::NOT_FOUND => Fault::NotFound(line),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Fault::KeyRefused {
            status: status.as_u16(),
            said: message,
        },
        StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT => {
            Fault::Offline(line)
        }
        StatusCode::CONFLICT => Fault::Conflict(line),
        _ => Fault::Failed(line),
    }
}

/// The `message` of a Daytona error body: a string, or a list of them.
fn said(body: &str) -> Option<String> {
    match serde_json::from_str::<Value>(body).ok()?.get("message")? {
        Value::String(message) => Some(message.clone()),
        Value::Array(messages) => Some(
            messages
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("; "),
        ),
        _ => None,
    }
}

async fn json<T: DeserializeOwned>(response: Response) -> Result<T, Fault> {
    let body = read_bounded_body(response, HTTP_BODY_MAX)
        .await
        .map_err(|err| match err {
            BodyReadError::TooLarge { max_bytes } => {
                Fault::Failed(format!("server response exceeded {max_bytes} byte limit"))
            }
            BodyReadError::Transport(e) => transport(e),
        })?;
    serde_json::from_slice(&body)
        .map_err(|e| Fault::Failed(format!("an answer that does not read: {e}")))
}

/// A request that got no answer: Daytona not reached, or not answering in its time; both
/// are Daytona down (PROGRAMS.md §7).
fn transport(error: reqwest::Error) -> Fault {
    let line = chain(&error);
    if error.is_timeout() {
        Fault::Offline(format!("{line} (no answer in time)"))
    } else if error.is_connect() || error.is_request() {
        Fault::Offline(line)
    } else {
        Fault::Failed(line)
    }
}

/// An error with every cause under it, which reqwest keeps apart.
fn chain(error: &dyn std::error::Error) -> String {
    let mut line = error.to_string();
    let mut cause = error.source();
    while let Some(inner) = cause {
        line.push_str(": ");
        line.push_str(&inner.to_string());
        cause = inner.source();
    }
    line
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    /// A Daytona on localhost that answers every request with `status` and `body`, or,
    /// where `status` is none, takes every request and never answers. Its URL.
    pub async fn daytona_answering(status: Option<u16>, body: impl Into<String>) -> String {
        let body = body.into();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut request = Vec::new();
                let mut chunk = [0u8; 4096];
                while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => request.extend_from_slice(&chunk[..read]),
                    }
                }
                match status {
                    Some(status) => {
                        let answer = format!(
                            "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = socket.write_all(answer.as_bytes()).await;
                    }
                    None => held.push(socket),
                }
            }
        });
        url
    }

    /// A Daytona on localhost that answers its requests one after another with `answers`
    /// (status and body), the last again for any more, and keeps the request line of each
    /// (`POST /sandbox/h/recover`) in order. Its URL, and those lines.
    pub async fn daytona_scripted(
        answers: Vec<(u16, &'static str)>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept = seen.clone();
        tokio::spawn(async move {
            let mut next = 0;
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut request = Vec::new();
                let mut chunk = [0u8; 4096];
                while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => request.extend_from_slice(&chunk[..read]),
                    }
                }
                let line = String::from_utf8_lossy(&request)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .trim_end_matches(" HTTP/1.1")
                    .to_owned();
                kept.lock().unwrap().push(line);
                let (status, body) = answers[next.min(answers.len() - 1)];
                next += 1;
                let answer = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(answer.as_bytes()).await;
            }
        });
        (url, seen)
    }

    async fn fault_of(status: Option<u16>) -> Fault {
        let url = daytona_answering(status, r#"{"message":"said"}"#).await;
        let daytona = Daytona::with_policy(
            "sk".into(),
            Some(&url),
            None,
            Env::default(),
            10,
            Vec::new(),
            Policy::private(),
        )
        .unwrap();
        let request = daytona.request(Method::GET, &url, Duration::from_millis(300));
        send(request).await.unwrap_err()
    }

    #[tokio::test]
    async fn strips_raw_non_json_error_bodies_and_does_not_follow_redirects() {
        let url = daytona_answering(Some(500), "<html>secret internal dump</html>").await;
        let daytona = Daytona::with_policy(
            "sk".into(),
            Some(&url),
            None,
            Env::default(),
            10,
            Vec::new(),
            Policy::private(),
        )
        .unwrap();
        let fault = send(daytona.request(Method::GET, &url, Duration::from_millis(300)))
            .await
            .unwrap_err();
        assert!(
            matches!(&fault, Fault::Failed(line) if line == "Internal Server Error (HTTP 500)"),
            "{fault:?}"
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let resp = "HTTP/1.1 302 Found\r\nlocation: http://169.254.169.254/latest\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });
        let fault = send(daytona.request(Method::GET, &redirect_url, Duration::from_millis(300)))
            .await
            .unwrap_err();
        assert!(
            matches!(&fault, Fault::Failed(line) if line.contains("(HTTP 302)")),
            "{fault:?}"
        );
    }

    #[test]
    fn toolbox_and_ssh_gateway_enforce_strict_origin_and_allowlist() {
        let daytona = Daytona::with_policy(
            "sk".into(),
            Some("https://app.daytona.io/api"),
            None,
            Env::default(),
            10,
            Vec::new(),
            Policy::private(),
        )
        .unwrap();
        let host_with = |proxy: &str| Host {
            id: "sb_1".into(),
            state: None,
            labels: None,
            created_at: None,
            error_reason: None,
            recoverable: None,
            toolbox_proxy_url: Some(proxy.into()),
        };
        assert_eq!(
            daytona
                .toolbox(&host_with("https://proxy.app.daytona.io/toolbox"))
                .unwrap(),
            "https://proxy.app.daytona.io/toolbox/sb_1"
        );
        assert_eq!(
            daytona
                .toolbox(&host_with("https://proxy.app-eu.daytona.io/toolbox"))
                .unwrap(),
            "https://proxy.app-eu.daytona.io/toolbox/sb_1"
        );
        for bad in [
            "https://attacker.example/toolbox",
            "https://8080-sb.proxy.app.daytona.io/toolbox",
            "https://proxy.app.daytona.io:8443/toolbox",
            "https://app.daytona.io:8443/toolbox",
            "https://evil.daytona.io/toolbox",
            "http://proxy.app.daytona.io/toolbox",
            "https://127.0.0.1/toolbox",
            "https://169.254.169.254/latest",
            "https://proxy.app.daytona.io/toolbox?next=evil",
        ] {
            assert!(daytona.toolbox(&host_with(bad)).is_err(), "must reject {bad}");
        }
        assert!(daytona.validate_ssh_gateway("ssh.app.daytona.io", 22).is_ok());
        assert!(daytona.validate_ssh_gateway("ssh.app-eu.daytona.io", 2222).is_ok());
        for bad_gw in [
            "evil.example",
            "8080-sb.proxy.app.daytona.io",
            "127.0.0.1",
            "169.254.169.254",
        ] {
            assert!(
                daytona.validate_ssh_gateway(bad_gw, 22).is_err(),
                "must reject {bad_gw}"
            );
        }

        // Member-configured proxy allowlist enables custom compose & regional proxies,
        // defaulting omitted proxy ports to the scheme default (443/80) even when the API
        // runs on a custom port, and enforcing explicit SSH gateway ports.
        let compose = Daytona::with_policy(
            "sk".into(),
            Some("http://localhost:3000/api"),
            None,
            Env::default(),
            10,
            parse_allowed_proxies(Some(
                "localhost:4000, proxy.localhost:4000, default.localhost, gw.localhost:2222",
            ))
            .unwrap(),
            Policy::private(),
        )
        .unwrap();
        assert_eq!(
            compose
                .toolbox(&host_with("http://localhost:4000/toolbox"))
                .unwrap(),
            "http://localhost:4000/toolbox/sb_1"
        );
        assert_eq!(
            compose
                .toolbox(&host_with("http://proxy.localhost:4000/toolbox"))
                .unwrap(),
            "http://proxy.localhost:4000/toolbox/sb_1"
        );
        assert_eq!(
            compose
                .toolbox(&host_with("http://default.localhost/toolbox"))
                .unwrap(),
            "http://default.localhost/toolbox/sb_1"
        );
        assert!(compose.toolbox(&host_with("http://proxy.localhost:9999/toolbox")).is_err());
        // Extra toolbox entry on `localhost:4000` must not mask default SSH on `localhost`.
        assert!(compose.validate_ssh_gateway("localhost", 22).is_ok());
        assert!(compose.validate_ssh_gateway("localhost", 2222).is_ok());
        assert!(compose.validate_ssh_gateway("ssh.localhost", 22).is_ok());
        // Non-default gateway host enforces its configured port.
        assert!(compose.validate_ssh_gateway("gw.localhost", 2222).is_ok());
        assert!(compose.validate_ssh_gateway("gw.localhost", 22).is_err());
    }

    #[tokio::test]
    async fn daytona_down_behind_its_gateway_is_offline() {
        for status in [502, 503, 504] {
            let fault = fault_of(Some(status)).await;
            assert!(
                matches!(&fault, Fault::Offline(line) if line == &format!("said (HTTP {status})")),
                "{fault:?}"
            );
        }
        let fault = fault_of(None).await;
        assert!(
            matches!(&fault, Fault::Offline(line) if line.ends_with("(no answer in time)")),
            "{fault:?}"
        );
    }

    #[tokio::test]
    async fn a_refused_key_and_other_answers_read_as_their_faults() {
        for status in [401, 403] {
            let fault = fault_of(Some(status)).await;
            assert!(
                matches!(&fault, Fault::KeyRefused { status: got, said } if *got == status && said == "said"),
                "{fault:?}"
            );
        }
        assert!(matches!(fault_of(Some(404)).await, Fault::NotFound(_)));
        assert!(matches!(fault_of(Some(409)).await, Fault::Conflict(_)));
        assert!(matches!(fault_of(Some(500)).await, Fault::Failed(_)));
    }

    #[tokio::test]
    async fn refuses_oversized_http_bodies_and_caps_list_pagination() {
        // Oversized 2xx JSON response is rejected before buffering.
        let oversized = " ".repeat(HTTP_BODY_MAX + 64);
        let url_ok = daytona_answering(Some(200), oversized.clone()).await;
        let daytona_ok = Daytona::with_policy(
            "sk".into(),
            Some(&url_ok),
            None,
            Env::default(),
            10,
            Vec::new(),
            Policy::private(),
        )
        .unwrap();
        let err = daytona_ok
            .get("sb_1", Deadline::after(5))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Fault::Failed(line) if line.contains("byte limit")),
            "{err:?}"
        );

        // Oversized non-2xx error response is also rejected before buffering.
        let url_err = daytona_answering(Some(500), oversized).await;
        let daytona_err = Daytona::with_policy(
            "sk".into(),
            Some(&url_err),
            None,
            Env::default(),
            10,
            Vec::new(),
            Policy::private(),
        )
        .unwrap();
        let err = daytona_err
            .get("sb_1", Deadline::after(5))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Fault::Failed(line) if line.contains("byte limit")),
            "{err:?}"
        );

        // Endless nextCursor loop stops at MAX_LIST_PAGES.
        let (url_loop, seen) = daytona_scripted(vec![(
            200,
            r#"{"items":[{"id":"sb_1"}],"nextCursor":"next"}"#,
        )])
        .await;
        let daytona_loop = Daytona::with_policy(
            "sk".into(),
            Some(&url_loop),
            None,
            Env::default(),
            10,
            Vec::new(),
            Policy::private(),
        )
        .unwrap();
        let err = daytona_loop
            .list(&BTreeMap::new(), Deadline::after(10))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Fault::Failed(line) if line.contains("page limit")),
            "{err:?}"
        );
        assert_eq!(seen.lock().unwrap().len(), MAX_LIST_PAGES);
    }

    #[tokio::test]
    async fn preview_validates_derived_urls() {
        let cloud = Daytona::with_policy(
            "sk".into(),
            Some("https://app.daytona.io/api"),
            None,
            Env::default(),
            10,
            Vec::new(),
            Policy::private(),
        )
        .unwrap();
        assert_eq!(
            cloud
                .validate_preview_url("https://8080-sb1.proxy.daytona.works")
                .unwrap(),
            "https://8080-sb1.proxy.daytona.works"
        );
        assert_eq!(
            cloud
                .validate_preview_url("https://8080-sb1.proxy.daytona.works/app/")
                .unwrap(),
            "https://8080-sb1.proxy.daytona.works/app"
        );
        for bad in [
            "http://8080-sb1.proxy.daytona.works",
            "https://127.0.0.1:8080",
            "https://localhost:8080",
            "https://10.0.0.1:8080",
            "https://192.168.1.5:8080",
            "https://169.254.169.254/latest/meta-data",
            "https://metadata.google.internal/computeMetadata",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://user:pass@8080-sb1.proxy.daytona.works",
            "https://8080-sb1.proxy.daytona.works/?x=1",
            "https://8080-sb1.proxy.daytona.works/#frag",
        ] {
            assert!(
                cloud.validate_preview_url(bad).is_err(),
                "must reject preview URL {bad}"
            );
        }

        // End-to-end through Daytona::preview against a mock API server.
        let ok_api = daytona_answering(
            Some(200),
            r#"{"url":"https://8080-sb1.proxy.daytona.works"}"#,
        )
        .await;
        let daytona_ok = Daytona::with_policy(
            "sk".into(),
            Some(&ok_api),
            None,
            Env::default(),
            10,
            Vec::new(),
            Policy::private(),
        )
        .unwrap();
        assert_eq!(
            daytona_ok
                .preview("sb1", 8080, Deadline::after(5))
                .await
                .unwrap(),
            "https://8080-sb1.proxy.daytona.works"
        );

        for bad_json in [
            r#"{"url":"http://169.254.169.254/latest"}"#,
            r#"{"url":"http://public.example:8080"}"#,
            r#"{"url":"file:///etc/passwd"}"#,
            r#"{"url":"https://8080-sb1.proxy.daytona.works?x=1"}"#,
        ] {
            let bad_api = daytona_answering(Some(200), bad_json).await;
            let daytona_bad = Daytona::with_policy(
                "sk".into(),
                Some(&bad_api),
                None,
                Env::default(),
                10,
                Vec::new(),
                Policy::private(),
            )
            .unwrap();
            assert!(
                matches!(
                    daytona_bad.preview("sb1", 8080, Deadline::after(5)).await,
                    Err(Fault::Failed(_))
                ),
                "preview must reject {bad_json}"
            );
        }
    }
}
