//! OpenSandbox's published HTTP APIs: the lifecycle API (`specs/sandbox-lifecycle.yml`) and
//! the execd daemon inside each host (`specs/execd-api.yaml`), and how their errors read
//! as refusals.
//!
//! A host is what OpenSandbox's lifecycle API serves under `/sandboxes`; that path, its key
//! header and its spec's file name are OpenSandbox's words, sent as they are. Every item
//! here is named by Steery's: [`Found`] is a host as the API answers it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use reqwest::header::{HeaderName, HeaderValue};
use reqwest::{Method, RequestBuilder, multipart};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use steery_adapter_netguard::{
    BodyReadError, Guard, HTTP_BODY_MAX, MAX_LIST_PAGES, Policy, read_bounded_body,
};
use steery_sdk::{Error, refusal};
use url::Url;

/// The header the lifecycle API reads its key from.
const KEY_HEADER: &str = "OPEN-SANDBOX-API-KEY";
/// The port execd listens on inside every host.
const EXECD_PORT: &str = "44772";
/// How long one request to OpenSandbox may take where it makes or resumes a host, or
/// carries a file, inside the runtime's bound of 300 s (PROTOCOL.md §9).
pub const MAKE: Duration = Duration::from_secs(280);
/// How long one request may take for anything else, inside the runtime's 60 s.
pub const CHANGE: Duration = Duration::from_secs(55);
/// How long reaching the server may take before it is out of reach.
const CONNECT: Duration = Duration::from_secs(10);
/// The longest line a refusal carries.
const LINE: usize = 300;
/// Maximum number of headers accepted on an execd endpoint descriptor.
const MAX_EXECD_HEADERS: usize = 32;
/// Maximum byte length of one execd endpoint header name.
const MAX_EXECD_HEADER_NAME: usize = 128;
/// Maximum byte length of one execd endpoint header value.
const MAX_EXECD_HEADER_VALUE: usize = 8 * 1024;
/// Maximum byte length of an execd PTY session identifier.
const MAX_SESSION_ID: usize = 128;

/// A validated execd PTY session identifier (`[A-Za-z0-9._-]+`, 1..=128 bytes, never `.` or `..`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionId(String);

impl SessionId {
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.is_empty() {
            return Err("execd answered no session id".into());
        }
        if raw.len() > MAX_SESSION_ID {
            return Err(format!("execd session id exceeds {MAX_SESSION_ID} bytes"));
        }
        if raw == "." || raw == ".." {
            return Err("execd session id must not be a relative path segment".into());
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err("execd session id contains disallowed characters".into());
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why a call to OpenSandbox did not succeed.
#[derive(Debug)]
pub enum Fail {
    /// An HTTP answer that is no success, and what it said.
    Http { status: u16, line: String },
    /// The server could not be reached.
    Offline(String),
    /// Anything else, in one line.
    Other(String),
    /// A refusal already decided.
    Refused(refusal::Word, String),
}

impl Fail {
    /// A failure of `what` from the HTTP client.
    pub fn sending(what: &str, error: &reqwest::Error) -> Self {
        let line = format!("{what}: {}", chain(error));
        if error.is_connect() || error.is_timeout() {
            Self::Offline(line)
        } else if let Some(status) = error.status() {
            Self::Http {
                status: status.as_u16(),
                line,
            }
        } else {
            Self::Other(line)
        }
    }

    /// What it says, in one line.
    pub fn said(&self) -> &str {
        match self {
            Self::Http { line, .. }
            | Self::Offline(line)
            | Self::Other(line)
            | Self::Refused(_, line) => line,
        }
    }

    /// Whether this is the server's 404.
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::Http { status: 404, .. })
    }
}

/// An error and every error under it, in one line.
pub fn chain(error: &dyn std::error::Error) -> String {
    let mut line = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let said = cause.to_string();
        if !line.contains(&said) {
            line.push_str(": ");
            line.push_str(&said);
        }
        source = cause.source();
    }
    line
}

/// A host as the lifecycle API answers it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Found {
    pub id: String,
    pub status: Status,
    #[serde(default)]
    pub metadata: Option<BTreeMap<String, String>>,
    pub created_at: String,
    #[serde(default)]
    pub expires_at: Option<String>,
}

/// A host's state, as the lifecycle API answers it.
#[derive(Debug, Deserialize)]
pub struct Status {
    pub state: String,
    #[serde(default)]
    pub message: Option<String>,
}

/// One page of `GET /sandboxes`.
#[derive(Deserialize)]
struct Page {
    items: Vec<Found>,
    pagination: Pagination,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pagination {
    has_next_page: bool,
}

/// Where execd answers for one host, and the validated headers its endpoint names.
#[derive(Debug, Clone)]
pub struct Execd {
    base: Url,
    headers: Vec<(String, String)>,
}

impl Execd {
    /// Constructs a validated execd endpoint, rejecting any header outside the explicit safe
    /// allowlist, malformed names/values, duplicates, or oversized header sets.
    pub fn new(
        base: Url,
        raw_headers: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, String> {
        if base.query().is_some() || base.fragment().is_some() {
            return Err("execd endpoint URL must not contain query or fragment".into());
        }
        let mut headers = Vec::new();
        let mut seen = HashSet::new();
        for (name, value) in raw_headers {
            if headers.len() >= MAX_EXECD_HEADERS {
                return Err(format!(
                    "execd endpoint returned more than {MAX_EXECD_HEADERS} headers"
                ));
            }
            if name.is_empty()
                || name.len() > MAX_EXECD_HEADER_NAME
                || HeaderName::from_bytes(name.as_bytes()).is_err()
            {
                return Err(format!("execd endpoint header {name:?} is invalid"));
            }
            let lower = name.to_ascii_lowercase();
            if !is_allowed_execd_header(&lower) {
                return Err(format!("execd endpoint header {name:?} is not allowed"));
            }
            if !seen.insert(lower) {
                return Err(format!("execd endpoint has duplicate header {name:?}"));
            }
            if value.len() > MAX_EXECD_HEADER_VALUE || HeaderValue::from_str(&value).is_err() {
                return Err(format!("execd endpoint header {name:?} has an invalid value"));
            }
            headers.push((name, value));
        }
        headers.sort();
        Ok(Self { base, headers })
    }

    /// Validated headers forwarded on execd HTTP and WebSocket requests.
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// `segments` under execd's root.
    pub fn url(&self, segments: &[&str]) -> Url {
        let mut url = self.base.clone();
        if let Ok(mut path) = url.path_segments_mut() {
            path.pop_if_empty().extend(segments);
        }
        url
    }
}

/// Only OpenSandbox-namespaced (`opensandbox-*`) and custom `x-*` headers (excluding
/// forwarding/routing spoofing headers) may be attached from an execd endpoint response.
/// All standard HTTP, hop-by-hop, WebSocket handshake, Host, Cookie, Authorization, and
/// proxy headers are rejected by default.
fn is_allowed_execd_header(lower: &str) -> bool {
    if lower.starts_with("opensandbox-") {
        return true;
    }
    if lower.starts_with("x-") {
        return !lower.starts_with("x-forwarded-")
            && !matches!(lower, "x-real-ip" | "x-original-url" | "x-rewrite-url");
    }
    false
}

/// The settings given in `initialize`, and the client that speaks to the server.
pub struct Provider {
    /// The lifecycle API's root, ending in `/v1`.
    api: Url,
    guard: Guard,
    key: Option<String>,
    http: reqwest::Client,
}

impl Provider {
    /// The provider `OPENSANDBOX_URL` and `OPENSANDBOX_API_KEY` name; why not, in one line.
    pub fn new(settings: &BTreeMap<String, String>) -> Result<Self, String> {
        Self::with_policy(settings, Policy::from_env())
    }

    pub(crate) fn with_policy(
        settings: &BTreeMap<String, String>,
        policy: Policy,
    ) -> Result<Self, String> {
        let raw = settings
            .get("OPENSANDBOX_URL")
            .map(|raw| raw.trim())
            .unwrap_or_default();
        if raw.is_empty() {
            return Err("OPENSANDBOX_URL is not set".into());
        }
        let guard = Guard::new(raw, "OPENSANDBOX_URL", policy)?;
        let mut api = guard.base_url().clone();
        let path = api.path().trim_end_matches('/').to_owned();
        api.set_path(&if path.ends_with("/v1") {
            path
        } else {
            format!("{path}/v1")
        });
        let key = settings
            .get("OPENSANDBOX_API_KEY")
            .map(|key| key.trim().to_owned())
            .filter(|key| !key.is_empty());
        let http = guard
            .client_builder()
            .connect_timeout(CONNECT)
            .build()
            .map_err(|e| format!("the HTTP client: {}", chain(&e)))?;
        Ok(Self {
            api,
            guard,
            key,
            http,
        })
    }

    /// Network guard shared with WebSocket channel dials.
    pub fn guard(&self) -> &Guard {
        &self.guard
    }

    /// The refusal `fail` is; `otherwise` where it is none of not found, key or down. A
    /// refused key is `refused`, never `offline`: it does not heal by waiting, and its line
    /// names the setting to give. OpenSandbox down is a gateway answering for it (HTTP 502,
    /// 503, 504) as well as no answer at all (PROGRAMS.md §7).
    pub fn refuse(&self, fail: Fail, otherwise: refusal::Word) -> Error {
        let (word, line) = match fail {
            Fail::Http { status: 404, line } => (refusal::Word::Gone, self.line(&line)),
            Fail::Http {
                status: 401 | 403,
                line,
            } => (refusal::Word::Unclassified, self.line_for_key(&line)),
            Fail::Http {
                status: 502..=504,
                line,
            }
            | Fail::Offline(line) => (refusal::Word::Offline, self.line(&line)),
            Fail::Http { line, .. } | Fail::Other(line) => (otherwise, self.line(&line)),
            Fail::Refused(word, line) => (word, self.line(&line)),
        };
        Error::refused(word, line)
    }

    /// The line for a key OpenSandbox refused, `said` being its answer.
    fn line_for_key(&self, said: &str) -> String {
        self.cut(&if self.key.is_some() {
            format!("OpenSandbox refused the API key ({said}): give OPENSANDBOX_API_KEY again")
        } else {
            format!("OpenSandbox asks for an API key ({said}): give OPENSANDBOX_API_KEY")
        })
    }

    /// One line for a person, never holding the API key.
    pub fn line(&self, said: &str) -> String {
        self.cut(&format!("OpenSandbox: {said}"))
    }

    /// `text` on one line of at most [`LINE`] characters, without the API key.
    fn cut(&self, text: &str) -> String {
        let mut text = text.to_owned();
        if let Some(key) = &self.key {
            text = text.replace(key.as_str(), "[redacted]");
        }
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        if text.chars().count() > LINE {
            let mut cut: String = text.chars().take(LINE - 1).collect();
            cut.push('…');
            cut
        } else {
            text
        }
    }

    /// The lifecycle API's `segments`.
    fn url(&self, segments: &[&str]) -> Url {
        let mut url = self.api.clone();
        if let Ok(mut path) = url.path_segments_mut() {
            path.pop_if_empty().extend(segments);
        }
        url
    }

    /// Send `request`; its body, or its failure as `what`.
    async fn send(&self, request: RequestBuilder, what: &str) -> Result<Vec<u8>, Fail> {
        let response = request.send().await.map_err(|e| Fail::sending(what, &e))?;
        let status = response.status();
        let body = read_bounded_body(response, HTTP_BODY_MAX)
            .await
            .map_err(|err| match err {
                BodyReadError::TooLarge { max_bytes } => Fail::Other(format!(
                    "{what}: server response exceeded {max_bytes} byte limit"
                )),
                BodyReadError::Transport(e) => Fail::sending(what, &e),
            })?;
        if status.is_success() {
            Ok(body)
        } else {
            Err(Fail::Http {
                status: status.as_u16(),
                line: failure(status.as_u16(), &body, what),
            })
        }
    }

    /// A lifecycle API request, its key added.
    fn lifecycle(&self, verb: Method, segments: &[&str]) -> RequestBuilder {
        let request = self
            .http
            .request(verb, self.url(segments))
            .header(reqwest::header::ACCEPT, "application/json")
            .timeout(MAKE);
        match &self.key {
            Some(key) => request.header(KEY_HEADER, key),
            None => request,
        }
    }

    pub async fn get(&self, id: &str) -> Result<Found, Fail> {
        let what = "get host";
        read(
            what,
            &self
                .send(self.lifecycle(Method::GET, &["sandboxes", id]), what)
                .await?,
        )
    }

    /// Every host whose metadata holds all of `metadata`, page by page.
    pub async fn listed(&self, metadata: &BTreeMap<String, String>) -> Result<Vec<Found>, Fail> {
        let what = "list hosts";
        // The filter is one parameter of `key=value` pairs, each encoded, and then encoded
        // whole as the parameter's value.
        let filter = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(metadata)
            .finish();
        let mut found = Vec::new();
        for page in 1..=MAX_LIST_PAGES {
            let request = self.lifecycle(Method::GET, &["sandboxes"]).query(&[
                ("metadata", filter.as_str()),
                ("page", &page.to_string()),
                ("pageSize", "200"),
            ]);
            let answer: Page = read(what, &self.send(request, what).await?)?;
            let last = !answer.pagination.has_next_page || answer.items.is_empty();
            found.extend(answer.items);
            if last {
                return Ok(found);
            }
        }
        Err(Fail::Other(format!(
            "{what}: exceeded {MAX_LIST_PAGES} page limit"
        )))
    }

    pub async fn create(&self, body: &Value) -> Result<Found, Fail> {
        let what = "create host";
        let request = self.lifecycle(Method::POST, &["sandboxes"]).json(body);
        read(what, &self.send(request, what).await?)
    }

    pub async fn patch_metadata(&self, id: &str, patch: &Value) -> Result<(), Fail> {
        let request = self
            .lifecycle(Method::PATCH, &["sandboxes", id, "metadata"])
            .json(patch)
            .timeout(CHANGE);
        self.send(request, "patch host metadata").await.map(drop)
    }

    /// `POST /sandboxes/{id}/{action}`: `pause` or `resume`.
    pub async fn act(&self, id: &str, action: &str) -> Result<(), Fail> {
        let request = self.lifecycle(Method::POST, &["sandboxes", id, action]);
        self.send(request, &format!("{action} host"))
            .await
            .map(drop)
    }

    pub async fn delete(&self, id: &str) -> Result<(), Fail> {
        let request = self
            .lifecycle(Method::DELETE, &["sandboxes", id])
            .timeout(CHANGE);
        self.send(request, "delete host").await.map(drop)
    }

    /// Set the host's expiration to `expires_at` (RFC 3339).
    pub async fn renew(&self, id: &str, expires_at: &str) -> Result<(), Fail> {
        let request = self
            .lifecycle(Method::POST, &["sandboxes", id, "renew-expiration"])
            .json(&json!({ "expiresAt": expires_at }))
            .timeout(CHANGE);
        self.send(request, "renew host").await.map(drop)
    }

    /// Where the host's execd answers: its endpoint for port 44772, with the headers it
    /// names.
    pub async fn execd(&self, id: &str) -> Result<Execd, Fail> {
        #[derive(Deserialize)]
        struct Endpoint {
            endpoint: String,
            #[serde(default)]
            headers: Option<HashMap<String, String>>,
        }
        let what = "get execd endpoint";
        let request = self
            .lifecycle(Method::GET, &["sandboxes", id, "endpoints", EXECD_PORT])
            .timeout(CHANGE);
        let endpoint: Endpoint = read(what, &self.send(request, what).await?)?;
        let raw = endpoint.endpoint.trim();
        let raw = if raw.contains("://") {
            raw.to_owned()
        } else {
            format!("{}://{raw}", self.api.scheme())
        };
        let base = self
            .guard
            .validate_derived_url(&raw, "execd endpoint")
            .map_err(|why| Fail::Other(format!("{what}: {why}")))?;
        Execd::new(base, endpoint.headers.unwrap_or_default())
            .map_err(|why| Fail::Other(format!("{what}: {why}")))
    }

    /// An execd request, the endpoint's headers added.
    fn execd_request(&self, execd: &Execd, verb: Method, segments: &[&str]) -> RequestBuilder {
        execd
            .headers()
            .iter()
            .fold(
                self.http.request(verb, execd.url(segments)),
                |request, (name, value)| request.header(name, value),
            )
            .timeout(CHANGE)
    }

    /// Write `content` to `path` with `mode` (`0o644`), through `/files/upload`.
    pub async fn upload(
        &self,
        execd: &Execd,
        path: &str,
        content: Vec<u8>,
        mode: u32,
    ) -> Result<(), Fail> {
        let what = "upload file";
        // execd reads `mode` as octal digits written in decimal: 0o644 is 644.
        let octal: u32 = format!("{:o}", mode & 0o7777).parse().unwrap_or(0);
        let metadata = json!({ "path": path, "mode": octal }).to_string();
        let name = path
            .rsplit('/')
            .find(|part| !part.is_empty())
            .unwrap_or("file")
            .to_owned();
        let form = multipart::Form::new()
            .part(
                "metadata",
                multipart::Part::text(metadata)
                    .file_name("metadata.json")
                    .mime_str("application/json")
                    .map_err(|e| Fail::Other(format!("{what}: {e}")))?,
            )
            .part(
                "file",
                multipart::Part::bytes(content)
                    .file_name(name)
                    .mime_str("application/octet-stream")
                    .map_err(|e| Fail::Other(format!("{what}: {e}")))?,
            );
        let request = self
            .execd_request(execd, Method::POST, &["files", "upload"])
            .multipart(form)
            .timeout(MAKE);
        self.send(request, what).await.map(drop)
    }

    /// The size of the file at `path`, as execd reads it.
    pub async fn size(&self, execd: &Execd, path: &str) -> Result<u64, Fail> {
        #[derive(Deserialize)]
        struct Info {
            size: u64,
        }
        let what = "read file info";
        let request = self
            .execd_request(execd, Method::GET, &["files", "info"])
            .query(&[("path", path)]);
        let infos: HashMap<String, Info> = read(what, &self.send(request, what).await?)?;
        let info = match infos.get(path) {
            Some(info) => Some(info),
            None if infos.len() == 1 => infos.values().next(),
            None => None,
        };
        info.map(|info| info.size)
            .ok_or_else(|| Fail::Other(format!("{what}: execd named no {path}")))
    }

    /// Remove the file at `path`.
    pub async fn remove_file(&self, execd: &Execd, path: &str) -> Result<(), Fail> {
        let request = self
            .execd_request(execd, Method::DELETE, &["files"])
            .query(&[("path", path)]);
        self.send(request, "remove file").await.map(drop)
    }

    /// Open a pipe-mode PTY session running `command`; its validated remote id.
    pub async fn open_pty(&self, execd: &Execd, command: &str) -> Result<SessionId, Fail> {
        #[derive(Deserialize)]
        struct Made {
            #[serde(default)]
            session_id: Option<String>,
        }
        let what = "open pty session";
        let request = self
            .execd_request(execd, Method::POST, &["pty"])
            .json(&json!({ "command": command }));
        let made: Made = read(what, &self.send(request, what).await?)?;
        let raw = made
            .session_id
            .ok_or_else(|| Fail::Other(format!("{what}: execd answered no session id")))?;
        SessionId::parse(&raw).map_err(|why| Fail::Other(format!("{what}: {why}")))
    }

    /// End the PTY session `session`, and whatever it still runs.
    pub async fn delete_pty(&self, execd: &Execd, session: &SessionId) -> Result<(), Fail> {
        let request = self.execd_request(execd, Method::DELETE, &["pty", session.as_str()]);
        self.send(request, "delete pty session").await.map(drop)
    }
}

/// `body` read as `T`, or why not as `what`.
fn read<T: DeserializeOwned>(what: &str, body: &[u8]) -> Result<T, Fail> {
    serde_json::from_slice(body).map_err(|e| Fail::Other(format!("{what}: unreadable answer: {e}")))
}

/// A failed answer as one line: the API's `{code, message}` where it gives valid JSON.
/// Raw non-JSON bodies are stripped so internal or proxy payloads never leak.
fn failure(status: u16, body: &[u8], what: &str) -> String {
    let text = String::from_utf8_lossy(body);
    let text = text.trim();
    let said = match serde_json::from_str::<Value>(text) {
        Ok(parsed) => {
            let inner = match parsed.get("detail") {
                Some(detail) if detail.is_object() => detail,
                _ => &parsed,
            };
            let parts: Vec<&str> = ["code", "message"]
                .iter()
                .filter_map(|name| inner.get(name).and_then(Value::as_str))
                .filter(|part| !part.is_empty())
                .collect();
            if parts.is_empty() {
                parsed
                    .get("detail")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            } else {
                parts.join(": ")
            }
        }
        Err(_) => String::new(),
    };
    if said.is_empty() {
        format!("{what}: HTTP {status}")
    } else {
        format!("{what}: HTTP {status} {said}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    fn provider(url: &str, key: Option<&str>) -> Result<Provider, String> {
        let mut settings = BTreeMap::from([("OPENSANDBOX_URL".to_owned(), url.to_owned())]);
        if let Some(key) = key {
            settings.insert("OPENSANDBOX_API_KEY".into(), key.into());
        }
        Provider::with_policy(&settings, Policy::private())
    }

    fn strict_provider(url: &str) -> Result<Provider, String> {
        let settings = BTreeMap::from([("OPENSANDBOX_URL".to_owned(), url.to_owned())]);
        Provider::with_policy(&settings, Policy::strict())
    }

    #[test]
    fn the_api_root_ends_in_v1() {
        for (given, root) in [
            ("http://localhost:8080", "http://localhost:8080/v1"),
            ("http://localhost:8080/", "http://localhost:8080/v1"),
            ("https://box.example/v1/", "https://box.example/v1"),
            (
                "https://box.example/api?x=1#y",
                "https://box.example/api/v1",
            ),
        ] {
            assert_eq!(provider(given, None).unwrap().api.as_str(), root);
        }
        let api = provider("http://localhost:8080", None).unwrap();
        assert_eq!(
            api.url(&["sandboxes", "a/b"]).as_str(),
            "http://localhost:8080/v1/sandboxes/a%2Fb"
        );
    }

    #[test]
    fn a_url_that_is_none_is_refused() {
        assert!(Provider::new(&BTreeMap::new()).is_err());
        assert!(provider(" ", None).is_err());
        assert!(provider("localhost:8080", None).is_err());
        assert!(provider("ftp://localhost", None).is_err());
        for bad in [
            "http://box.example",
            "http://localhost:8080",
            "https://127.0.0.1:8080",
            "https://169.254.169.254",
            "https://10.0.0.1",
            "https://192.168.1.1",
            "https://[fe80::1]",
        ] {
            assert!(strict_provider(bad).is_err(), "must reject {bad}");
        }
    }

    #[tokio::test]
    async fn strips_non_json_error_bodies_and_refuses_redirects() {
        let (word, line) = listed(500, "<html>secret internal dump</html>", true).await;
        assert_eq!(word, refusal::Word::Unclassified);
        assert_eq!(line, "OpenSandbox: list hosts: HTTP 500");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let resp = "HTTP/1.1 302 Found\r\nlocation: http://169.254.169.254/latest\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });
        let api = provider(&url, Some("sekrit")).unwrap();
        let fail = api.listed(&BTreeMap::new()).await.unwrap_err();
        assert!(matches!(fail, Fail::Http { status: 302, .. }), "{fail:?}");
    }

    #[tokio::test]
    async fn execd_enforces_header_allowlist_and_bounds() {
        // Legitimate OpenSandbox routing/access headers are accepted.
        let ok_url = answering(
            Some(200),
            r#"{"endpoint":"127.0.0.1:44772","headers":{"OpenSandbox-Ingress-To":"sb1-44772","X-EXECD-ACCESS-TOKEN":"tok123","OPENSANDBOX-EGRESS-AUTH":"egress1","OpenSandbox-Secure-Access":"sec1"}}"#,
        )
        .await;
        let api = provider(&ok_url, None).unwrap();
        let execd = api.execd("sb1").await.unwrap();
        assert_eq!(execd.headers().len(), 4);

        // Dangerous HTTP, WebSocket handshake, auth, cookie, proxy, and spoofing headers fail closed.
        for bad_header in [
            "Host",
            "Upgrade",
            "Connection",
            "Authorization",
            "Proxy-Authorization",
            "Proxy-Connection",
            "Cookie",
            "Sec-WebSocket-Key",
            "Sec-WebSocket-Version",
            "Sec-WebSocket-Protocol",
            "Sec-WebSocket-Extensions",
            "Transfer-Encoding",
            "Content-Length",
            "Content-Type",
            "Keep-Alive",
            "TE",
            "Origin",
            "OPEN-SANDBOX-API-KEY",
            "X-Forwarded-Host",
            "X-Forwarded-For",
            "X-Real-IP",
        ] {
            let body: &'static str = Box::leak(
                format!(
                    r#"{{"endpoint":"127.0.0.1:44772","headers":{{"{bad_header}":"evil"}}}}"#
                )
                .into_boxed_str(),
            );
            let url = answering(Some(200), body).await;
            let api = provider(&url, None).unwrap();
            let err = api.execd("sb1").await.unwrap_err();
            assert!(
                err.said().contains("not allowed"),
                "must reject header {bad_header}, got: {}",
                err.said()
            );
        }

        // Duplicate case-insensitive header names, CRLF values, and oversized header sets fail.
        let base = Url::parse("http://127.0.0.1:44772").unwrap();
        assert!(
            Execd::new(
                base.clone(),
                vec![
                    ("X-Execd-Token".into(), "a".into()),
                    ("x-execd-token".into(), "b".into()),
                ]
            )
            .unwrap_err()
            .contains("duplicate")
        );
        assert!(
            Execd::new(
                base.clone(),
                vec![("X-Execd-Token".into(), "bad\r\nvalue".into())]
            )
            .unwrap_err()
            .contains("invalid value")
        );
        let too_many: Vec<(String, String)> = (0..=MAX_EXECD_HEADERS)
            .map(|i| (format!("X-H-{i}"), "v".into()))
            .collect();
        assert!(
            Execd::new(base, too_many)
                .unwrap_err()
                .contains("more than")
        );
    }

    #[tokio::test]
    async fn execd_rejects_query_and_fragment_pollution() {
        for bad_endpoint in [
            "127.0.0.1:44772?pty=1",
            "http://127.0.0.1:44772/base?path=/etc/passwd",
            "http://127.0.0.1:44772/base#frag",
            "http://127.0.0.1:44772/?pty=1#frag",
        ] {
            let body: &'static str = Box::leak(
                format!(r#"{{"endpoint":"{bad_endpoint}"}}"#).into_boxed_str(),
            );
            let url = answering(Some(200), body).await;
            let api = provider(&url, None).unwrap();
            let err = api.execd("sb1").await.unwrap_err();
            assert!(
                err.said().contains("query or fragment"),
                "must reject {bad_endpoint}, got: {}",
                err.said()
            );
        }
        assert!(
            Execd::new(Url::parse("http://127.0.0.1:44772?x=1").unwrap(), vec![])
                .unwrap_err()
                .contains("query or fragment")
        );
        assert!(
            Execd::new(Url::parse("http://127.0.0.1:44772#frag").unwrap(), vec![])
                .unwrap_err()
                .contains("query or fragment")
        );
    }

    #[tokio::test]
    async fn open_pty_validates_session_id() {
        let max_valid = "a".repeat(MAX_SESSION_ID);
        for ok in ["s1", "pty_abc-123.XYZ", max_valid.as_str()] {
            assert_eq!(SessionId::parse(ok).unwrap().as_str(), ok);
        }
        let too_long = "a".repeat(MAX_SESSION_ID + 1);
        for bad in [
            "",
            ".",
            "..",
            "../other",
            "a/b",
            "a?pty=1",
            "a#frag",
            "a b",
            "a%2fb",
            "a\nb",
            too_long.as_str(),
        ] {
            assert!(SessionId::parse(bad).is_err(), "must reject {bad:?}");
        }

        // End-to-end through open_pty against a mock execd HTTP server.
        let ok_execd_url = answering(Some(200), r#"{"session_id":"pty_ok-1.2"}"#).await;
        let api = provider(&ok_execd_url, None).unwrap();
        let execd = Execd::new(Url::parse(&ok_execd_url).unwrap(), vec![]).unwrap();
        assert_eq!(
            api.open_pty(&execd, "id").await.unwrap().as_str(),
            "pty_ok-1.2"
        );

        for bad_json in [
            r#"{}"#,
            r#"{"session_id":""}"#,
            r#"{"session_id":"."}"#,
            r#"{"session_id":".."}"#,
            r#"{"session_id":"../ws"}"#,
            r#"{"session_id":"bad?pty=1"}"#,
        ] {
            let bad_url = answering(Some(200), bad_json).await;
            let execd = Execd::new(Url::parse(&bad_url).unwrap(), vec![]).unwrap();
            assert!(
                api.open_pty(&execd, "id").await.is_err(),
                "open_pty must reject {bad_json}"
            );
        }
    }

    #[tokio::test]
    async fn send_refuses_oversized_response_body() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req = [0u8; 1024];
                let _ = sock.read(&mut req).await;
                let body = vec![b' '; HTTP_BODY_MAX + 64];
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            }
        });
        let api = provider(&url, None).unwrap();
        let err = api.listed(&BTreeMap::new()).await.unwrap_err();
        assert!(err.said().contains("byte limit"), "{}", err.said());
    }

    #[tokio::test]
    async fn listed_caps_pagination_depth() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let pages = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&pages);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let body = r#"{"items":[{"id":"sb1","status":{"state":"Running"},"createdAt":"2026-01-01T00:00:00Z"}],"pagination":{"hasNextPage":true}}"#;
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                seen.fetch_add(1, Ordering::SeqCst);
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(answer.as_bytes()).await;
            }
        });
        let api = provider(&url, None).unwrap();
        let err = api.listed(&BTreeMap::new()).await.unwrap_err();
        assert!(err.said().contains("page limit"), "{}", err.said());
        assert_eq!(pages.load(Ordering::SeqCst), MAX_LIST_PAGES);
    }

    #[test]
    fn errors_read_as_refusals_without_the_key() {
        let api = provider("http://localhost:8080", Some("sekrit")).unwrap();
        let word = |fail: Fail| match api.refuse(fail, refusal::Word::Unclassified) {
            Error::Refused(outcome) => {
                assert!(!outcome.evidence.line.contains("sekrit"));
                outcome.word
            }
            other => panic!("{other:?}"),
        };
        let http = |status| Fail::Http {
            status,
            line: "bad sekrit".into(),
        };
        assert_eq!(word(http(404)), refusal::Word::Gone);
        assert_eq!(word(http(401)), refusal::Word::Unclassified);
        assert_eq!(word(http(403)), refusal::Word::Unclassified);
        for down in [502, 503, 504] {
            assert_eq!(word(http(down)), refusal::Word::Offline);
        }
        assert_eq!(word(http(500)), refusal::Word::Unclassified);
        assert_eq!(
            word(Fail::Offline("sekrit".into())),
            refusal::Word::Offline
        );
        assert_eq!(
            word(Fail::Other("x".into())),
            refusal::Word::Unclassified
        );
    }

    /// An OpenSandbox on localhost that answers every request with `status` and `body`,
    /// or, where `status` is none, takes every request and never answers. Its URL.
    async fn answering(status: Option<u16>, body: &'static str) -> String {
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

    /// The refusal word and line listing hosts answers against an OpenSandbox
    /// answering `status` with `body`, the key `sekrit` given where `key`.
    async fn listed(status: u16, body: &'static str, key: bool) -> (refusal::Word, String) {
        let url = answering(Some(status), body).await;
        let api = provider(&url, key.then_some("sekrit")).unwrap();
        match api.refuse(
            api.listed(&BTreeMap::new()).await.unwrap_err(),
            refusal::Word::Unclassified,
        ) {
            Error::Refused(outcome) => (outcome.word, outcome.evidence.line),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_refused_key_is_refused_and_names_the_setting_to_give_again() {
        let body = r#"{"code":"UNAUTHORIZED","message":"bad key sekrit"}"#;
        assert_eq!(
            listed(401, body, true).await,
            (
                refusal::Word::Unclassified,
                "OpenSandbox refused the API key (list hosts: HTTP 401 UNAUTHORIZED: bad key [redacted]): give OPENSANDBOX_API_KEY again"
                    .to_owned()
            )
        );
        let (word, line) = listed(403, body, false).await;
        assert_eq!(word, refusal::Word::Unclassified);
        assert!(line.ends_with("give OPENSANDBOX_API_KEY"), "{line}");
    }

    #[tokio::test]
    async fn opensandbox_down_is_offline() {
        for status in [502, 503, 504] {
            let (word, line) = listed(status, "", true).await;
            assert_eq!(word, refusal::Word::Offline, "{status}: {line}");
        }
        let url = answering(None, "").await;
        let api = provider(&url, None).unwrap();
        let hanging = api.http.get(&url).timeout(Duration::from_millis(300));
        let fail = api.send(hanging, "list hosts").await.unwrap_err();
        assert!(matches!(fail, Fail::Offline(_)), "{fail:?}");
    }
}
