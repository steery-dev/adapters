//! Steery's server as the joined fleet's member controller reaches it: its URL and the
//! active `BridgeLeader` lease's `relay_ticket`, handed in RAM by member control as
//! `STEERY_URL` and `STEERY_JOIN_TICKET` (`specs/JOINED-HOSTS.md` §3.4, §4.2, §6.3).
//!
//! `adapters/joined` is a plain byte pipe carrying zero private keys; end-to-end raw-Ed25519
//! TLS 1.3 is terminated inside `steery` on both ends.

use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use steery_adapter_netguard::{Guard, Policy};
use steery_sdk::{Error, refusal};
use url::Url;

/// How long one request may take, inside the runtime's 60 s (PROTOCOL.md §9).
pub const CHANGE: Duration = Duration::from_secs(55);
/// How long reaching the server may take before it is out of reach.
const CONNECT: Duration = Duration::from_secs(10);
/// The longest line a refusal carries.
const LINE: usize = 300;
/// Maximum HTTP response body accepted from `/v1/join/hosts` (2 MiB).
const HOSTS_BODY_MAX: usize = 2 * 1024 * 1024;

/// A host that joined the fleet, as `GET /v1/join/hosts` answers it.
#[derive(Debug, Deserialize)]
pub struct JoinedHost {
    pub host_id: String,
    pub name: String,
    pub online: bool,
    pub joined_at: DateTime<Utc>,
}

/// Validate a canonical 64-character lowercase ASCII hex Ed25519 `host_id`.
pub fn valid_host_id(host_id: &str) -> bool {
    host_id.len() == 64
        && host_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A refusal's body from the server: `{"error": {"code", "message"}}`.
#[derive(Deserialize)]
struct Refused {
    error: Said,
}

#[derive(Deserialize)]
struct Said {
    message: String,
}

/// Why a call to the server did not succeed.
#[derive(Debug)]
pub enum Fail {
    /// An HTTP answer that is no success, and what it said.
    Http { status: u16, line: String },
    /// The server could not be reached.
    Offline(String),
    /// Anything else, in one line.
    Other(String),
}

/// The settings given in `initialize`, and the client that speaks to the server.
pub struct Server {
    guard: Guard,
    ticket: String,
    http: reqwest::Client,
}

impl Server {
    /// The server `STEERY_URL` and `STEERY_JOIN_TICKET` name; why not, in one line.
    pub fn new(settings: &BTreeMap<String, String>) -> Result<Self, String> {
        Self::with_policy(settings, Policy::from_env())
    }

    pub(crate) fn with_policy(
        settings: &BTreeMap<String, String>,
        policy: Policy,
    ) -> Result<Self, String> {
        let raw = settings
            .get("STEERY_URL")
            .map(|raw| raw.trim())
            .unwrap_or_default();
        if raw.is_empty() {
            return Err(
                "STEERY_URL is not set: member control hands it to a joined fleet".into(),
            );
        }
        let guard = Guard::new(raw, "STEERY_URL", policy)?;
        let ticket = settings
            .get("STEERY_JOIN_TICKET")
            .map(|ticket| ticket.trim().to_owned())
            .filter(|ticket| !ticket.is_empty())
            .ok_or("STEERY_JOIN_TICKET is not set: member control hands the active lease ticket to a joined fleet")?;
        let http = guard
            .client_builder()
            .connect_timeout(CONNECT)
            .timeout(CHANGE)
            .build()
            .map_err(|e| format!("the HTTP client: {}", chain(&e)))?;
        Ok(Self {
            guard,
            ticket,
            http,
        })
    }

    /// Network guard shared with WebSocket channel dials.
    pub fn guard(&self) -> &Guard {
        &self.guard
    }

    /// `path` under the server's root, with `query`.
    pub fn url(&self, path: &[&str], query: &[(&str, &str)]) -> Url {
        let mut url = self.guard.base_url().clone();
        if let Ok(mut segments) = url.path_segments_mut() {
            segments.pop_if_empty().extend(path);
        }
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        url
    }

    /// The `Authorization` header's value.
    pub fn bearer(&self) -> String {
        format!("Bearer {}", self.ticket)
    }

    /// Every host that joined the fleet.
    pub async fn hosts(&self) -> Result<Vec<JoinedHost>, Error> {
        let what = "list the joined hosts";
        let listed = async {
            let response = self
                .http
                .get(self.url(&["v1", "join", "hosts"], &[]))
                .header(reqwest::header::AUTHORIZATION, self.bearer())
                .send()
                .await
                .map_err(|e| sending(what, &e))?;
            let status = response.status();
            let body = read_bounded_body(what, response, HOSTS_BODY_MAX).await?;
            if !status.is_success() {
                return Err(Fail::Http {
                    status: status.as_u16(),
                    line: refused(what, status.as_u16(), &body),
                });
            }
            let hosts: Vec<JoinedHost> = serde_json::from_slice(&body)
                .map_err(|e| Fail::Other(format!("{what}: the server's answer: {e}")))?;
            if hosts.iter().any(|h| !valid_host_id(&h.host_id)) {
                return Err(Fail::Other(format!(
                    "{what}: server returned a host with a non-64-hex host_id"
                )));
            }
            Ok(hosts)
        };
        listed.await.map_err(|fail| self.refuse(fail))
    }

    /// The refusal `fail` is. The lease ticket refused is `refused`: it does not heal by
    /// waiting. The server down is a gateway answering for it as well as no answer at all,
    /// and a draining server's 503.
    pub fn refuse(&self, fail: Fail) -> Error {
        let (word, line) = match fail {
            Fail::Http { status: 404, line } => (refusal::NOT_FOUND, line),
            Fail::Http {
                status: 502..=504,
                line,
            }
            | Fail::Offline(line) => (refusal::OFFLINE, line),
            Fail::Http { line, .. } | Fail::Other(line) => (refusal::REFUSED, line),
        };
        Error::refused(word, self.line(&line))
    }

    /// One line for a person, never holding the relay ticket.
    pub fn line(&self, said: &str) -> String {
        let text = format!("Steery: {said}").replace(self.ticket.as_str(), "[redacted]");
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        if text.chars().count() > LINE {
            let mut cut: String = text.chars().take(LINE - 1).collect();
            cut.push('…');
            cut
        } else {
            text
        }
    }
}

/// Read an HTTP response body up to `max_bytes`, refusing oversized replies before buffering.
async fn read_bounded_body(
    what: &str,
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, Fail> {
    if let Some(len) = response.content_length()
        && len > max_bytes as u64
    {
        return Err(Fail::Other(format!(
            "{what}: server response exceeded {max_bytes} byte limit"
        )));
    }
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| sending(what, &e))? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(Fail::Other(format!(
                "{what}: server response exceeded {max_bytes} byte limit"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// `what` refused with HTTP `status`: the server's own message where it gave one.
pub fn refused(what: &str, status: u16, body: &[u8]) -> String {
    match serde_json::from_slice::<Refused>(body) {
        Ok(refused) => format!("{what}: {}", refused.error.message),
        Err(_) => format!("{what}: HTTP {status}"),
    }
}

/// A failure of `what` from the HTTP client.
fn sending(what: &str, error: &reqwest::Error) -> Fail {
    let line = format!("{what}: {}", chain(error));
    if error.is_connect() || error.is_timeout() {
        Fail::Offline(line)
    } else {
        Fail::Other(line)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_requires_join_ticket_and_refuses_legacy_steery_key() {
        let legacy = BTreeMap::from([
            ("STEERY_URL".to_owned(), "https://steery.dev".to_owned()),
            ("STEERY_KEY".to_owned(), "sk_legacy".to_owned()),
        ]);
        let err = Server::with_policy(&legacy, Policy::strict())
            .err()
            .expect("must refuse missing STEERY_JOIN_TICKET");
        assert!(err.contains("STEERY_JOIN_TICKET"), "{err}");
    }

    #[test]
    fn server_url_enforces_https_and_blocks_ssrf() {
        let with = |url: &str, policy: Policy| {
            let settings = BTreeMap::from([
                ("STEERY_URL".to_owned(), url.to_owned()),
                (
                    "STEERY_JOIN_TICKET".to_owned(),
                    "ticket-live-epoch".to_owned(),
                ),
            ]);
            Server::with_policy(&settings, policy)
        };
        assert!(with("https://steery.dev", Policy::strict()).is_ok());
        for bad in [
            "http://steery.dev",
            "http://127.0.0.1:8080",
            "https://169.254.169.254",
            "https://10.0.0.1",
            "wss://steery.dev",
        ] {
            assert!(with(bad, Policy::strict()).is_err(), "must reject {bad}");
        }
        assert!(with("http://127.0.0.1:8080", Policy::private()).is_ok());
        assert!(with("http://169.254.169.254", Policy::private()).is_err());
    }

    #[test]
    fn server_line_redacts_join_ticket() {
        let settings = BTreeMap::from([
            ("STEERY_URL".to_owned(), "https://steery.dev".to_owned()),
            (
                "STEERY_JOIN_TICKET".to_owned(),
                "secret-relay-ticket-xyz".to_owned(),
            ),
        ]);
        let server = Server::with_policy(&settings, Policy::strict()).unwrap();
        let line = server.line("bad header secret-relay-ticket-xyz");
        assert!(!line.contains("secret-relay-ticket-xyz"));
        assert!(line.contains("[redacted]"));
    }

    #[test]
    fn validates_joined_host_ids() {
        let good = "a".repeat(64);
        assert!(valid_host_id(&good));
        assert!(valid_host_id(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
        for bad in [
            "",
            "ci-runner-7",
            &"A".repeat(64),
            &"0".repeat(63),
            &"0".repeat(65),
            &format!("{}g", "0".repeat(63)),
            "../etc/passwd",
        ] {
            assert!(!valid_host_id(bad), "must reject {bad:?}");
        }
    }

    #[tokio::test]
    async fn hosts_refuses_oversized_response_body() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 1024];
            let _ = sock.read(&mut req).await;
            let body = vec![b' '; HOSTS_BODY_MAX + 64];
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(header.as_bytes()).await;
            let _ = sock.write_all(&body).await;
        });

        let settings = BTreeMap::from([
            ("STEERY_URL".to_owned(), format!("http://{addr}")),
            (
                "STEERY_JOIN_TICKET".to_owned(),
                "ticket-live-epoch".to_owned(),
            ),
        ]);
        let server = Server::with_policy(&settings, Policy::private()).unwrap();
        let err = server
            .hosts()
            .await
            .expect_err("must reject oversized host-list HTTP body");
        let msg = format!("{err:?}");
        assert!(msg.contains("byte limit"), "unexpected error: {msg}");
        let _ = server_task.await;
    }
}
