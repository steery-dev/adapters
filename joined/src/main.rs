//! Steery's adapter for hosts that join their fleet (`specs/JOINED-HOSTS.md` §4.2, §6.3 in
//! `steery-dev/server`; PROTOCOL.md §3.2, §5.2, §5.3).
//!
//! `adapters/joined` is a minimal plain byte pipe carrying zero private keys: it lists joined
//! hosts (`GET /v1/join/hosts`) by their 64-hex Ed25519 `host_id` and opens one WebSocket per
//! channel (`GET /v1/join/control?host=<host_id>`) using `STEERY_URL` and `STEERY_JOIN_TICKET`
//! handed in memory by member control. End-to-end raw-Ed25519 TLS 1.3 is terminated inside
//! `steery` on both ends. `hosts/ensure`, `start`, `stop` and `delete` are unimplemented
//! (`-32601`).

mod channel;
mod server;

use std::io;
use std::sync::{Arc, RwLock};

use serde_json::Value;
use steery_sdk::wire::hosts::{self, Named};
use steery_sdk::wire::{self, Empty};
use steery_sdk::{Error, Program, method, params as given, refusal, result};

use crate::channel::Channels;
use crate::server::{JoinedHost, Server, valid_host_id};

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let mut shared = None;
    let served = steery_sdk::serve(|notifier| {
        let channels = Arc::new(Channels::new(notifier));
        shared = Some(channels.clone());
        Joined {
            server: RwLock::new(Err("initialize comes first".into())),
            channels,
        }
    })
    .await;
    if let Some(channels) = shared {
        channels.shut().await;
    }
    served
}

/// The adapter: the server its settings name, and its open channels.
struct Joined {
    server: RwLock<Result<Arc<Server>, String>>,
    channels: Arc<Channels>,
}

impl Joined {
    /// The server, or the refusal its settings are.
    fn server(&self) -> Result<Arc<Server>, Error> {
        match &*self.server.read().unwrap_or_else(|e| e.into_inner()) {
            Ok(server) => Ok(server.clone()),
            Err(why) => Err(Error::refused(refusal::REFUSED, format!("Steery: {why}"))),
        }
    }
}

impl Program for Joined {
    fn initialize(&self, params: &wire::InitializeParams) -> Result<wire::Initialized, Error> {
        let protocol = steery_sdk::pick(&params.protocol).ok_or_else(|| {
            Error::invalid(format!(
                "this adapter speaks protocols {:?} only",
                steery_sdk::PROTOCOLS
            ))
        })?;
        *self.server.write().unwrap_or_else(|e| e.into_inner()) =
            Server::new(&params.settings).map(Arc::new);
        Ok(wire::Initialized {
            protocol,
            program: wire::ProgramInfo {
                id: "joined".parse().map_err(Error::invalid)?,
                kind: wire::Kind::Machine,
                release: env!("CARGO_PKG_VERSION").into(),
                label: "Your own hosts".into(),
                short: "J".into(),
                tint: None,
                mark: None,
            },
            harness: None,
            machine: Some(wire::Machine::Hosts(wire::HostFacts {
                keeps: wire::Survives::Filesystem,
                persist: None,
                idle: wire::Idle::None,
                optional: vec![wire::Optional::Keepalive],
                builds: false,
                channel: wire::Channel::Stream,
                os: wire::Os::Linux,
                unavailable: None,
            })),
            // `STEERY_URL` and `STEERY_JOIN_TICKET` are handed in memory by member control,
            // never typed: a declared setting is one a person is asked for.
            settings: Vec::new(),
        })
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value, Error> {
        match method {
            method::HOSTS_LIST => result(list(|| self.server(), given(params)?).await?),
            method::HOSTS_KEEPALIVE => result(keepalive(given(params)?)?),
            method::HOSTS_CHANNEL => {
                let asked = given(params)?;
                result(self.channels.channel(self.server()?, asked).await?)
            }
            method::STREAM_WRITE => result(self.channels.write(given(params)?).await?),
            method::STREAM_CLOSE => result(self.channels.close(given(params)?).await?),
            _ => Err(Error::Unknown),
        }
    }
}

/// The display-name label carried beside a joined host's cryptographic `host_id`.
const NAME_LABEL: &str = "name";

/// Map `/v1/join/hosts` entries into SDK `hosts::Host` records keyed by `host_id`.
fn map_hosts(joined: Vec<JoinedHost>, wanted_name: Option<&str>) -> hosts::Listed {
    let hosts = joined
        .into_iter()
        .filter(|joined| wanted_name.is_none_or(|name| name == joined.name))
        .map(|joined| hosts::Host {
            created_at: u64::try_from(joined.joined_at.timestamp_millis()).unwrap_or(0),
            state: if joined.online { "started" } else { "stopped" }.into(),
            labels: [(NAME_LABEL.to_owned(), joined.name)].into(),
            host: joined.host_id,
        })
        .collect();
    hosts::Listed { hosts }
}

/// Every host that joined, `started` while its signaling socket is open, else `stopped`; only
/// those carrying every label asked. A host carries only the `name` label, so a filter on any
/// other label (such as `steery-machine`) returns empty without querying the server.
async fn list(
    server: impl FnOnce() -> Result<Arc<Server>, Error>,
    asked: hosts::List,
) -> Result<hosts::Listed, Error> {
    let wanted = asked.labels.unwrap_or_default();
    if wanted.keys().any(|name| name != NAME_LABEL) {
        return Ok(hosts::Listed { hosts: Vec::new() });
    }
    let joined = server()?.hosts().await?;
    Ok(map_hosts(
        joined,
        wanted.get(NAME_LABEL).map(String::as_str),
    ))
}

/// Nothing to keep alive: a joined host's own system decides when it stops.
fn keepalive(asked: Named) -> Result<Empty, Error> {
    if !valid_host_id(&asked.host) {
        return Err(Error::invalid(
            "host must be a 64-character lowercase hex Ed25519 host_id",
        ));
    }
    Ok(Empty {})
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use chrono::{DateTime, Utc};
    use steery_sdk::Error;
    use steery_sdk::wire::hosts::{self, Named};

    use crate::server::JoinedHost;

    fn sample_time() -> DateTime<Utc> {
        DateTime::from_timestamp(1_700_000_000, 0).expect("valid timestamp")
    }

    #[tokio::test]
    async fn the_runtimes_label_lists_none_without_the_server() {
        let asked = hosts::List {
            labels: Some(BTreeMap::from([(
                "steery-machine".to_owned(),
                "0199".to_owned(),
            )])),
        };
        let listed = super::list(|| Err(Error::invalid("not asked")), asked)
            .await
            .unwrap();
        assert!(listed.hosts.is_empty());
    }

    #[tokio::test]
    async fn without_settings_a_list_is_refused() {
        let listed = super::list(
            || Err(Error::invalid("no server")),
            hosts::List { labels: None },
        )
        .await;
        assert!(listed.is_err());
    }

    #[test]
    fn list_maps_host_id_as_host_and_name_as_label() {
        let id1 = "a".repeat(64);
        let id2 = "b".repeat(64);
        let listed = super::map_hosts(
            vec![
                JoinedHost {
                    host_id: id1.clone(),
                    name: "runner-1".into(),
                    online: true,
                    joined_at: sample_time(),
                },
                JoinedHost {
                    host_id: id2.clone(),
                    name: "runner-2".into(),
                    online: false,
                    joined_at: sample_time(),
                },
            ],
            None,
        );
        assert_eq!(listed.hosts.len(), 2);
        assert_eq!(listed.hosts[0].host, id1);
        assert_eq!(listed.hosts[0].labels.get("name").map(String::as_str), Some("runner-1"));
        assert_eq!(listed.hosts[0].state, "started");
        assert_eq!(listed.hosts[1].host, id2);
        assert_eq!(listed.hosts[1].state, "stopped");

        let filtered = super::map_hosts(
            vec![
                JoinedHost {
                    host_id: id1.clone(),
                    name: "runner-1".into(),
                    online: true,
                    joined_at: sample_time(),
                },
                JoinedHost {
                    host_id: id2,
                    name: "runner-1".into(),
                    online: true,
                    joined_at: sample_time(),
                },
            ],
            Some("runner-1"),
        );
        // Two hosts sharing a display name coexist under distinct Ed25519 host_ids.
        assert_eq!(filtered.hosts.len(), 2);
    }

    #[test]
    fn keepalive_validates_host_id() {
        assert!(super::keepalive(Named { host: "f".repeat(64) }).is_ok());
        assert!(super::keepalive(Named { host: "runner-1".into() }).is_err());
    }
}
