//! The `stream` channel (`specs/JOINED-HOSTS.md` §4.2, §6.3; PROTOCOL.md §5.3): one dedicated
//! WebSocket per channel to `/v1/join/control?host=<host_id>`, which Steery's blind relay splices
//! 1:1 to the host's `/v1/join/channel?id=<channel_id>` socket. Binary frames carry opaque TLS
//! 1.3 ciphertext terminated inside `steery` on both ends; this adapter holds zero private keys.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt as _, StreamExt as _};
use steery_sdk::wire::Empty;
use steery_sdk::wire::hosts::{Channel, Reach, StreamClose, StreamClosed, StreamData, StreamWrite};
use steery_sdk::{Error, Notifier, method, refusal};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use crate::server::{CHANGE, Fail, Server, chain, refused, valid_host_id};

/// How long `stream/close` waits for the server to close the socket after asking it to.
const CLOSE_GRACE: Duration = Duration::from_secs(2);
/// Maximum WebSocket frame and message size (4 MiB, matching relay `FRAME_MAX`).
const WS_FRAME_MAX: usize = 4 * 1024 * 1024;

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(WS_FRAME_MAX))
        .max_frame_size(Some(WS_FRAME_MAX))
}

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// One open channel.
struct Open {
    stream: String,
    sink: tokio::sync::Mutex<SplitSink<Socket, Message>>,
    /// Set once `stream/closed` is sent.
    finished: AtomicBool,
    ended: watch::Sender<bool>,
    reader: Mutex<Option<AbortHandle>>,
}

impl Open {
    fn is_ended(&self) -> bool {
        *self.ended.borrow()
    }

    /// Wait until the channel ends, or `grace` has passed.
    async fn grace(&self, grace: Duration) {
        let mut ended = self.ended.subscribe();
        let _ = timeout(grace, ended.wait_for(|ended| *ended)).await;
    }

    /// Send `message` on the socket, within the runtime's bound.
    async fn send(&self, message: Message) -> Result<(), String> {
        let mut sink = self.sink.lock().await;
        match timeout(CHANGE, sink.send(message)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(chain(&e)),
            Err(_) => Err("the socket took nothing in time".into()),
        }
    }
}

/// Every open channel, by its stream id.
pub struct Channels {
    notifier: Notifier,
    open: Mutex<HashMap<String, Arc<Open>>>,
    next: AtomicU64,
}

impl Channels {
    pub fn new(notifier: Notifier) -> Self {
        Self {
            notifier,
            open: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
        }
    }

    fn opened(&self, stream: &str) -> Result<Arc<Open>, Error> {
        self.open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(stream)
            .cloned()
            .ok_or_else(|| {
                Error::refused(
                    refusal::NOT_FOUND,
                    format!("Steery: no open channel {stream}"),
                )
            })
    }

    /// `hosts/channel`: one dedicated WebSocket spliced to the host's `/v1/join/channel`.
    pub async fn channel(
        self: &Arc<Self>,
        server: Arc<Server>,
        asked: Channel,
    ) -> Result<Reach, Error> {
        if !valid_host_id(&asked.host) {
            return Err(Error::invalid(
                "host must be a 64-character lowercase hex Ed25519 host_id",
            ));
        }
        let socket = join(&server, &asked.host)
            .await
            .map_err(|fail| server.refuse(fail))?;
        let stream = format!(
            "{}#{}",
            asked.host,
            self.next.fetch_add(1, Ordering::Relaxed)
        );
        let (sink, source) = socket.split();
        let open = Arc::new(Open {
            stream: stream.clone(),
            sink: tokio::sync::Mutex::new(sink),
            finished: AtomicBool::new(false),
            ended: watch::channel(false).0,
            reader: Mutex::new(None),
        });
        self.open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(stream.clone(), open.clone());
        // The runtime runs on one thread, and the SDK writes this call's answer before this
        // task yields again: the reader, spawned here, sends nothing before the runtime
        // has the stream's id.
        let reader = tokio::spawn(self.clone().read(open.clone(), source));
        *open.reader.lock().unwrap_or_else(|e| e.into_inner()) = Some(reader.abort_handle());
        Ok(Reach::Stream { stream })
    }

    /// Read the socket until it closes: opaque ciphertext frames back to `steery`.
    async fn read(self: Arc<Self>, open: Arc<Open>, mut source: SplitStream<Socket>) {
        while let Some(message) = source.next().await {
            match message {
                Ok(Message::Binary(bytes)) if !bytes.is_empty() => self.notifier.notify(
                    method::STREAM_DATA,
                    json(StreamData {
                        stream: open.stream.clone(),
                        bytes: STANDARD.encode(&bytes),
                    }),
                ),
                Ok(Message::Close(frame)) => {
                    if let Some(frame) = frame.filter(|frame| !frame.reason.is_empty()) {
                        eprintln!(
                            "[{}] the server closed the channel: {}",
                            open.stream, frame.reason
                        );
                    }
                    break;
                }
                Ok(_) => {}
                Err(e) => {
                    eprintln!("[{}] socket: {}", open.stream, chain(&e));
                    break;
                }
            }
        }
        self.finish(&open);
    }

    /// The channel ended: forget it and say so, once.
    fn finish(&self, open: &Open) {
        if open.finished.swap(true, Ordering::SeqCst) {
            return;
        }
        self.open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&open.stream);
        self.notifier.notify(
            method::STREAM_CLOSED,
            json(StreamClosed {
                stream: open.stream.clone(),
                exit: None,
            }),
        );
        open.ended.send_replace(true);
    }

    /// `stream/write`: forward opaque ciphertext bytes onto this channel's WebSocket.
    pub async fn write(&self, asked: StreamWrite) -> Result<Empty, Error> {
        let open = self.opened(&asked.stream)?;
        let bytes = STANDARD
            .decode(asked.bytes.as_bytes())
            .map_err(|_| Error::invalid("bytes must be base64"))?;
        if open.is_ended() {
            return Err(closing());
        }
        open.send(Message::Binary(bytes.into()))
            .await
            .map_err(|_| closing())?;
        Ok(Empty {})
    }

    /// `stream/close`: close this channel's WebSocket, which closes the server's splice to the
    /// host's channel WebSocket.
    pub async fn close(&self, asked: StreamClose) -> Result<Empty, Error> {
        let open = self.opened(&asked.stream)?;
        if !open.is_ended() {
            let frame = CloseFrame {
                code: CloseCode::Normal,
                reason: "closed by steery".into(),
            };
            let _ = open.send(Message::Close(Some(frame))).await;
            open.grace(CLOSE_GRACE).await;
        }
        if !open.is_ended() {
            if let Some(reader) = open.reader.lock().unwrap_or_else(|e| e.into_inner()).take() {
                reader.abort();
            }
            self.finish(&open);
        }
        Ok(Empty {})
    }

    /// The runtime said shutdown: close every socket still open.
    pub async fn shut(&self) {
        let open: Vec<Arc<Open>> = self
            .open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for open in open {
            let frame = CloseFrame {
                code: CloseCode::Away,
                reason: "steery adapter shut down".into(),
            };
            let mut sink = open.sink.lock().await;
            let _ = timeout(
                Duration::from_secs(1),
                sink.send(Message::Close(Some(frame))),
            )
            .await;
        }
    }
}

/// Open `/v1/join/control?host=<host_id>` using the active `BridgeLeader` lease's `relay_ticket`.
/// The server refuses `409` with why for a host whose signaling socket is not open now.
async fn join(server: &Server, host_id: &str) -> Result<Socket, Fail> {
    let what = "reach the host";
    let mut url = server.url(&["v1", "join", "control"], &[("host", host_id)]);
    let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
    url.set_scheme(scheme)
        .map_err(|()| Fail::Other(format!("{what}: no WebSocket URL for {url}")))?;
    let mut request = url
        .as_str()
        .into_client_request()
        .map_err(|e| Fail::Other(format!("{what}: {}", chain(&e))))?;
    let bearer = HeaderValue::from_str(&server.bearer())
        .map_err(|_| Fail::Other(format!("{what}: STEERY_JOIN_TICKET is no header value")))?;
    request
        .headers_mut()
        .insert(tungstenite::http::header::AUTHORIZATION, bearer);
    match timeout(CHANGE, async {
        let tcp = server
            .guard()
            .connect_ws(&url, "STEERY_URL")
            .await
            .map_err(|e| Fail::Offline(format!("{what}: {e}")))?;
        tokio_tungstenite::client_async_tls_with_config(request, tcp, Some(ws_config()), None)
            .await
            .map(|(socket, _)| socket)
            .map_err(|e| socket_fail(what, &e))
    })
    .await
    {
        Ok(result) => result,
        Err(_) => Err(Fail::Offline(format!(
            "{what}: the server said nothing in time"
        ))),
    }
}

fn socket_fail(what: &str, error: &tungstenite::Error) -> Fail {
    match error {
        tungstenite::Error::Http(response) => {
            let status = response.status().as_u16();
            let line = refused(what, status, response.body().as_deref().unwrap_or_default());
            match status {
                // The host is not joined now: out of reach until its system starts it.
                409 => Fail::Offline(line),
                _ => Fail::Http { status, line },
            }
        }
        tungstenite::Error::Io(_) | tungstenite::Error::ConnectionClosed => {
            Fail::Offline(format!("{what}: {}", chain(error)))
        }
        _ => Fail::Other(format!("{what}: {}", chain(error))),
    }
}

fn closing() -> Error {
    Error::refused(refusal::OFFLINE, "Steery: the channel is closing")
}

fn json<T: serde::Serialize>(value: T) -> serde_json::Value {
    serde_json::to_value(value).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ws_config_bounds_message_and_frame_size_to_4_mib() {
        let cfg = ws_config();
        assert_eq!(cfg.max_message_size, Some(WS_FRAME_MAX));
        assert_eq!(cfg.max_frame_size, Some(WS_FRAME_MAX));

        // Prove a live client rejects a single binary message exceeding 4 MiB.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let oversized = vec![0xABu8; WS_FRAME_MAX + 1];
            let _ = ws.send(Message::Binary(oversized.into())).await;
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let url = format!("ws://{addr}/v1/join/control");
        let (mut client, _) =
            tokio_tungstenite::client_async_with_config(url, tcp, Some(ws_config()))
                .await
                .unwrap();
        let got = client.next().await.expect("expected error frame");
        assert!(
            matches!(got, Err(tungstenite::Error::Capacity(_))),
            "oversized WS message must fail with Capacity error, got: {got:?}"
        );
        drop(client);
        let _ = server_task.await;
    }
}
