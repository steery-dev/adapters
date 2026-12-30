//! The `stream` channel (PROTOCOL.md §5.3): a pipe-mode PTY session in execd running the
//! command, joined over its WebSocket (`components/execd/pkg/web/model/pty_ws.go`).
//! Standard output goes to the runtime as `stream/data`; standard error goes to this
//! adapter's log; `stream/closed` carries the exit code.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt as _, StreamExt as _};
use serde::Deserialize;
use serde_json::json;
use steery_sdk::wire::Empty;
use steery_sdk::wire::hosts::{
    Channel, Reach, StreamClose, StreamClosed, StreamData, StreamWrite,
};
use steery_sdk::{Error, Notifier, method, refusal};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::http::{HeaderName, HeaderValue};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use steery_adapter_netguard::{Guard, WS_FRAME_MAX};

use crate::provider::{CHANGE, Execd, Fail, Provider, SessionId, chain};

/// How long `stream/close` gives the command at each step before the next.
const CLOSE_GRACE: Duration = Duration::from_secs(2);
/// Maximum number of binary messages buffered before execd sends `connected`.
const EARLY_FRAME_MAX: usize = 64;
/// Maximum total bytes of binary messages buffered before execd sends `connected` (4 MiB).
const EARLY_BYTES_MAX: usize = WS_FRAME_MAX;
/// Maximum total WebSocket frames read before execd sends `connected`.
const EARLY_HANDSHAKE_FRAMES_MAX: usize = 128;

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(WS_FRAME_MAX))
        .max_frame_size(Some(WS_FRAME_MAX))
}

// execd's binary frames: the first byte says which stream the rest is.
const BIN_STDIN: u8 = 0x00;
const BIN_STDOUT: u8 = 0x01;
const BIN_STDERR: u8 = 0x02;
/// Output written before this socket joined, after an 8-byte offset.
const BIN_REPLAY: u8 = 0x03;

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// execd's JSON frames, as far as the adapter reads them.
#[derive(Deserialize)]
struct ServerFrame {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

impl ServerFrame {
    fn said(&self) -> String {
        let code = self.code.as_deref().unwrap_or("error");
        match self.error.as_deref().filter(|error| !error.is_empty()) {
            Some(error) => format!("execd: {code}: {error}"),
            None => format!("execd: {code}"),
        }
    }
}

/// One open channel.
struct Open {
    /// Adapter-local monotonic stream id returned to the runtime and keyed in `Channels.open`.
    stream: String,
    /// Validated execd-remote PTY session id, used only for execd API calls (`delete_pty`).
    session: SessionId,
    provider: Arc<Provider>,
    execd: Execd,
    sink: tokio::sync::Mutex<SplitSink<Socket, Message>>,
    exit: Mutex<Option<i32>>,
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

/// Sink for adapter-to-runtime JSON-RPC notifications (zero-cost wrapper in production).
enum Emit {
    Runtime(Notifier),
    #[cfg(test)]
    Capture(tokio::sync::mpsc::UnboundedSender<(String, serde_json::Value)>),
}

impl Emit {
    fn notify(&self, method: &str, params: serde_json::Value) {
        match self {
            Self::Runtime(notifier) => notifier.notify(method, params),
            #[cfg(test)]
            Self::Capture(tx) => {
                let _ = tx.send((method.to_owned(), params));
            }
        }
    }
}

/// Every open channel, keyed by its adapter-local monotonic stream id.
pub struct Channels {
    notifier: Emit,
    open: Mutex<HashMap<String, Arc<Open>>>,
    next: AtomicU64,
}

impl Channels {
    pub fn new(notifier: Notifier) -> Self {
        Self {
            notifier: Emit::Runtime(notifier),
            open: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
        }
    }

    #[cfg(test)]
    fn for_test() -> (
        Arc<Self>,
        tokio::sync::mpsc::UnboundedReceiver<(String, serde_json::Value)>,
    ) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        (
            Arc::new(Self {
                notifier: Emit::Capture(tx),
                open: Mutex::new(HashMap::new()),
                next: AtomicU64::new(1),
            }),
            rx,
        )
    }

    fn opened(&self, stream: &str) -> Result<Arc<Open>, Error> {
        self.open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(stream)
            .cloned()
            .ok_or_else(|| {
                Error::refused(
                    refusal::Word::Gone,
                    format!("OpenSandbox: no open channel {stream}"),
                )
            })
    }

    /// `hosts/channel`: open a PTY session running `command` and join it.
    pub async fn channel(
        self: &Arc<Self>,
        provider: Arc<Provider>,
        asked: Channel,
    ) -> Result<Reach, Error> {
        if asked.host.is_empty() {
            return Err(Error::invalid("host must be a non-empty string"));
        }
        if asked.command.is_empty() {
            return Err(Error::invalid(
                "command must be a non-empty list of strings",
            ));
        }
        let command = asked
            .command
            .iter()
            .map(|arg| quote(arg))
            .collect::<Vec<_>>()
            .join(" ");
        let execd = provider
            .execd(&asked.host)
            .await
            .map_err(|fail| provider.refuse(fail, refusal::Word::Unclassified))?;
        let session = provider
            .open_pty(&execd, &command)
            .await
            .map_err(|fail| provider.refuse(fail, refusal::Word::Unclassified))?;
        let (socket, early) = match join(&execd, &session, provider.guard()).await {
            Ok(joined) => joined,
            Err(fail) => {
                let _ = provider.delete_pty(&execd, &session).await;
                return Err(provider.refuse(fail, refusal::Word::Unclassified));
            }
        };
        let stream = format!(
            "{}#{}",
            asked.host,
            self.next.fetch_add(1, Ordering::Relaxed)
        );
        let (sink, source) = socket.split();
        let open = Arc::new(Open {
            stream: stream.clone(),
            session,
            provider,
            execd,
            sink: tokio::sync::Mutex::new(sink),
            exit: Mutex::new(None),
            finished: AtomicBool::new(false),
            ended: watch::channel(false).0,
            reader: Mutex::new(None),
        });
        let replaced = self
            .open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(stream.clone(), open.clone());
        debug_assert!(replaced.is_none(), "monotonic stream id collided: {stream}");
        // The runtime runs on one thread, and the SDK writes this call's answer before this
        // task yields again: the reader, spawned here, sends nothing before the runtime
        // has the stream's id.
        let reader = tokio::spawn(self.clone().read(open.clone(), source, early));
        *open.reader.lock().unwrap_or_else(|e| e.into_inner()) = Some(reader.abort_handle());
        Ok(Reach::Stream { stream })
    }

    /// Read the socket until it closes: output to the runtime, errors to the log.
    async fn read(
        self: Arc<Self>,
        open: Arc<Open>,
        mut source: SplitStream<Socket>,
        early: Vec<Message>,
    ) {
        for message in early {
            self.take(&open, message);
        }
        while let Some(message) = source.next().await {
            match message {
                Ok(Message::Close(_)) => break,
                Ok(message) => self.take(&open, message),
                Err(e) => {
                    eprintln!("[{}] execd socket: {}", open.stream, chain(&e));
                    break;
                }
            }
        }
        self.finish(&open);
    }

    /// One message from execd.
    fn take(&self, open: &Open, message: Message) {
        match message {
            Message::Text(text) => {
                let Ok(frame) = serde_json::from_str::<ServerFrame>(&text) else {
                    return;
                };
                match frame.kind.as_str() {
                    "exit" => {
                        // execd says -1 for a command a signal ended: it has no exit code.
                        *open.exit.lock().unwrap_or_else(|e| e.into_inner()) =
                            frame.exit_code.filter(|code| *code >= 0);
                    }
                    "error" => eprintln!("[{}] {}", open.stream, frame.said()),
                    _ => {}
                }
            }
            Message::Binary(bytes) => {
                let Some((&kind, rest)) = bytes.split_first() else {
                    return;
                };
                let payload = match kind {
                    BIN_REPLAY => rest.get(8..).unwrap_or_default(),
                    _ => rest,
                };
                if payload.is_empty() {
                    return;
                }
                match kind {
                    BIN_STDOUT | BIN_REPLAY => self.notifier.notify(
                        method::STREAM_DATA,
                        json(StreamData {
                            stream: open.stream.clone(),
                            bytes: STANDARD.encode(payload),
                        }),
                    ),
                    BIN_STDERR => eprintln!(
                        "[{}] {}",
                        open.stream,
                        String::from_utf8_lossy(payload).trim_end()
                    ),
                    _ => {}
                }
            }
            _ => {}
        }
    }

    /// The channel ended: forget it and say so, once.
    fn finish(&self, open: &Open) {
        if open.finished.swap(true, Ordering::SeqCst) {
            return;
        }
        {
            let mut channels = self.open.lock().unwrap_or_else(|e| e.into_inner());
            if channels
                .get(&open.stream)
                .is_some_and(|known| std::ptr::eq(Arc::as_ptr(known), open))
            {
                channels.remove(&open.stream);
            }
        }
        let exit = *open.exit.lock().unwrap_or_else(|e| e.into_inner());
        self.notifier.notify(
            method::STREAM_CLOSED,
            json(StreamClosed {
                stream: open.stream.clone(),
                exit,
            }),
        );
        open.ended.send_replace(true);
    }

    /// `stream/write`: hand the bytes to the command's standard input.
    pub async fn write(&self, asked: StreamWrite) -> Result<Empty, Error> {
        let open = self.opened(&asked.stream)?;
        let bytes = STANDARD
            .decode(asked.bytes.as_bytes())
            .map_err(|_| Error::invalid("bytes must be base64"))?;
        if open.is_ended() {
            return Err(closing());
        }
        let mut frame = Vec::with_capacity(1 + bytes.len());
        frame.push(BIN_STDIN);
        frame.extend_from_slice(&bytes);
        open.send(Message::Binary(frame.into()))
            .await
            .map_err(|_| closing())?;
        Ok(Empty {})
    }

    /// `stream/close`: end the channel. execd's frames have no way to close only standard
    /// input, so the command is sent SIGHUP, as a terminal's closing would; whatever still
    /// runs after a grace is ended with the session, and then the socket is closed.
    pub async fn close(&self, asked: StreamClose) -> Result<Empty, Error> {
        let open = self.opened(&asked.stream)?;
        if !open.is_ended() {
            let signal = json!({ "type": "signal", "signal": "SIGHUP" }).to_string();
            if open.send(Message::text(signal)).await.is_ok() {
                open.grace(CLOSE_GRACE).await;
            }
        }
        if let Err(fail) = open.provider.delete_pty(&open.execd, &open.session).await
            && !fail.is_not_found()
        {
            let line = open.provider.line(fail.said());
            eprintln!("[{}] {line}", open.stream);
        }
        open.grace(CLOSE_GRACE).await;
        if !open.is_ended() {
            let frame = CloseFrame {
                code: CloseCode::Normal,
                reason: "closed by steery".into(),
            };
            let _ = open.send(Message::Close(Some(frame))).await;
            open.grace(CLOSE_GRACE).await;
        }
        if !open.is_ended() {
            // execd never answered the close: the socket is dropped with its reader.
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

/// Join the session's WebSocket and wait for execd's `connected`; binary frames that came
/// first are kept for the reader.
async fn join(
    execd: &Execd,
    session: &SessionId,
    guard: &Guard,
) -> Result<(Socket, Vec<Message>), Fail> {
    let what = "join pty session";
    let mut url = execd.url(&["pty", session.as_str(), "ws"]);
    let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
    url.set_scheme(scheme)
        .map_err(|()| Fail::Other(format!("{what}: no WebSocket URL for {url}")))?;
    url.query_pairs_mut().append_pair("pty", "0");
    let mut request = url
        .as_str()
        .into_client_request()
        .map_err(|e| Fail::Other(format!("{what}: {}", chain(&e))))?;
    for (name, value) in execd.headers() {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| Fail::Other(format!("{what}: the endpoint names a bad header")))?;
        let value = HeaderValue::from_str(value)
            .map_err(|_| Fail::Other(format!("{what}: the endpoint names a bad header")))?;
        request.headers_mut().insert(name, value);
    }
    let joined = timeout(CHANGE, async {
        let tcp = guard
            .connect_ws(&url, "execd WebSocket URL")
            .await
            .map_err(|e| Fail::Offline(format!("{what}: {e}")))?;
        let (mut socket, _) =
            tokio_tungstenite::client_async_tls_with_config(request, tcp, Some(ws_config()), None)
                .await
                .map_err(|e| socket_fail(what, &e))?;
        let early = read_connected(&mut socket, what).await?;
        Ok((socket, early))
    })
    .await;
    joined.unwrap_or_else(|_| Err(Fail::Offline(format!("{what}: execd said nothing in time"))))
}

/// Reads frames until execd sends `connected`, bounding early buffered binary output and total
/// pre-connected frames so a compromised execd cannot OOM or spin the adapter.
async fn read_connected<S>(
    socket: &mut WebSocketStream<S>,
    what: &str,
) -> Result<Vec<Message>, Fail>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut early = Vec::new();
    let mut early_bytes = 0usize;
    let mut seen_frames = 0usize;
    loop {
        let message = match socket.next().await {
            Some(Ok(message)) => message,
            Some(Err(e)) => return Err(socket_fail(what, &e)),
            None => {
                return Err(Fail::Other(format!(
                    "{what}: execd closed the channel before it was joined"
                )));
            }
        };
        match message {
            Message::Text(text) => {
                if let Ok(frame) = serde_json::from_str::<ServerFrame>(&text) {
                    match frame.kind.as_str() {
                        "connected" => return Ok(early),
                        "error" => return Err(Fail::Other(format!("{what}: {}", frame.said()))),
                        _ => {}
                    }
                }
            }
            Message::Close(frame) => {
                let why = frame
                    .map(|frame| format!(" ({} {})", u16::from(frame.code), frame.reason))
                    .unwrap_or_default();
                return Err(Fail::Other(format!(
                    "{what}: execd closed the channel before it was joined{why}"
                )));
            }
            Message::Binary(bytes) => {
                let next_bytes = early_bytes.saturating_add(bytes.len());
                if early.len() >= EARLY_FRAME_MAX || next_bytes > EARLY_BYTES_MAX {
                    return Err(Fail::Other(format!(
                        "{what}: execd buffered too much data before connected"
                    )));
                }
                early_bytes = next_bytes;
                early.push(Message::Binary(bytes));
            }
            _ => {}
        }
        seen_frames += 1;
        if seen_frames > EARLY_HANDSHAKE_FRAMES_MAX {
            return Err(Fail::Other(format!(
                "{what}: execd sent too many frames before connected"
            )));
        }
    }
}

fn socket_fail(what: &str, error: &tungstenite::Error) -> Fail {
    match error {
        tungstenite::Error::Http(response) => Fail::Http {
            status: response.status().as_u16(),
            line: format!("{what}: HTTP {}", response.status()),
        },
        tungstenite::Error::Io(_) | tungstenite::Error::ConnectionClosed => {
            Fail::Offline(format!("{what}: {}", chain(error)))
        }
        _ => Fail::Other(format!("{what}: {}", chain(error))),
    }
}

fn closing() -> Error {
    Error::refused(refusal::Word::Offline, "OpenSandbox: the channel is closing")
}

fn json<T: serde::Serialize>(value: T) -> serde_json::Value {
    serde_json::to_value(value).unwrap_or_default()
}

/// One argument as a POSIX shell reads it back.
fn quote(arg: &str) -> String {
    let plain = !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_/.:=@%+,-".contains(&b));
    if plain {
        arg.to_owned()
    } else {
        format!("'{}'", arg.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_read_back_as_given() {
        assert_eq!(quote("steery"), "steery");
        assert_eq!(quote("/usr/bin/x=1"), "/usr/bin/x=1");
        assert_eq!(quote(""), "''");
        assert_eq!(quote("a b"), "'a b'");
        assert_eq!(quote("it's"), r"'it'\''s'");
        assert_eq!(quote("$HOME"), "'$HOME'");
    }

    async fn connect_mock_execd(
        messages: Vec<Message>,
    ) -> (WebSocketStream<TcpStream>, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            for msg in messages {
                if ws.send(msg).await.is_err() {
                    break;
                }
            }
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let url = format!("ws://{addr}/pty/s1/ws?pty=0");
        let (client, _) =
            tokio_tungstenite::client_async_with_config(url, tcp, Some(ws_config()))
                .await
                .unwrap();
        (client, server_task)
    }

    #[tokio::test]
    async fn ws_config_rejects_oversized_frame() {
        let cfg = ws_config();
        assert_eq!(cfg.max_message_size, Some(WS_FRAME_MAX));
        assert_eq!(cfg.max_frame_size, Some(WS_FRAME_MAX));

        let (mut client, server) =
            connect_mock_execd(vec![Message::Binary(vec![0xABu8; WS_FRAME_MAX + 1].into())]).await;
        let err = read_connected(&mut client, "join pty session")
            .await
            .unwrap_err();
        assert!(
            err.said().contains("too long") || err.said().contains("Space") || err.said().contains("capacity") || err.said().contains("limit") || err.said().contains("maximum"),
            "oversized WS frame must fail with capacity error, got: {}",
            err.said()
        );
        drop(client);
        let _ = server.await;
    }

    #[tokio::test]
    async fn read_connected_bounds_early_binary_bytes_and_frame_counts() {
        // Valid early output followed by connected succeeds.
        let (mut client, server) = connect_mock_execd(vec![
            Message::Binary(vec![BIN_STDOUT, b'o', b'k'].into()),
            Message::text(r#"{"type":"connected"}"#),
        ])
        .await;
        let early = read_connected(&mut client, "join pty session")
            .await
            .unwrap();
        assert_eq!(early.len(), 1);
        drop(client);
        let _ = server.await;

        // Early binary bytes exceeding EARLY_BYTES_MAX are rejected even when each frame <= 4 MiB.
        let half_plus = (EARLY_BYTES_MAX / 2) + 1;
        let (mut client, server) = connect_mock_execd(vec![
            Message::Binary(vec![BIN_STDOUT; half_plus].into()),
            Message::Binary(vec![BIN_STDOUT; half_plus].into()),
            Message::text(r#"{"type":"connected"}"#),
        ])
        .await;
        let err = read_connected(&mut client, "join pty session")
            .await
            .unwrap_err();
        assert!(err.said().contains("too much data"), "{}", err.said());
        drop(client);
        let _ = server.await;

        // Early binary frame count exceeding EARLY_FRAME_MAX is rejected.
        let mut many_bin: Vec<Message> = (0..=EARLY_FRAME_MAX)
            .map(|_| Message::Binary(vec![BIN_STDOUT, b'a'].into()))
            .collect();
        many_bin.push(Message::text(r#"{"type":"connected"}"#));
        let (mut client, server) = connect_mock_execd(many_bin).await;
        let err = read_connected(&mut client, "join pty session")
            .await
            .unwrap_err();
        assert!(err.said().contains("too much data"), "{}", err.said());
        drop(client);
        let _ = server.await;

        // Excessive non-connected text frames are rejected.
        let mut many_text: Vec<Message> = (0..=EARLY_HANDSHAKE_FRAMES_MAX + 1)
            .map(|_| Message::text(r#"{"type":"noop"}"#))
            .collect();
        many_text.push(Message::text(r#"{"type":"connected"}"#));
        let (mut client, server) = connect_mock_execd(many_text).await;
        let err = read_connected(&mut client, "join pty session")
            .await
            .unwrap_err();
        assert!(err.said().contains("too many frames"), "{}", err.said());
        drop(client);
        let _ = server.await;
    }

    /// Spawns a mock execd HTTP+WebSocket server that always returns `session_id` on
    /// `POST /pty`, echoes `BIN_STDIN` bytes prefixed with `tag` as `BIN_STDOUT`, records
    /// received stdin chunks, and records `DELETE` request paths.
    async fn spawn_mock_execd(
        session_id: &'static str,
        tag: u8,
    ) -> (
        String,
        tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
        Arc<Mutex<Vec<String>>>,
    ) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stdin_tx, stdin_rx) = tokio::sync::mpsc::unbounded_channel();
        let deleted = Arc::new(Mutex::new(Vec::new()));
        let deleted_log = Arc::clone(&deleted);

        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let mut peek = [0u8; 256];
                let Ok(n) = tcp.peek(&mut peek).await else {
                    continue;
                };
                let head = String::from_utf8_lossy(&peek[..n]);
                let first_line = head.lines().next().unwrap_or_default().to_owned();
                if first_line.starts_with("GET /pty/") {
                    let tx = stdin_tx.clone();
                    tokio::spawn(async move {
                        let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else {
                            return;
                        };
                        let _ = ws.send(Message::text(r#"{"type":"connected"}"#)).await;
                        while let Some(Ok(msg)) = ws.next().await {
                            match msg {
                                Message::Binary(bytes) if bytes.first() == Some(&BIN_STDIN) => {
                                    let data = bytes[1..].to_vec();
                                    let _ = tx.send(data.clone());
                                    let mut out = Vec::with_capacity(2 + data.len());
                                    out.push(BIN_STDOUT);
                                    out.push(tag);
                                    out.extend_from_slice(&data);
                                    let _ = ws.send(Message::Binary(out.into())).await;
                                }
                                Message::Text(text) if text.contains("SIGHUP") => {
                                    let _ = ws
                                        .send(Message::text(r#"{"type":"exit","exit_code":0}"#))
                                        .await;
                                    let _ = ws.send(Message::Close(None)).await;
                                    break;
                                }
                                Message::Close(_) => break,
                                _ => {}
                            }
                        }
                    });
                } else {
                    // Drain request headers + body for POST /pty or DELETE /pty/<id>.
                    let mut req = Vec::new();
                    let mut buf = [0u8; 4096];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tcp.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => req.extend_from_slice(&buf[..read]),
                        }
                    }
                    let req_line = String::from_utf8_lossy(&req)
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .to_owned();
                    let body = if req_line.starts_with("POST /pty ") {
                        format!(r#"{{"session_id":"{session_id}"}}"#)
                    } else if req_line.starts_with("DELETE ") {
                        if let Some(path) = req_line.split_whitespace().nth(1) {
                            deleted_log.lock().unwrap().push(path.to_owned());
                        }
                        "{}".to_owned()
                    } else {
                        "{}".to_owned()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tcp.write_all(resp.as_bytes()).await;
                }
            }
        });

        (format!("http://{addr}"), stdin_rx, deleted)
    }

    #[tokio::test]
    async fn colliding_remote_session_ids_cannot_hijack_or_spoof_across_sandboxes() {
        use std::collections::BTreeMap;
        use steery_adapter_netguard::Policy;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        // Two distinct sandboxes both return the exact same remote execd session_id.
        let (execd_a, mut stdin_a, deleted_a) = spawn_mock_execd("shared-pty-id", b'A').await;
        let (execd_b, mut stdin_b, deleted_b) = spawn_mock_execd("shared-pty-id", b'B').await;

        // Lifecycle server routing /v1/sandboxes/sb-a and /v1/sandboxes/sb-b to their execds.
        let lifecycle = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lifecycle_url = format!("http://{}", lifecycle.local_addr().unwrap());
        let (ep_a, ep_b) = (execd_a.clone(), execd_b.clone());
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = lifecycle.accept().await {
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => req.extend_from_slice(&buf[..read]),
                    }
                }
                let line = String::from_utf8_lossy(&req)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                let endpoint = if line.contains("/sandboxes/sb-a/") {
                    &ep_a
                } else {
                    &ep_b
                };
                let body = format!(r#"{{"endpoint":"{endpoint}"}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let settings = BTreeMap::from([("OPENSANDBOX_URL".to_owned(), lifecycle_url)]);
        let provider = Arc::new(Provider::with_policy(&settings, Policy::private()).unwrap());
        let (channels, mut events) = Channels::for_test();

        let Reach::Stream { stream: stream_a } = channels
            .channel(
                Arc::clone(&provider),
                Channel {
                    host: "sb-a".into(),
                    command: vec!["cat".into()],
                },
            )
            .await
            .unwrap()
        else {
            panic!("expected stream for sb-a");
        };
        let Reach::Stream { stream: stream_b } = channels
            .channel(
                Arc::clone(&provider),
                Channel {
                    host: "sb-b".into(),
                    command: vec!["cat".into()],
                },
            )
            .await
            .unwrap()
        else {
            panic!("expected stream for sb-b");
        };

        assert_eq!(stream_a, "sb-a#1");
        assert_eq!(stream_b, "sb-b#2");
        assert_ne!(stream_a, "shared-pty-id");
        assert_ne!(stream_b, "shared-pty-id");

        // Writes route strictly to each sandbox's own WebSocket, never hijacked by collision.
        channels
            .write(StreamWrite {
                stream: stream_a.clone(),
                bytes: STANDARD.encode(b"for-a"),
            })
            .await
            .unwrap();
        channels
            .write(StreamWrite {
                stream: stream_b.clone(),
                bytes: STANDARD.encode(b"for-b"),
            })
            .await
            .unwrap();
        assert_eq!(stdin_a.recv().await.unwrap(), b"for-a");
        assert_eq!(stdin_b.recv().await.unwrap(), b"for-b");

        // Responses carry each sandbox's own adapter-local stream id.
        let mut got_data = HashMap::new();
        for _ in 0..2 {
            let (kind, params) = timeout(Duration::from_secs(5), events.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(kind, method::STREAM_DATA);
            let s = params["stream"].as_str().unwrap().to_owned();
            let bytes = STANDARD.decode(params["bytes"].as_str().unwrap()).unwrap();
            got_data.insert(s, bytes);
        }
        assert_eq!(got_data.get("sb-a#1").map(Vec::as_slice), Some(&b"Afor-a"[..]));
        assert_eq!(got_data.get("sb-b#2").map(Vec::as_slice), Some(&b"Bfor-b"[..]));

        // Closing sb-a deletes the remote execd session_id on sb-a only, leaving sb-b intact.
        channels
            .close(StreamClose {
                stream: stream_a.clone(),
            })
            .await
            .unwrap();
        let (closed_kind, closed_params) = timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(closed_kind, method::STREAM_CLOSED);
        assert_eq!(closed_params["stream"], "sb-a#1");
        assert_eq!(closed_params["exit"], 0);
        assert_eq!(*deleted_a.lock().unwrap(), vec!["/pty/shared-pty-id"]);
        assert!(deleted_b.lock().unwrap().is_empty());

        // sb-b remains open and unaffected after sb-a closed.
        channels
            .write(StreamWrite {
                stream: stream_b.clone(),
                bytes: STANDARD.encode(b"still-b"),
            })
            .await
            .unwrap();
        assert_eq!(stdin_b.recv().await.unwrap(), b"still-b");
        let (kind, params) = timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(kind, method::STREAM_DATA);
        assert_eq!(params["stream"], "sb-b#2");
        assert_eq!(
            STANDARD.decode(params["bytes"].as_str().unwrap()).unwrap(),
            b"Bstill-b"
        );

        channels
            .close(StreamClose {
                stream: stream_b.clone(),
            })
            .await
            .unwrap();
        assert_eq!(*deleted_b.lock().unwrap(), vec!["/pty/shared-pty-id"]);
    }
}
