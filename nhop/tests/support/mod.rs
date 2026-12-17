#![allow(dead_code)]

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nhop::daemon::{self, Daemon, Pace};
use nhop::logging;
use nhop::proxy::{Dialled, Listen, NextHop, UpstreamDown};
use nhop::rules::{Decision, RuleId};
use nhop::upstream::HealthHandle;
use nhop_ipc::{Command, EffectiveHop, HealthState, Host, Paths, Port, Response, UpstreamAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tracing::Dispatch;
use tracing::dispatcher::DefaultGuard;
use tracing::subscriber::NoSubscriber;

const NO_AUTH: [u8; 2] = [0x05, 0x00];
const GRANTED: [u8; 10] = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];

pub fn ephemeral() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// Buffer a test reads while the command it was handed to keeps writing.
#[derive(Debug, Clone, Default)]
pub struct Shared(Arc<Mutex<Vec<u8>>>);

impl Shared {
    pub fn text(&self) -> String {
        let Self(written) = self;
        let written = written.lock().unwrap();
        String::from_utf8(written.clone()).unwrap()
    }

    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for line in self.text().lines() {
            lines.push(line.to_owned());
        }
        lines
    }
}

impl io::Write for Shared {
    fn write(&mut self, written: &[u8]) -> io::Result<usize> {
        let Self(buffer) = self;
        buffer.lock().unwrap().extend_from_slice(written);
        Ok(written.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A daemon log installed as this thread's subscriber for as long as it is held.
///
/// tracing caches process-wide whether a callsite is wanted, and while exactly one dispatcher is
/// registered it asks only the default of the thread that reaches the callsite first. A daemon in
/// a parallel test reaching a callsite before this one would then silence it here for good. The
/// silent dispatcher kept beside the log makes every registration ask all live dispatchers.
#[derive(Debug)]
pub struct ScopedLog {
    installed: DefaultGuard,
    silent: Dispatch,
}

impl ScopedLog {
    /// Writes the log of the daemon at `paths` from this thread until the value is dropped.
    pub fn install(paths: &Paths) -> Self {
        let silent = Dispatch::new(NoSubscriber::default());
        let subscriber = logging::subscriber(paths).unwrap();
        let installed = tracing::subscriber::set_default(subscriber);
        Self { installed, silent }
    }
}

pub fn ephemeral_listen() -> Listen {
    Listen {
        http: ephemeral(),
        socks: ephemeral(),
    }
}

#[derive(Debug)]
struct Serving(JoinHandle<()>);

impl Drop for Serving {
    fn drop(&mut self) {
        let Self(serving) = self;
        serving.abort();
    }
}

/// Destination that echoes whatever is sent to it and counts its callers.
#[derive(Debug)]
pub struct StubOrigin {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    serving: Serving,
}

impl StubOrigin {
    pub async fn start() -> Self {
        let listener = TcpListener::bind(ephemeral()).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let serving = Serving(tokio::spawn({
            let connections = connections.clone();
            async move {
                loop {
                    let Ok((stream, _peer)) = listener.accept().await else {
                        return;
                    };
                    connections.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let _echoed = echo(stream).await;
                    });
                }
            }
        }));
        Self {
            addr,
            connections,
            serving,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

/// HTTP origin that answers one request per connection and records what it was sent.
///
/// Never waits for the client to half-close, which is what a proxy forwarding `Connection: close`
/// relies on; [`StubOrigin`] echoes until EOF and is for tunnels.
#[derive(Debug)]
pub struct StubHttpOrigin {
    addr: SocketAddr,
    received: Arc<Mutex<Vec<String>>>,
    serving: Serving,
}

impl StubHttpOrigin {
    pub async fn start() -> Self {
        let listener = TcpListener::bind(ephemeral()).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let serving = Serving(tokio::spawn({
            let received = received.clone();
            async move {
                loop {
                    let Ok((stream, _peer)) = listener.accept().await else {
                        return;
                    };
                    let received = received.clone();
                    tokio::spawn(async move {
                        let _answered = answer_once(stream, received).await;
                    });
                }
            }
        }));
        Self {
            addr,
            received,
            serving,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns every request the origin read, in arrival order.
    pub fn received(&self) -> Vec<String> {
        self.received.lock().unwrap().clone()
    }
}

async fn answer_once(mut stream: TcpStream, received: Arc<Mutex<Vec<String>>>) -> io::Result<()> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let read = stream.read(&mut byte).await?;
        if read == 0 {
            return Ok(());
        }
        head.push(byte[0]);
        if head.len() > 16384 {
            return Ok(());
        }
    }
    let head = String::from_utf8_lossy(&head).to_string();
    let mut wanted = 0;
    for field in head.split("\r\n") {
        let Some((label, value)) = field.split_once(':') else {
            continue;
        };
        if label.trim().eq_ignore_ascii_case("content-length") {
            wanted = value.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; wanted];
    if wanted > 0 {
        stream.read_exact(&mut body).await?;
    }
    let mut whole = head;
    whole.push_str(&String::from_utf8_lossy(&body));
    received.lock().unwrap().push(whole);
    let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {wanted}\r\n\r\n");
    stream.write_all(answer.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    stream.shutdown().await
}

/// What a SOCKS5 client asked the stub upstream to connect to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocksRequest {
    /// Address type byte the client sent.
    pub atyp: u8,
    /// Destination as the client spelled it.
    pub host: String,
    pub port: u16,
}

/// How a stub upstream treats the connections that arrive.
#[derive(Debug, Clone, Copy)]
pub enum Answers {
    /// Every connection gets the handshake and a granted reply.
    Always,
    /// The first connection is answered and the listener then closes, so every later dial is
    /// refused - an upstream that answered once while booting and then went away.
    Once,
    /// The first connection is dropped unanswered and every later one is answered - an upstream
    /// that misses one probe and is alive for the next.
    AfterOneDrop,
    /// Every connection is accepted and left without a reply, so the caller waits out its own
    /// timeout instead of being refused - a powered-off host that black-holes rather than RSTs.
    Never,
    /// Every connection is answered, this long after it arrived - an upstream that is alive and
    /// serving but has been pushed past the `prefer` budget, which is the shape the degraded VM
    /// took. Each connection is delayed on its own task, so the accept loop never blocks and the
    /// delay reaches health probes as well, exactly as a starved host delays everything.
    Slow(Duration),
    /// Every connection gets the method reply, and the request is recorded and then closed with
    /// no reply - how an `ssh -D` or `ssh -R` dynamic forward refuses a destination it cannot open.
    HangsUp,
}

fn serve_socks5(
    listener: TcpListener,
    answers: Answers,
    requests: Arc<Mutex<Vec<SocksRequest>>>,
) -> Serving {
    Serving(tokio::spawn(async move {
        let mut arrived = 0usize;
        let mut held = Vec::new();
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                return;
            };
            arrived += 1;
            let requests = requests.clone();
            match answers {
                Answers::Always => {
                    tokio::spawn(async move {
                        let _served = socks5(stream, requests).await;
                    });
                }
                Answers::Once => {
                    tokio::spawn(async move {
                        let _served = socks5(stream, requests).await;
                    });
                    return;
                }
                Answers::AfterOneDrop => {
                    if arrived == 1 {
                        continue;
                    }
                    tokio::spawn(async move {
                        let _served = socks5(stream, requests).await;
                    });
                }
                Answers::Never => held.push(stream),
                Answers::Slow(delay) => {
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        let _served = socks5(stream, requests).await;
                    });
                }
                Answers::HangsUp => {
                    tokio::spawn(async move {
                        let _hung_up = requested(stream, requests).await;
                    });
                }
            }
        }
    }))
}

/// SOCKS5 upstream that records every request and echoes the payload that follows.
///
/// [`StubSocks5::stop`] and [`StubSocks5::restart`] are the shape of an upstream host that is
/// turned off and on again: the listener goes away and comes back on the same address, while the
/// connections it already relays keep echoing, as a dropped listener leaves them.
#[derive(Debug)]
pub struct StubSocks5 {
    addr: SocketAddr,
    answers: Answers,
    requests: Arc<Mutex<Vec<SocksRequest>>>,
    serving: Option<Serving>,
}

impl StubSocks5 {
    pub async fn start() -> Self {
        Self::answering(Answers::Always).await
    }

    pub async fn answering(answers: Answers) -> Self {
        let listener = TcpListener::bind(ephemeral()).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let serving = serve_socks5(listener, answers, requests.clone());
        Self {
            addr,
            answers,
            requests,
            serving: Some(serving),
        }
    }

    /// Closes the listener, so every dial to the upstream is refused until [`Self::restart`].
    ///
    /// Returns once the listening socket is released: the accept task is awaited after the abort,
    /// since an aborted task drops its listener only when the runtime next polls it.
    pub async fn stop(&mut self) {
        let Self {
            addr: _,
            answers: _,
            requests: _,
            serving,
        } = self;
        let Some(Serving(accepting)) = serving else {
            return;
        };
        accepting.abort();
        let _stopped = accepting.await;
        *serving = None;
    }

    /// Listens again on the address the stub had, answering as it did before [`Self::stop`].
    pub async fn restart(&mut self) {
        self.stop().await;
        let Self {
            addr,
            answers,
            requests,
            serving,
        } = self;
        let listener = TcpListener::bind(*addr).await.unwrap();
        *serving = Some(serve_socks5(listener, *answers, requests.clone()));
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns what the upstream was asked to connect to, in arrival order.
    pub fn requests(&self) -> Vec<SocksRequest> {
        self.requests.lock().unwrap().clone()
    }

    /// Returns only what a client asked the upstream to connect to, in arrival order.
    ///
    /// A health probe is a CONNECT to the upstream's own address, so dropping those leaves exactly
    /// the dials a front end made - which is what "a require rule travels through the upstream"
    /// and "a down verdict reaches no upstream" are about, now that the patrol probes in both
    /// verdict states.
    pub fn client_dials(&self) -> Vec<SocksRequest> {
        let probe = SocksRequest {
            atyp: 0x01,
            host: self.addr.ip().to_string(),
            port: self.addr.port(),
        };
        let mut dials = Vec::new();
        for request in self.requests() {
            if request == probe {
                continue;
            }
            dials.push(request);
        }
        dials
    }
}

async fn socks5(stream: TcpStream, requests: Arc<Mutex<Vec<SocksRequest>>>) -> io::Result<()> {
    let mut stream = requested(stream, requests).await?;
    stream.write_all(&GRANTED).await?;
    echo(stream).await
}

/// Answers the method selection and records the request that follows, writing no reply to it.
async fn requested(
    mut stream: TcpStream,
    requests: Arc<Mutex<Vec<SocksRequest>>>,
) -> io::Result<TcpStream> {
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    let [_version, methods] = greeting;
    let mut offered = vec![0u8; usize::from(methods)];
    stream.read_exact(&mut offered).await?;
    stream.write_all(&NO_AUTH).await?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    let [_version, _command, _reserved, atyp] = head;
    let host = match atyp {
        0x01 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let [len] = len;
            let mut name = vec![0u8; usize::from(len)];
            stream.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        0x04 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            Ipv6Addr::from(octets).to_string()
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("address type {atyp:#04x} is not SOCKS5"),
            ));
        }
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    let port = u16::from_be_bytes(port);
    requests
        .lock()
        .unwrap()
        .push(SocksRequest { atyp, host, port });
    Ok(stream)
}

async fn echo(mut stream: TcpStream) -> io::Result<()> {
    let (mut reader, mut writer) = stream.split();
    let _copied = tokio::io::copy(&mut reader, &mut writer).await?;
    writer.shutdown().await
}

/// Next hop that dials one address whatever it is asked for, recording the asking.
#[derive(Debug)]
pub struct StubHop {
    target: SocketAddr,
    asked: Mutex<Vec<(Host, Port, Decision)>>,
}

impl StubHop {
    pub fn new(target: SocketAddr) -> Self {
        Self {
            target,
            asked: Mutex::new(Vec::new()),
        }
    }

    /// Returns what the front end asked to dial, in arrival order.
    pub fn asked(&self) -> Vec<(Host, Port, Decision)> {
        self.asked.lock().unwrap().clone()
    }
}

impl NextHop for StubHop {
    fn dial<'a>(
        &'a self,
        host: &'a Host,
        port: Port,
        decision: Decision,
    ) -> Pin<Box<dyn Future<Output = Dialled> + Send + 'a>> {
        self.asked
            .lock()
            .unwrap()
            .push((host.clone(), port, decision));
        Box::pin(async move {
            Dialled::Attempted {
                hop: EffectiveHop::Direct,
                via: None,
                next: TcpStream::connect(self.target).await,
            }
        })
    }

    fn verdict(&self) -> HealthState {
        HealthState::Down
    }
}

/// When a [`DownHop`] gives up on a dial, which is what says whether it has a dial time at all.
#[derive(Debug, Clone, Copy)]
pub enum Refusal {
    /// A `require` rule whose verdict is already down: refused before any socket was opened.
    BeforeDialling,
    /// A dial that was really made, took this long, and then failed upstream-side.
    AfterDialling(Duration),
}

/// Next hop that refuses every dial as if the upstream were down.
///
/// Both refusals carry the same [`UpstreamDown`] surface, exactly as the real dialer does, so a
/// front end cannot tell them apart from the error alone.
#[derive(Debug)]
pub struct DownHop {
    upstream: SocketAddr,
    refusal: Refusal,
}

impl DownHop {
    pub fn new(upstream: SocketAddr, refusal: Refusal) -> Self {
        Self { upstream, refusal }
    }
}

impl NextHop for DownHop {
    fn dial<'a>(
        &'a self,
        _host: &'a Host,
        _port: Port,
        decision: Decision,
    ) -> Pin<Box<dyn Future<Output = Dialled> + Send + 'a>> {
        let rule = decision.rule().unwrap_or(RuleId(0));
        let upstream = self.upstream;
        let refusal = self.refusal;
        Box::pin(async move {
            let refused: io::Error = UpstreamDown::new(upstream, rule).into();
            match refusal {
                Refusal::BeforeDialling => Dialled::Refused(refused),
                Refusal::AfterDialling(took) => {
                    tokio::time::sleep(took).await;
                    Dialled::Attempted {
                        hop: EffectiveHop::Upstream,
                        via: Some(UpstreamAddr(format!("socks5://{upstream}"))),
                        next: Err(refused),
                    }
                }
            }
        })
    }

    fn verdict(&self) -> HealthState {
        HealthState::Down
    }
}

/// Daemon on ephemeral ports, pointed at a stub upstream.
#[derive(Debug)]
pub struct TestDaemon {
    daemon: Daemon,
    http: SocketAddr,
    socks: SocketAddr,
}

impl TestDaemon {
    /// Starts a daemon dialling `upstreams` in the order given, the first one preferred.
    pub async fn start(paths: &Paths, upstreams: &[SocketAddr]) -> Self {
        Self::paced(paths, upstreams, Pace::PRODUCTION).await
    }

    /// Starts a daemon like [`Self::start`] whose patrol and return hold run at `pace`.
    pub async fn paced(paths: &Paths, upstreams: &[SocketAddr], pace: Pace) -> Self {
        let Some((first, rest)) = upstreams.split_first() else {
            panic!("a test daemon is pointed at one upstream at least");
        };
        let mut fallbacks = Vec::with_capacity(rest.len());
        for fallback in rest {
            fallbacks.push(UpstreamAddr(format!("socks5://{fallback}")));
        }
        let daemon = daemon::start_paced(paths, ephemeral_listen(), pace).unwrap();
        let answer = daemon
            .state()
            .call(Command::upstreams(
                UpstreamAddr(format!("socks5://{first}")),
                fallbacks,
                None,
            ))
            .await;
        assert_eq!(answer, Response::Ok, "the upstream must be accepted");
        let Listen { http, socks } = daemon.listen();
        Self {
            daemon,
            http,
            socks,
        }
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.http
    }

    pub fn socks_addr(&self) -> SocketAddr {
        self.socks
    }

    pub fn ipc_path(&self) -> &Path {
        self.daemon.socket_file()
    }

    pub fn state(&self) -> &nhop::daemon::state::StateHandle {
        self.daemon.state()
    }

    /// Returns the verdict the daemon holds on one published upstream.
    pub fn verdict(&self, upstream: SocketAddr) -> HealthHandle {
        for entry in self.daemon.state().live().upstream().snapshot().as_slice() {
            if entry.upstream().socket() == upstream {
                return entry.health().clone();
            }
        }
        panic!("{upstream} is not a published upstream");
    }

    pub async fn call(&self, command: Command) -> Response {
        self.daemon.state().call(command).await
    }

    pub async fn shutdown(self) {
        let Self {
            daemon,
            http: _,
            socks: _,
        } = self;
        daemon.shutdown().await;
    }
}
