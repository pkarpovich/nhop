mod entries;
mod health;
mod select;

pub use entries::{UpstreamEntries, UpstreamEntry};
pub use health::{Health, HealthHandle, SwitchCause, VerdictCause};
pub use select::{RETURN_HOLD, Selection, select};

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use nhop_ipc::{EffectiveHop, HealthState, Host, Port, RuleClass, UpstreamAddr};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::task::{JoinHandle, JoinSet};
use tokio_socks::IntoTargetAddr;
use tokio_socks::tcp::Socks5Stream;

use crate::daemon::state::{LOAD_TIMEOUT, LiveUpstream};
use crate::proxy::{Dialled, NO_UPSTREAM, NextHop, UpstreamDown};
use crate::rules::{Decision, RuleId};

/// How long a `prefer` dial through the upstream may take before it counts as a failure.
///
/// A `prefer` dial has a direct route waiting behind it, so the budget is not "how long may this
/// connection take" but "how long is it worth waiting before taking the route we already have".
/// Two seconds is that answer: long enough that a healthy upstream is never given up on, short
/// enough that the fallback is not felt as a hang.
pub const PREFER_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// How long a `require` dial through the upstream may take before it counts as a failure.
///
/// A `require` destination has no direct route behind it, so this budget is the whole connection's
/// patience rather than a decision point: giving up early does not reach the destination faster, it
/// only fails sooner. Ten seconds covers the deepest stalls seen when the upstream host is merely
/// starved rather than gone - a degraded upstream answered ICMP in up to ten seconds while still
/// serving SOCKS - and it caps the one case that costs a full wait, an upstream whose SYNs queue
/// behind an ARP that never answers, measured at the full budget for the first minute after the
/// machine goes down.
///
/// It is a compile-time constant like every other timing constant here: the value is a property of
/// how long a person will wait for a page, not of a deployment.
pub const REQUIRE_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long one dial through the upstream may take, chosen by the class of the rule that sent it.
///
/// The asymmetry is the point: `prefer` is timing how long to wait before taking the direct route
/// it already has, `require` is timing how long a user will wait for the only route there is.
#[derive(Debug, Clone, Copy)]
pub enum UpstreamBudget {
    /// The budget for a dial with a direct route waiting behind it, [`PREFER_CONNECT_TIMEOUT`].
    Prefer,
    /// The budget for a dial with no fallback, [`REQUIRE_CONNECT_TIMEOUT`].
    Require,
}

impl UpstreamBudget {
    fn allowance(self) -> Duration {
        match self {
            Self::Prefer => PREFER_CONNECT_TIMEOUT,
            Self::Require => REQUIRE_CONNECT_TIMEOUT,
        }
    }
}

/// How long the patrol waits between probes, in either verdict state.
pub const PROBE_INTERVAL: Duration = Duration::from_secs(5);

/// How long one probe may take before it counts as a failure.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// How long the patrol waits before the probe that has to confirm a contradicting one.
pub const PROBE_CONFIRM_DELAY: Duration = Duration::from_secs(1);

/// How long the patrol waits before looking again for an address worth probing.
///
/// The daemon binds the front ends - and so spawns the hop - before any init script runs, so the
/// snapshot is empty until the first load publishes the configured list. Sleeping a whole interval
/// on that snapshot would make cold start slower than it is today; a short tick means the published
/// address is probed as soon as it appears.
const NO_UPSTREAM_TICK: Duration = Duration::from_millis(250);

/// How long the patrol looks at [`NO_UPSTREAM_TICK`] before falling back to the interval.
///
/// Only cold start is worth the fast tick, and cold start lasts as long as the first load may: a
/// load publishes its list on commit, so a script that runs for most of [`LOAD_TIMEOUT`] leaves the
/// snapshot empty until the end of that window. Sizing the window on anything
/// shorter would hand a slow init file back the interval-long wait the tick exists to remove.
///
/// [`LOAD_TIMEOUT`] alone is not that size, because the two clocks do not start together: this one
/// starts when `spawn_frontends` spawns the patrol, the script's starts later, once the state task
/// exists, the startup `Reload` has been served and `init_script::run` has been spawned. A script
/// finishing just inside its own timeout therefore publishes just outside a window measured as the
/// timeout exactly. [`PROBE_INTERVAL`] of slack covers that startup order with orders of magnitude
/// to spare, and costs a daemon with no upstream one extra interval of ticking.
///
/// It is still a window rather than "until an address appears", because a daemon configured with
/// no upstream at all - no init file, or a ruleset of nothing but `never` rules - is a supported
/// steady state, and it must not wake four times a second for the rest of its life to keep finding
/// nothing.
const NO_UPSTREAM_EAGER: Duration = LOAD_TIMEOUT.saturating_add(PROBE_INTERVAL);

/// How long a relay socket may sit idle before the first keepalive probe goes out.
pub const KEEPALIVE_IDLE: Duration = Duration::from_secs(15);

/// How long the relay socket waits between keepalive probes once it has started sending them.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// How many unanswered keepalive probes end a relay socket.
pub const KEEPALIVE_RETRIES: u32 = 4;

/// Next hop that sends `require` and `prefer` traffic through the selected SOCKS5 upstream.
///
/// Every connection asks [`select`] once which entry it goes through. While none is selected a
/// `prefer` destination goes direct at once rather than paying a connect timeout for a route it
/// does not need. `require` has no direct route to fall back to, so it dials the first entry
/// whatever the verdicts say and gives up only at [`REQUIRE_CONNECT_TIMEOUT`]; a refusal there
/// would turn an upstream that is merely slow into one that is dead.
#[derive(Debug)]
pub struct UpstreamHop {
    upstream: LiveUpstream,
    hold: Duration,
    selection: Selection,
    patrolling: JoinHandle<()>,
}

impl Drop for UpstreamHop {
    fn drop(&mut self) {
        let Self {
            upstream: _,
            hold: _,
            selection: _,
            patrolling,
        } = self;
        patrolling.abort();
    }
}

impl UpstreamHop {
    /// Starts dialling through the published upstreams, patrolling them in both verdict states.
    ///
    /// The interval, the confirm delay and the return hold are parameters so tests do not wait
    /// out [`PROBE_INTERVAL`], [`PROBE_CONFIRM_DELAY`] and [`RETURN_HOLD`].
    pub fn start(
        upstream: LiveUpstream,
        interval: Duration,
        confirm_delay: Duration,
        hold: Duration,
    ) -> Self {
        let selection = Selection::default();
        let patrolling = tokio::spawn(patrol(
            upstream.clone(),
            interval,
            confirm_delay,
            hold,
            selection.clone(),
        ));
        Self {
            upstream,
            hold,
            selection,
            patrolling,
        }
    }

    /// Returns the publication the hop dials by, each entry carrying its own verdict.
    pub fn upstream(&self) -> &LiveUpstream {
        &self.upstream
    }

    /// Dials an upstream-class decision through the entry selected for this one connection.
    ///
    /// The selection is made once, from one snapshot of the published list, and recorded with
    /// [`Selection::observe`] so a switch is logged by the first dial that sees it.
    async fn routed(&self, host: &Host, port: Port, class: RuleClass, rule: RuleId) -> Dialled {
        let entries = self.upstream.snapshot();
        let selected = entries.selected(SystemTime::now(), self.hold);
        self.selection.observe(&entries, selected);
        match class {
            RuleClass::Never => Dialled::Attempted {
                hop: EffectiveHop::Direct,
                via: None,
                next: direct(host, port).await,
            },
            RuleClass::Require => required(host, port, rule, entries.required(selected)).await,
            RuleClass::Prefer => preferred(host, port, entries.at(selected)).await,
        }
    }
}

/// Dials a `require` destination, refusing before the network only with no upstream configured.
///
/// An empty list is a configuration absence rather than a health judgment, so it is the one case
/// turned away without a socket, reported against [`NO_UPSTREAM`]. Otherwise the entry handed in -
/// the selected one, or the first when none is selected - is dialled whatever its verdict says,
/// because a `require` destination has no direct route to be spared for: refusing early only fails
/// sooner, and during an upstream that was slow rather than gone it failed everything the upstream
/// could still have served. A dial that connects flips that entry up at once, which makes it the
/// selected entry for the connections after it.
///
/// The refusal and a dial that failed upstream-side carry the same [`UpstreamDown`] surface on
/// purpose - a `require` rule has one meaning for the client either way - so the two are told
/// apart by the [`Dialled`] variant rather than by the error inside it.
async fn required(
    host: &Host,
    port: Port,
    rule: RuleId,
    dialled: Option<&UpstreamEntry>,
) -> Dialled {
    let Some(dialled) = dialled else {
        return Dialled::Refused(UpstreamDown::new(NO_UPSTREAM, rule).into());
    };
    let upstream = dialled.upstream().socket();
    let next = match through(host, port, upstream, UpstreamBudget::Require).await {
        Ok(next) => {
            observed(dialled, HealthState::Up, VerdictCause::Dial);
            Ok(next)
        }
        Err(DialFailure::Destination(failure)) => {
            observed(dialled, HealthState::Up, VerdictCause::Dial);
            Err(failure)
        }
        Err(DialFailure::Unsent(failure)) => Err(failure),
        Err(DialFailure::Upstream(_failure)) => {
            observed(dialled, HealthState::Down, VerdictCause::Dial);
            Err(UpstreamDown::new(upstream, rule).into())
        }
    };
    Dialled::Attempted {
        hop: EffectiveHop::Upstream,
        via: Some(carried_by(dialled)),
        next,
    }
}

fn carried_by(dialled: &UpstreamEntry) -> UpstreamAddr {
    dialled.upstream().written().clone()
}

/// Records what one real dial saw about the entry it was made against.
///
/// A connection, or a SOCKS reply about the destination, proves the upstream is serving - the
/// split [`failed_dial`] already draws - so both move the verdict up at once instead of waiting
/// out the patrol's two-probe hysteresis. The evidence is symmetric with the failure that
/// already flips it down on one dial: a user paid for it either way.
///
/// The write goes to the handle of the entry the dial took from its snapshot, so it judges the
/// address it was made against and nothing else. A reload keeps that handle only while it keeps
/// the address; once the address is gone the write lands on a handle nobody reads, and an address
/// added back later has a fresh handle this dial cannot reach.
fn observed(dialled: &UpstreamEntry, state: HealthState, cause: VerdictCause) {
    dialled.health().set(state, cause);
}

/// Dials a `prefer` destination, reporting which of its two routes carried the connection.
///
/// With no entry selected - none configured, or none up - it goes direct at once. Every path that
/// ends at [`direct`] reports [`EffectiveHop::FallbackDirect`] and no carrying upstream, because
/// from the client's side those connections are indistinguishable from an upstream one and the log
/// is the only place the difference can be seen.
async fn preferred(host: &Host, port: Port, selected: Option<&UpstreamEntry>) -> Dialled {
    let Some(dialled) = selected else {
        return fallen_back(host, port).await;
    };
    let upstream = dialled.upstream().socket();
    match through(host, port, upstream, UpstreamBudget::Prefer).await {
        Ok(next) => {
            observed(dialled, HealthState::Up, VerdictCause::Dial);
            Dialled::Attempted {
                hop: EffectiveHop::Upstream,
                via: Some(carried_by(dialled)),
                next: Ok(next),
            }
        }
        Err(DialFailure::Destination(_failure)) => {
            observed(dialled, HealthState::Up, VerdictCause::Dial);
            fallen_back(host, port).await
        }
        Err(DialFailure::Unsent(_failure)) => fallen_back(host, port).await,
        Err(DialFailure::Upstream(_failure)) => {
            observed(dialled, HealthState::Down, VerdictCause::Dial);
            fallen_back(host, port).await
        }
    }
}

async fn fallen_back(host: &Host, port: Port) -> Dialled {
    Dialled::Attempted {
        hop: EffectiveHop::FallbackDirect,
        via: None,
        next: direct(host, port).await,
    }
}

/// Why one dial through the upstream did not produce a connection.
#[derive(Debug)]
enum DialFailure {
    /// The upstream itself could not carry the connection, so the verdict flips down.
    Upstream(io::Error),
    /// The upstream answered about the destination, which says nothing about its own health.
    Destination(io::Error),
    /// The dial never left this process, so it saw nothing about the upstream either way.
    Unsent(io::Error),
}

impl NextHop for UpstreamHop {
    fn dial<'a>(
        &'a self,
        host: &'a Host,
        port: Port,
        decision: Decision,
    ) -> Pin<Box<dyn Future<Output = Dialled> + Send + 'a>> {
        Box::pin(async move {
            match decision {
                Decision::Direct => Dialled::Attempted {
                    hop: EffectiveHop::Direct,
                    via: None,
                    next: direct(host, port).await,
                },
                Decision::Never { rule: _ } => Dialled::Attempted {
                    hop: EffectiveHop::Direct,
                    via: None,
                    next: direct(host, port).await,
                },
                Decision::Upstream { class, rule } => self.routed(host, port, class, rule).await,
            }
        })
    }

    fn verdict(&self) -> HealthState {
        let entries = self.upstream.snapshot();
        match entries.selected(SystemTime::now(), self.hold) {
            Some(_index) => HealthState::Up,
            None => HealthState::Down,
        }
    }
}

/// Arms TCP keepalive on an outbound relay socket.
///
/// The two dial sites buy different things from it, and neither is the whole story.
///
/// A socket from [`direct`] crosses the home NAT, which drops the mapping for an idle established
/// connection far below RFC 5382 REQ-5's 2h4m minimum, so a tunnel nothing is written on simply
/// dies and the next read costs a client-visible hang. The probes keep the mapping alive. Idle and
/// interval are 15s because that is Go's dialer default, proven on this network for years, and it
/// sits well inside the band RFC 6202 §5.5 calls safe - Chrome's own 45s sits in the same band.
///
/// A socket from [`through`] terminates on the LAN at the upstream and so refreshes no NAT mapping
/// at all; the onward hop belongs to the upstream. What it buys there is bounded dead-peer
/// detection: a powered-off upstream surfaces within `KEEPALIVE_IDLE + KEEPALIVE_RETRIES *
/// KEEPALIVE_INTERVAL` instead of parking an fd until the kernel gives up.
///
/// The client half of a relay gets nothing, because loopback cannot die silently.
fn keep_alive(stream: &TcpStream) -> io::Result<()> {
    let socket = SockRef::from(stream);
    socket.set_keepalive(true)?;
    socket.set_tcp_keepalive(
        &TcpKeepalive::new()
            .with_time(KEEPALIVE_IDLE)
            .with_interval(KEEPALIVE_INTERVAL)
            .with_retries(KEEPALIVE_RETRIES),
    )
}

async fn direct(host: &Host, port: Port) -> io::Result<TcpStream> {
    let Host(host) = host;
    let Port(port) = port;
    let dialled = TcpStream::connect((host.as_str(), port)).await?;
    if let Err(failure) = keep_alive(&dialled) {
        tracing::warn!(keepalive_error = %failure, "a direct relay socket carries no tcp keepalive");
    }
    Ok(dialled)
}

async fn through(
    host: &Host,
    port: Port,
    upstream: SocketAddr,
    budget: UpstreamBudget,
) -> Result<TcpStream, DialFailure> {
    let Host(host) = host;
    let Port(port) = port;
    let budget = budget.allowance();
    let dialling = negotiated(upstream, (host.as_str(), port));
    let Ok(dialled) = tokio::time::timeout(budget, dialling).await else {
        return Err(DialFailure::Upstream(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "the upstream {upstream} did not answer within {}s",
                budget.as_secs()
            ),
        )));
    };
    let dialled = dialled?;
    if let Err(failure) = keep_alive(&dialled) {
        tracing::warn!(keepalive_error = %failure, "an upstream relay socket carries no tcp keepalive");
    }
    Ok(dialled)
}

/// Opens a SOCKS5 `CONNECT` to `target` through the upstream and hands back the relay socket.
///
/// The target is converted before the socket is opened, so a target SOCKS5 cannot carry never
/// touches the upstream.
async fn negotiated<'t>(
    upstream: SocketAddr,
    target: impl IntoTargetAddr<'t>,
) -> Result<TcpStream, DialFailure> {
    let target = match target.into_target_addr() {
        Ok(target) => target,
        Err(failure) => return Err(failed_dial(failure, Heard::Nothing)),
    };
    let stream = match TcpStream::connect(upstream).await {
        Ok(stream) => stream,
        Err(failure) => return Err(DialFailure::Upstream(failure)),
    };
    let mut counted = Counted {
        stream,
        received: 0,
    };
    let refused = Socks5Stream::connect_with_socket(&mut counted, target)
        .await
        .err();
    let Counted { stream, received } = counted;
    match refused {
        None => Ok(stream),
        Some(failure) => Err(failed_dial(failure, Heard::after(received))),
    }
}

/// The length of the SOCKS5 method selection reply: a version byte and the chosen method.
const METHOD_REPLY_LEN: usize = 2;

/// How far into the SOCKS5 exchange the upstream answered before a dial failed.
#[derive(Clone, Copy, Debug)]
enum Heard {
    /// Not even the method reply, so the upstream never showed that it speaks SOCKS5.
    Nothing,
    /// The method reply at least, so a hang-up after it is about the request.
    Method,
}

impl Heard {
    fn after(received: usize) -> Self {
        if received < METHOD_REPLY_LEN {
            Heard::Nothing
        } else {
            Heard::Method
        }
    }
}

/// The upstream end of a SOCKS5 dial, counting the bytes the upstream sent back.
///
/// tokio-socks reports a closed connection as a bare `UnexpectedEof` wherever in the exchange it
/// came, and the two places mean opposite things. Before the method reply the upstream never spoke
/// SOCKS5 at all. After it, the upstream accepted the client and then hung up on the request, and
/// that is how an `ssh -D` or `ssh -R` dynamic forward refuses a destination it cannot open:
/// OpenSSH closes the channel and writes no reply. The probe asks for the upstream's own address,
/// which the far end of such a tunnel usually cannot reach, so reading the hang-up as a dead
/// upstream holds a working tunnel down for good.
struct Counted {
    stream: TcpStream,
    received: usize,
}

impl AsyncRead for Counted {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Self { stream, received } = self.get_mut();
        let before = buf.filled().len();
        let polled = Pin::new(stream).poll_read(cx, buf);
        *received += buf.filled().len() - before;
        polled
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Self {
            stream,
            received: _,
        } = self.get_mut();
        Pin::new(stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self {
            stream,
            received: _,
        } = self.get_mut();
        Pin::new(stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self {
            stream,
            received: _,
        } = self.get_mut();
        Pin::new(stream).poll_shutdown(cx)
    }
}

/// Splits a dial failure by whether the upstream answered at all.
///
/// Any SOCKS5 reply proves the upstream is alive, however it judged the destination, so a refusal
/// it sent belongs to the destination. Only a failure to obtain a well-formed reply means the
/// upstream itself is gone.
///
/// `UnknownAuthMethod` sits on the answered side despite its name: tokio-socks raises it both for
/// an auth method it cannot use and, on the reply path, for any status byte outside the 0x00..=0x08
/// the RFC assigns. Real proxies do emit those - 3proxy answers 0x09 to a CONNECT aimed at its own
/// listening address, which is exactly what the health probe asks for.
///
/// `InvalidTargetAddress` is neither: tokio-socks converts the target before it opens a socket, so
/// a host past the 255-byte SOCKS5 domain limit - which a client can put in a `CONNECT` line - is
/// rejected in this process with the upstream untouched. Reading that as a reply would let one
/// request declare a dead upstream alive, so it writes no verdict at all.
///
/// A connection closed after the method reply is a refusal too, for the reason on [`Counted`].
/// Any other I/O failure, and a close before that reply, leaves the upstream unproven.
fn failed_dial(failure: tokio_socks::Error, heard: Heard) -> DialFailure {
    match failure {
        tokio_socks::Error::GeneralSocksServerFailure
        | tokio_socks::Error::ConnectionNotAllowedByRuleset
        | tokio_socks::Error::NetworkUnreachable
        | tokio_socks::Error::HostUnreachable
        | tokio_socks::Error::ConnectionRefused
        | tokio_socks::Error::TtlExpired
        | tokio_socks::Error::AddressTypeNotSupported
        | tokio_socks::Error::CommandNotSupported
        | tokio_socks::Error::UnknownAuthMethod => {
            DialFailure::Destination(io::Error::other(failure))
        }
        tokio_socks::Error::InvalidTargetAddress(_) => {
            DialFailure::Unsent(io::Error::other(failure))
        }
        tokio_socks::Error::Io(cause) => hung_up(cause, heard),
        tokio_socks::Error::ParseError(_)
        | tokio_socks::Error::ProxyServerUnreachable
        | tokio_socks::Error::InvalidResponseVersion
        | tokio_socks::Error::NoAcceptableAuthMethods
        | tokio_socks::Error::UnknownError
        | tokio_socks::Error::InvalidReservedByte
        | tokio_socks::Error::UnknownAddressType
        | tokio_socks::Error::InvalidAuthValues(_)
        | tokio_socks::Error::PasswordAuthFailure(_)
        | tokio_socks::Error::AuthorizationRequired
        | tokio_socks::Error::IdentdAuthFailure
        | tokio_socks::Error::InvalidUserIdAuthFailure => {
            DialFailure::Upstream(io::Error::other(failure))
        }
    }
}

fn hung_up(cause: io::Error, heard: Heard) -> DialFailure {
    let kind = cause.kind();
    let failure = io::Error::other(tokio_socks::Error::Io(cause));
    match heard {
        Heard::Nothing => DialFailure::Upstream(failure),
        Heard::Method => match kind {
            io::ErrorKind::UnexpectedEof => DialFailure::Destination(failure),
            _ => DialFailure::Upstream(failure),
        },
    }
}

/// One contradicting observation waiting for a second one to agree with it.
///
/// The `target` is what the sequence is trying to reach, and anchoring on it rather than on
/// "contradicts whatever the verdict is right now" is load-bearing: a contradiction banked against
/// [`HealthState::Up`], a dial failure flipping the verdict down underneath it, and then a
/// *successful* confirming probe would otherwise read as a second contradiction and declare the
/// upstream alive on one good probe. That anchor is also what retires a sequence whose verdict
/// moved by any other path - a real dial failure, an operator command - since an observation
/// aiming somewhere else opens a fresh sequence instead of closing the stale one.
///
/// The `health` is the handle of the entry the observation was made against. `patrol` re-reads the
/// published list every round, and a reload keeps a handle only while it keeps the address, so a
/// contradiction banked against one address can be closed neither by the entry a reload put in its
/// place nor by the same address removed and added back, which starts over with a fresh handle.
#[derive(Debug, Clone)]
struct Pending {
    target: HealthState,
    health: HealthHandle,
}

/// Probes every published upstream in both verdict states, moving a verdict only on two probes
/// that agree.
///
/// The first round goes out immediately, so a daemon that starts against a live upstream does not
/// hand the discovery to the first user dial, and a dead one is found by the patrol rather than by
/// a connection somebody is waiting on.
///
/// A single observation never moves a verdict: one 2s [`PROBE_TIMEOUT`] miss against a
/// momentarily loaded upstream must not hard-refuse `require` traffic, and one stray answer while
/// the upstream boots must not declare it alive. A verdict change therefore costs
/// `interval + confirm_delay` plus up to one [`PROBE_TIMEOUT`] per observation, which is the
/// difference between a peer that refuses fast and one that black-holes. The round waits
/// `confirm_delay` while any entry has a sequence pending and `interval` otherwise.
///
/// Every round ends by recording the selection with [`Selection::observe`], so a higher-ranked
/// entry whose return hold expires is logged as a switch without waiting for a connection to
/// notice it. The selection is made from the list published when the round ends rather than the
/// one it probed: a reload committed while a probe was out would otherwise be logged as a switch
/// back to the list it replaced.
///
/// A real dial failure still flips down on one failure, in [`UpstreamHop`]: that path is evidence
/// a user already paid for, while a self-generated timeout is not.
async fn patrol(
    upstream: LiveUpstream,
    interval: Duration,
    confirm_delay: Duration,
    hold: Duration,
    selection: Selection,
) {
    let mut pending = Vec::new();
    let mut looking = Duration::ZERO;
    loop {
        let entries = upstream.snapshot();
        let Some(_first) = entries.first() else {
            pending.clear();
            let tick = match looking < NO_UPSTREAM_EAGER {
                true => NO_UPSTREAM_TICK.min(interval),
                false => interval,
            };
            looking = looking.saturating_add(tick);
            tokio::time::sleep(tick).await;
            continue;
        };
        looking = Duration::ZERO;
        pending = round(&entries, pending).await;
        let entries = upstream.snapshot();
        selection.observe(&entries, entries.selected(SystemTime::now(), hold));
        let waited = match pending.is_empty() {
            true => interval,
            false => confirm_delay,
        };
        tokio::time::sleep(waited).await;
    }
}

/// Probes every entry at once and folds each observation in as soon as it returns.
///
/// A round costs at most one [`PROBE_TIMEOUT`] however long the list is, and an entry that answers
/// is judged without waiting for one that black-holes. Every write is stamped with the instant the
/// round started, so entries whose sequences close in the same round tie and [`select`] gives the
/// tie to list order. Only sequences for entries of this round's list are returned, which drops
/// the sequence of an address no longer published.
async fn round(entries: &UpstreamEntries, pending: Vec<Pending>) -> Vec<Pending> {
    let started = SystemTime::now();
    let mut probing = JoinSet::new();
    for entry in entries.as_slice() {
        let entry = entry.clone();
        probing.spawn(async move {
            let seen = probe(entry.upstream().socket()).await;
            (entry, seen)
        });
    }
    let mut next = Vec::new();
    while let Some(probed) = probing.join_next().await {
        let Ok((entry, seen)) = probed else {
            continue;
        };
        let health = entry.health();
        let mut banked = None;
        for Pending {
            target,
            health: judged,
        } in &pending
        {
            if judged.same(health) {
                banked = Some(*target);
                break;
            }
        }
        let Some(target) = advance(banked, seen, health, started) else {
            continue;
        };
        next.push(Pending {
            target,
            health: health.clone(),
        });
    }
    next
}

/// Folds one observation into the sequence pending for its entry, returning the sequence left.
///
/// The verdict moves, stamped `at`, when the observation agrees with the target banked before it.
/// An observation agreeing with the live verdict discards whatever was pending, since the verdict
/// it contradicted is the one in force again.
fn advance(
    banked: Option<HealthState>,
    seen: HealthState,
    health: &HealthHandle,
    at: SystemTime,
) -> Option<HealthState> {
    let settled = health.state();
    match (settled, seen) {
        (HealthState::Up, HealthState::Up) | (HealthState::Down, HealthState::Down) => return None,
        (HealthState::Up, HealthState::Down) | (HealthState::Down, HealthState::Up) => {}
    }
    if banked == Some(seen) {
        health.set_at(seen, VerdictCause::Probe, at);
        return None;
    }
    Some(seen)
}

/// Asks the upstream to carry a connection to its own address, and reads the answer as a verdict.
///
/// A reply about the destination counts as serving, and the probe is the only transition up the
/// daemon makes for itself: an upstream that refuses its own address - an `ssh -D` tunnel with
/// nothing on that port, a ruleset denying loopback destinations - would otherwise wait on a real
/// dial to leave [`HealthState::Down`], and a `prefer` rule never makes one while it is down.
async fn probe(upstream: SocketAddr) -> HealthState {
    let handshake = negotiated(upstream, upstream);
    let Ok(reached) = tokio::time::timeout(PROBE_TIMEOUT, handshake).await else {
        return HealthState::Down;
    };
    let failure = match reached {
        Ok(_reached) => return HealthState::Up,
        Err(failure) => failure,
    };
    match failure {
        DialFailure::Destination(_answered) => HealthState::Up,
        DialFailure::Unsent(_local) => HealthState::Down,
        DialFailure::Upstream(_failure) => HealthState::Down,
    }
}

#[cfg(test)]
mod tests {
    use nhop_ipc::UpstreamAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::proxy::Upstreams;

    const PATIENT: Duration = Duration::from_secs(60);
    const BRISK: Duration = Duration::from_millis(50);
    const SLOWER: Duration = Duration::from_millis(50);
    const POLL: Duration = Duration::from_millis(10);
    const NO_AUTH: [u8; 2] = [0x05, 0x00];
    const GRANTED: [u8; 10] = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    const REFUSED: [u8; 10] = [0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    const GENERAL_FAILURE: [u8; 10] = [0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    const OFF_RFC: [u8; 10] = [0x05, 0x09, 0x00, 0x01, 0, 0, 0, 0, 0, 0];

    fn written(upstream: SocketAddr) -> UpstreamAddr {
        UpstreamAddr(format!("socks5://{upstream}"))
    }

    fn listed(upstream: SocketAddr) -> Upstreams {
        listed_in_order(&[upstream])
    }

    fn listed_in_order(upstreams: &[SocketAddr]) -> Upstreams {
        let Some((first, rest)) = upstreams.split_first() else {
            panic!("a staged list names at least one upstream");
        };
        let mut fallbacks = Vec::with_capacity(rest.len());
        for fallback in rest {
            fallbacks.push(written(*fallback));
        }
        Upstreams::parse(written(*first), fallbacks).unwrap()
    }

    fn first(published: &LiveUpstream) -> UpstreamEntry {
        let Some(entry) = published.snapshot().first().cloned() else {
            panic!("an upstream must be published");
        };
        entry
    }

    fn verdict(hop: &UpstreamHop) -> HealthHandle {
        first(hop.upstream()).health().clone()
    }

    fn health_of(hop: &UpstreamHop, upstream: SocketAddr) -> HealthHandle {
        health_in(hop.upstream(), upstream)
    }

    fn health_in(published: &LiveUpstream, upstream: SocketAddr) -> HealthHandle {
        for entry in published.snapshot().as_slice() {
            if entry.upstream().socket() == upstream {
                return entry.health().clone();
            }
        }
        panic!("{upstream} is not published");
    }

    fn published_over(upstreams: &[SocketAddr]) -> LiveUpstream {
        let published = LiveUpstream::default();
        published.publish(&listed_in_order(upstreams));
        published
    }

    fn hop_over(seeded: &[(SocketAddr, HealthState)]) -> UpstreamHop {
        let mut upstreams = Vec::with_capacity(seeded.len());
        for (upstream, _state) in seeded {
            upstreams.push(*upstream);
        }
        let published = LiveUpstream::default();
        published.publish(&listed_in_order(&upstreams));
        let entries = published.snapshot();
        for ((_upstream, state), entry) in seeded.iter().zip(entries.as_slice()) {
            entry.health().seed(*state);
        }
        UpstreamHop::start(published, PATIENT, PATIENT, PATIENT)
    }

    async fn attempted(
        hop: &UpstreamHop,
        host: &Host,
        port: Port,
        decision: Decision,
    ) -> (EffectiveHop, Option<UpstreamAddr>, io::Result<TcpStream>) {
        let Dialled::Attempted { hop, via, next } = hop.dial(host, port, decision).await else {
            panic!("a configured upstream list never refuses before the network");
        };
        (hop, via, next)
    }

    fn hop(upstream: SocketAddr, state: HealthState, interval: Duration) -> UpstreamHop {
        let published = LiveUpstream::default();
        published.publish(&listed(upstream));
        first(&published).health().seed(state);
        UpstreamHop::start(published, interval, PATIENT, PATIENT)
    }

    fn upstream_decision(class: RuleClass, rule: usize) -> Decision {
        Decision::Upstream {
            class,
            rule: RuleId(rule),
        }
    }

    async fn dial(
        hop: &UpstreamHop,
        host: &Host,
        port: Port,
        decision: Decision,
    ) -> io::Result<TcpStream> {
        match hop.dial(host, port, decision).await {
            Dialled::Refused(failure) => Err(failure),
            Dialled::Attempted {
                hop: _,
                via: _,
                next,
            } => next,
        }
    }

    async fn destination() -> (TcpListener, Host, Port) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        (listener, Host(addr.ip().to_string()), Port(addr.port()))
    }

    async fn closed_port() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    }

    async fn black_hole() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    return;
                };
                held.push(stream);
            }
        });
        addr
    }

    /// An upstream that reads the greeting and hangs up once it has said `heard`: with
    /// [`Heard::Method`] it also chooses a method and reads the request before closing.
    ///
    /// The request is read whole, as the IPv4 `CONNECT` a probe sends: a socket closed with
    /// unread bytes resets the connection instead of closing it, and a reset is a different
    /// failure.
    async fn upstream_hanging_up(heard: Heard) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _peer)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut greeting = [0u8; 2];
                    let Ok(_read) = stream.read_exact(&mut greeting).await else {
                        return;
                    };
                    let [_version, methods] = greeting;
                    let mut offered = vec![0u8; usize::from(methods)];
                    let Ok(_read) = stream.read_exact(&mut offered).await else {
                        return;
                    };
                    match heard {
                        Heard::Nothing => return,
                        Heard::Method => {}
                    }
                    let Ok(()) = stream.write_all(&NO_AUTH).await else {
                        return;
                    };
                    let mut request = [0u8; 10];
                    let _read = stream.read_exact(&mut request).await;
                });
            }
        });
        addr
    }

    async fn upstream_answering(reply: [u8; 10]) -> SocketAddr {
        upstream_answering_after(reply, Duration::ZERO).await
    }

    async fn upstream_answering_after(reply: [u8; 10], delay: Duration) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _peer)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut greeting = [0u8; 2];
                    let Ok(_read) = stream.read_exact(&mut greeting).await else {
                        return;
                    };
                    let [_version, methods] = greeting;
                    let mut offered = vec![0u8; usize::from(methods)];
                    let Ok(_read) = stream.read_exact(&mut offered).await else {
                        return;
                    };
                    let Ok(()) = stream.write_all(&NO_AUTH).await else {
                        return;
                    };
                    let mut request = [0u8; 4];
                    let Ok(_read) = stream.read_exact(&mut request).await else {
                        return;
                    };
                    tokio::time::sleep(delay).await;
                    let _answered = stream.write_all(&reply).await;
                    let mut carried = Vec::new();
                    let _relayed = stream.read_to_end(&mut carried).await;
                });
            }
        });
        addr
    }

    fn armed_keepalive(stream: &TcpStream) {
        let socket = SockRef::from(stream);
        assert!(
            socket.keepalive().unwrap(),
            "a relay socket must carry SO_KEEPALIVE"
        );
        assert_eq!(socket.tcp_keepalive_time().unwrap(), KEEPALIVE_IDLE);
        assert_eq!(socket.tcp_keepalive_interval().unwrap(), KEEPALIVE_INTERVAL);
        assert_eq!(socket.tcp_keepalive_retries().unwrap(), KEEPALIVE_RETRIES);
    }

    #[tokio::test]
    async fn a_direct_socket_carries_keepalive() {
        let (_listener, host, port) = destination().await;

        let dialled = direct(&host, port).await.unwrap();

        armed_keepalive(&dialled);
    }

    #[tokio::test]
    async fn an_upstream_socket_carries_keepalive_through_into_inner() {
        let (_listener, host, port) = destination().await;
        let upstream = upstream_answering(GRANTED).await;

        let dialled = through(&host, port, upstream, UpstreamBudget::Prefer)
            .await
            .unwrap();

        armed_keepalive(&dialled);
    }

    #[tokio::test(start_paused = true)]
    async fn a_prefer_budget_gives_up_at_the_prefer_timeout() {
        let (_listener, host, port) = destination().await;
        let upstream = black_hole().await;
        let started = tokio::time::Instant::now();

        let failure = through(&host, port, upstream, UpstreamBudget::Prefer)
            .await
            .unwrap_err();

        assert_eq!(started.elapsed(), PREFER_CONNECT_TIMEOUT);
        match failure {
            DialFailure::Upstream(_failure) => (),
            DialFailure::Destination(answered) => {
                panic!("a black hole answers nothing, got {answered}")
            }
            DialFailure::Unsent(local) => panic!("the dial was made, got {local}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_require_budget_gives_up_at_the_require_timeout() {
        let (_listener, host, port) = destination().await;
        let upstream = black_hole().await;
        let started = tokio::time::Instant::now();

        let failure = through(&host, port, upstream, UpstreamBudget::Require)
            .await
            .unwrap_err();

        assert_eq!(started.elapsed(), REQUIRE_CONNECT_TIMEOUT);
        match failure {
            DialFailure::Upstream(_failure) => (),
            DialFailure::Destination(answered) => {
                panic!("a black hole answers nothing, got {answered}")
            }
            DialFailure::Unsent(local) => panic!("the dial was made, got {local}"),
        }
    }

    #[tokio::test]
    async fn a_direct_decision_reaches_the_destination_itself() {
        let (listener, host, port) = destination().await;
        let hop = hop(closed_port().await, HealthState::Down, PATIENT);

        let dialled = dial(&hop, &host, port, Decision::Direct).await.unwrap();

        assert_eq!(dialled.peer_addr().unwrap(), listener.local_addr().unwrap());
    }

    #[tokio::test]
    async fn a_never_decision_reaches_the_destination_itself() {
        let (listener, host, port) = destination().await;
        let hop = hop(closed_port().await, HealthState::Up, PATIENT);

        let dialled = dial(&hop, &host, port, Decision::Never { rule: RuleId(2) })
            .await
            .unwrap();

        assert_eq!(dialled.peer_addr().unwrap(), listener.local_addr().unwrap());
        assert_eq!(verdict(&hop).state(), HealthState::Up);
    }

    #[tokio::test]
    async fn a_never_class_reaching_the_upstream_arm_still_dials_directly() {
        let (listener, host, port) = destination().await;
        let hop = hop(closed_port().await, HealthState::Up, PATIENT);

        let dialled = dial(&hop, &host, port, upstream_decision(RuleClass::Never, 0))
            .await
            .unwrap();

        assert_eq!(dialled.peer_addr().unwrap(), listener.local_addr().unwrap());
    }

    #[tokio::test]
    async fn a_require_decision_dials_a_configured_upstream_while_the_verdict_is_down() {
        let (_listener, host, port) = destination().await;
        let upstream = closed_port().await;
        let hop = hop(upstream, HealthState::Down, PATIENT);

        let dialled = hop
            .dial(&host, port, upstream_decision(RuleClass::Require, 4))
            .await;

        let Dialled::Attempted {
            hop: _,
            via: _,
            next,
        } = dialled
        else {
            panic!("a configured upstream is dialled whatever the verdict says");
        };
        let failure = next.unwrap_err();
        let Some(down) = UpstreamDown::carried_by(&failure) else {
            panic!("a require rule must fail with the upstream-down surface: {failure}");
        };
        assert_eq!(
            down.to_string(),
            format!("nhop: upstream {upstream} is down (require rule 4)")
        );
    }

    #[tokio::test]
    async fn a_require_refusal_reports_that_nothing_was_dialled() {
        let (_listener, host, port) = destination().await;
        let hop = UpstreamHop::start(LiveUpstream::default(), PATIENT, PATIENT, PATIENT);

        let dialled = hop
            .dial(&host, port, upstream_decision(RuleClass::Require, 4))
            .await;

        let Dialled::Refused(_refusal) = dialled else {
            panic!("a require rule with no upstream configured never touched the network");
        };
    }

    #[tokio::test]
    async fn a_require_dial_that_fails_upstream_side_still_reports_an_attempt() {
        let (_listener, host, port) = destination().await;
        let hop = hop(closed_port().await, HealthState::Up, PATIENT);

        let dialled = hop
            .dial(&host, port, upstream_decision(RuleClass::Require, 4))
            .await;

        let Dialled::Attempted {
            hop: _,
            via: _,
            next,
        } = dialled
        else {
            panic!("a dial that reached the network must be reported as attempted");
        };
        let failure = next.unwrap_err();
        assert!(
            UpstreamDown::carried_by(&failure).is_some(),
            "the client still sees the upstream-down surface: {failure}"
        );
    }

    #[tokio::test]
    async fn a_prefer_fallback_reports_fallback_direct() {
        let (_listener, host, port) = destination().await;
        let hop = hop(closed_port().await, HealthState::Down, PATIENT);

        let dialled = hop
            .dial(&host, port, upstream_decision(RuleClass::Prefer, 7))
            .await;

        let Dialled::Attempted { hop, via: _, next } = dialled else {
            panic!("a prefer decision dials whichever route it takes");
        };
        let _next = next.unwrap();
        assert_eq!(hop, EffectiveHop::FallbackDirect);
    }

    #[tokio::test]
    async fn a_require_dial_reports_upstream() {
        let (_listener, host, port) = destination().await;
        let upstream = hop(
            upstream_answering(GRANTED).await,
            HealthState::Down,
            PATIENT,
        );

        let dialled = upstream
            .dial(&host, port, upstream_decision(RuleClass::Require, 7))
            .await;

        let Dialled::Attempted { hop, via: _, next } = dialled else {
            panic!("a configured upstream is dialled whatever the verdict says");
        };
        let _next = next.unwrap();
        assert_eq!(hop, EffectiveHop::Upstream);
    }

    #[tokio::test]
    async fn a_prefer_dial_carried_by_the_upstream_reports_upstream() {
        let (_listener, host, port) = destination().await;
        let upstream = hop(upstream_answering(GRANTED).await, HealthState::Up, PATIENT);

        let dialled = upstream
            .dial(&host, port, upstream_decision(RuleClass::Prefer, 7))
            .await;

        let Dialled::Attempted { hop, via: _, next } = dialled else {
            panic!("a prefer decision dials whichever route it takes");
        };
        let _next = next.unwrap();
        assert_eq!(hop, EffectiveHop::Upstream);
    }

    #[tokio::test]
    async fn a_prefer_decision_goes_direct_at_once_while_the_verdict_is_down() {
        let (listener, host, port) = destination().await;
        let hop = hop(closed_port().await, HealthState::Down, PATIENT);

        let dialled = dial(&hop, &host, port, upstream_decision(RuleClass::Prefer, 0))
            .await
            .unwrap();

        assert_eq!(dialled.peer_addr().unwrap(), listener.local_addr().unwrap());
        assert_eq!(verdict(&hop).state(), HealthState::Down);
    }

    #[tokio::test]
    async fn an_upstream_that_cannot_be_reached_flips_the_verdict_down() {
        let (_listener, host, port) = destination().await;
        let hop = hop(closed_port().await, HealthState::Up, PATIENT);

        let failure = dial(&hop, &host, port, upstream_decision(RuleClass::Require, 3))
            .await
            .unwrap_err();

        let Some(_down) = UpstreamDown::carried_by(&failure) else {
            panic!("an unreachable upstream must be reported as down: {failure}");
        };
        assert_eq!(verdict(&hop).state(), HealthState::Down);
    }

    #[tokio::test]
    async fn a_destination_the_upstream_refuses_leaves_the_verdict_up() {
        let (_listener, host, port) = destination().await;
        let hop = hop(upstream_answering(REFUSED).await, HealthState::Up, PATIENT);

        let failure = dial(&hop, &host, port, upstream_decision(RuleClass::Require, 1))
            .await
            .unwrap_err();

        assert!(
            UpstreamDown::carried_by(&failure).is_none(),
            "a refused destination is not the upstream being down: {failure}"
        );
        assert_eq!(verdict(&hop).state(), HealthState::Up);
    }

    #[tokio::test]
    async fn a_require_dial_that_connects_flips_the_verdict_up() {
        let (_listener, host, port) = destination().await;
        let hop = hop(
            upstream_answering(GRANTED).await,
            HealthState::Down,
            PATIENT,
        );
        let settled = verdict(&hop).changed_at();

        let _dialled = dial(&hop, &host, port, upstream_decision(RuleClass::Require, 5))
            .await
            .unwrap();

        assert_eq!(verdict(&hop).state(), HealthState::Up);
        assert!(
            verdict(&hop).changed_at() > settled,
            "a dial that connects turns the verdict over"
        );
    }

    #[tokio::test]
    async fn a_destination_refusal_flips_the_verdict_up() {
        let (_listener, host, port) = destination().await;
        let hop = hop(
            upstream_answering(REFUSED).await,
            HealthState::Down,
            PATIENT,
        );

        let failure = dial(&hop, &host, port, upstream_decision(RuleClass::Require, 5))
            .await
            .unwrap_err();

        assert!(
            UpstreamDown::carried_by(&failure).is_none(),
            "an upstream that answered about the destination is serving: {failure}"
        );
        assert_eq!(verdict(&hop).state(), HealthState::Up);
    }

    #[tokio::test]
    async fn a_host_socks5_cannot_carry_leaves_the_verdict_where_it_was() {
        let hop = hop(
            upstream_answering(GRANTED).await,
            HealthState::Down,
            PATIENT,
        );
        let host = Host("a".repeat(256));

        let failure = dial(
            &hop,
            &host,
            Port(443),
            upstream_decision(RuleClass::Require, 5),
        )
        .await
        .unwrap_err();

        assert!(
            UpstreamDown::carried_by(&failure).is_none(),
            "a host past the SOCKS5 domain limit is the client's error, not the upstream's: {failure}"
        );
        assert_eq!(
            verdict(&hop).state(),
            HealthState::Down,
            "a dial rejected before any socket saw nothing about the upstream"
        );
    }

    #[tokio::test]
    async fn a_dial_landing_after_a_reload_leaves_the_new_verdict_alone() {
        let published = LiveUpstream::default();
        published.publish(&listed(closed_port().await));
        let before = first(&published);
        published.publish(&listed(closed_port().await));
        let after = first(&published);

        observed(&before, HealthState::Up, VerdictCause::Dial);

        assert_eq!(first(&published).health().state(), HealthState::Down);

        observed(&after, HealthState::Up, VerdictCause::Dial);

        assert_eq!(first(&published).health().state(), HealthState::Up);
    }

    #[tokio::test]
    async fn a_prefer_rule_goes_direct_when_the_upstream_refuses_the_destination() {
        let (listener, host, port) = destination().await;
        let hop = hop(upstream_answering(REFUSED).await, HealthState::Up, PATIENT);

        let dialled = dial(&hop, &host, port, upstream_decision(RuleClass::Prefer, 0))
            .await
            .unwrap();

        assert_eq!(dialled.peer_addr().unwrap(), listener.local_addr().unwrap());
        assert_eq!(verdict(&hop).state(), HealthState::Up);
    }

    #[tokio::test]
    async fn a_require_dial_uses_the_selected_fallback() {
        let (_listener, host, port) = destination().await;
        let primary = closed_port().await;
        let fallback = upstream_answering(GRANTED).await;
        let hop = hop_over(&[(primary, HealthState::Down), (fallback, HealthState::Up)]);

        let (taken, via, next) =
            attempted(&hop, &host, port, upstream_decision(RuleClass::Require, 2)).await;

        assert_eq!(next.unwrap().peer_addr().unwrap(), fallback);
        assert_eq!(taken, EffectiveHop::Upstream);
        assert_eq!(via, Some(written(fallback)));
    }

    #[tokio::test]
    async fn a_require_dial_with_nothing_up_dials_the_first_entry() {
        let (_listener, host, port) = destination().await;
        let primary = upstream_answering(GRANTED).await;
        let fallback = upstream_answering(GRANTED).await;
        let hop = hop_over(&[(primary, HealthState::Down), (fallback, HealthState::Down)]);

        let (taken, via, next) =
            attempted(&hop, &host, port, upstream_decision(RuleClass::Require, 2)).await;

        assert_eq!(next.unwrap().peer_addr().unwrap(), primary);
        assert_eq!(taken, EffectiveHop::Upstream);
        assert_eq!(via, Some(written(primary)));
        assert_eq!(health_of(&hop, primary).state(), HealthState::Up);
        assert_eq!(health_of(&hop, fallback).state(), HealthState::Down);
    }

    #[tokio::test]
    async fn a_prefer_dial_with_nothing_up_goes_direct_at_once() {
        let (listener, host, port) = destination().await;
        let primary = upstream_answering(GRANTED).await;
        let fallback = upstream_answering(GRANTED).await;
        let hop = hop_over(&[(primary, HealthState::Down), (fallback, HealthState::Down)]);

        let (taken, via, next) =
            attempted(&hop, &host, port, upstream_decision(RuleClass::Prefer, 0)).await;

        assert_eq!(
            next.unwrap().peer_addr().unwrap(),
            listener.local_addr().unwrap()
        );
        assert_eq!(taken, EffectiveHop::FallbackDirect);
        assert_eq!(via, None);
        assert_eq!(health_of(&hop, primary).state(), HealthState::Down);
        assert_eq!(health_of(&hop, fallback).state(), HealthState::Down);
    }

    #[tokio::test]
    async fn a_prefer_dial_uses_the_selected_fallback() {
        let (_listener, host, port) = destination().await;
        let primary = closed_port().await;
        let fallback = upstream_answering(GRANTED).await;
        let hop = hop_over(&[(primary, HealthState::Down), (fallback, HealthState::Up)]);

        let (taken, via, next) =
            attempted(&hop, &host, port, upstream_decision(RuleClass::Prefer, 0)).await;

        assert_eq!(next.unwrap().peer_addr().unwrap(), fallback);
        assert_eq!(taken, EffectiveHop::Upstream);
        assert_eq!(via, Some(written(fallback)));
    }

    #[tokio::test]
    async fn a_dial_failure_flips_only_the_entry_it_dialled() {
        let (_listener, host, port) = destination().await;
        let primary = closed_port().await;
        let fallback = upstream_answering(GRANTED).await;
        let hop = hop_over(&[(primary, HealthState::Up), (fallback, HealthState::Up)]);

        let (taken, via, next) =
            attempted(&hop, &host, port, upstream_decision(RuleClass::Require, 2)).await;

        let failure = next.unwrap_err();
        assert!(
            UpstreamDown::carried_by(&failure).is_some(),
            "the selected upstream refused the connection: {failure}"
        );
        assert_eq!(taken, EffectiveHop::Upstream);
        assert_eq!(via, Some(written(primary)));
        assert_eq!(health_of(&hop, primary).state(), HealthState::Down);
        assert_eq!(health_of(&hop, fallback).state(), HealthState::Up);
    }

    #[tokio::test]
    async fn the_verdict_is_up_while_any_entry_is_selected() {
        let hop = hop_over(&[
            (closed_port().await, HealthState::Down),
            (closed_port().await, HealthState::Up),
        ]);
        let unselected = hop_over(&[
            (closed_port().await, HealthState::Down),
            (closed_port().await, HealthState::Down),
        ]);

        assert_eq!(hop.verdict(), HealthState::Up);
        assert_eq!(unselected.verdict(), HealthState::Down);
    }

    #[test]
    fn the_eager_window_outlasts_a_load_that_publishes_late() {
        assert!(
            NO_UPSTREAM_EAGER > LOAD_TIMEOUT,
            "the first load publishes on commit and its timeout starts after this window does, so \
             the fast tick has to outlast the whole run: {NO_UPSTREAM_EAGER:?} against \
             {LOAD_TIMEOUT:?}"
        );
    }

    #[tokio::test]
    async fn a_round_probes_every_entry() {
        let primary = upstream_answering(GRANTED).await;
        let fallback = upstream_answering(GRANTED).await;
        let published = published_over(&[primary, fallback]);
        let entries = published.snapshot();

        let pending = round(&entries, Vec::new()).await;
        let _pending = round(&entries, pending).await;

        assert_eq!(health_in(&published, primary).state(), HealthState::Up);
        assert_eq!(health_in(&published, fallback).state(), HealthState::Up);
    }

    #[tokio::test]
    async fn entries_confirmed_in_one_round_tie_and_the_primary_wins() {
        let primary = upstream_answering_after(GRANTED, SLOWER).await;
        let fallback = upstream_answering(GRANTED).await;
        let published = published_over(&[primary, fallback]);
        let entries = published.snapshot();

        let pending = round(&entries, Vec::new()).await;
        let _pending = round(&entries, pending).await;

        let primary = health_in(&published, primary).verdict();
        let fallback = health_in(&published, fallback).verdict();
        assert_eq!(primary.state, HealthState::Up);
        assert_eq!(fallback.state, HealthState::Up);
        assert_eq!(
            primary.changed_at, fallback.changed_at,
            "every verdict a round settles is stamped with the instant the round started"
        );
        assert_eq!(entries.selected(SystemTime::now(), RETURN_HOLD), Some(0));
    }

    #[tokio::test]
    async fn a_sequence_for_a_removed_address_cannot_close() {
        let upstream = upstream_answering(GRANTED).await;
        let published = published_over(&[upstream]);
        let pending = round(&published.snapshot(), Vec::new()).await;
        assert_eq!(pending.len(), 1, "one contradicting probe banks a sequence");

        published.publish(&listed(closed_port().await));
        published.publish(&listed(upstream));
        let pending = round(&published.snapshot(), pending).await;

        assert_eq!(
            health_in(&published, upstream).state(),
            HealthState::Down,
            "an address added back starts over, whatever was banked before its removal"
        );
        assert_eq!(pending.len(), 1, "the probe opens a sequence of its own");
    }

    #[tokio::test]
    async fn a_dial_logs_the_switch_it_is_first_to_see() {
        let home = tempfile::tempdir().unwrap();
        let paths = nhop_ipc::Paths::from_home(home.path());
        let (_listener, host, port) = destination().await;
        let primary = black_hole().await;
        let fallback = upstream_answering(GRANTED).await;
        let hop = hop_over(&[(primary, HealthState::Down), (fallback, HealthState::Up)]);
        let _silent = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let logging = tracing::subscriber::set_default(crate::logging::subscriber(&paths).unwrap());

        let (taken, via, _next) =
            attempted(&hop, &host, port, upstream_decision(RuleClass::Prefer, 0)).await;
        drop(logging);

        assert_eq!(taken, EffectiveHop::Upstream);
        assert_eq!(via, Some(written(fallback)));
        let mut switches = Vec::new();
        for file in crate::logging::files(&paths).unwrap() {
            let (lines, _offset) = crate::logging::read_from(&file, 0).unwrap();
            for line in lines {
                let Some(crate::logging::Logged::Switch(crate::logging::LoggedSwitch {
                    at: _,
                    from,
                    to,
                    cause,
                })) = crate::logging::logged(&line)
                else {
                    continue;
                };
                switches.push((from, to, cause));
            }
        }
        assert_eq!(
            switches,
            vec![(None, Some(written(fallback)), SwitchCause::Reload)],
            "the patrol is still waiting on the black-holed primary, so only the dial can log it"
        );
    }

    #[tokio::test]
    async fn a_sequence_survives_a_reload_that_keeps_its_address() {
        let upstream = upstream_answering(GRANTED).await;
        let other = closed_port().await;
        let published = published_over(&[upstream, other]);
        let pending = round(&published.snapshot(), Vec::new()).await;
        assert_eq!(pending.len(), 1, "one contradicting probe banks a sequence");

        published.publish(&listed_in_order(&[other, upstream]));
        let pending = round(&published.snapshot(), pending).await;

        assert_eq!(
            health_in(&published, upstream).state(),
            HealthState::Up,
            "a reordered address keeps its handle, so the confirming probe closes its sequence"
        );
        assert!(pending.is_empty(), "{pending:?}");
    }

    #[tokio::test]
    async fn a_dead_entry_does_not_slow_the_round() {
        let dead = black_hole().await;
        let live = upstream_answering(GRANTED).await;
        let published = published_over(&[dead, live]);
        let health = health_in(&published, live);
        let budget = PROBE_TIMEOUT + BRISK + PROBE_TIMEOUT / 2;
        let started = std::time::Instant::now();

        let _hop = UpstreamHop::start(published, PATIENT, BRISK, PATIENT);

        while health.state() == HealthState::Down {
            assert!(
                started.elapsed() < budget,
                "the live entry must be judged within one probe timeout and the confirm delay \
                 of the patrol starting, not after the dead entry's second timeout"
            );
            tokio::time::sleep(POLL).await;
        }
    }

    #[tokio::test]
    async fn a_probe_against_a_closed_port_leaves_the_verdict_down() {
        assert_eq!(probe(closed_port().await).await, HealthState::Down);
    }

    #[tokio::test]
    async fn a_probe_the_upstream_hangs_up_on_after_the_method_reply_flips_the_verdict_up() {
        let upstream = upstream_hanging_up(Heard::Method).await;

        assert_eq!(probe(upstream).await, HealthState::Up);
    }

    #[tokio::test]
    async fn a_probe_the_upstream_hangs_up_on_before_the_method_reply_leaves_the_verdict_down() {
        let upstream = upstream_hanging_up(Heard::Nothing).await;

        assert_eq!(probe(upstream).await, HealthState::Down);
    }

    #[tokio::test]
    async fn a_reset_after_the_method_reply_is_still_an_upstream_failure() {
        let failure = failed_dial(
            tokio_socks::Error::Io(io::ErrorKind::ConnectionReset.into()),
            Heard::Method,
        );

        match failure {
            DialFailure::Upstream(_failure) => (),
            DialFailure::Destination(answered) => {
                panic!("only a clean close is a refusal, got {answered}")
            }
            DialFailure::Unsent(local) => panic!("the dial was made, got {local}"),
        }
    }

    #[tokio::test]
    async fn a_probe_the_upstream_refuses_still_flips_the_verdict_up() {
        let upstream = upstream_answering(REFUSED).await;

        assert_eq!(probe(upstream).await, HealthState::Up);
    }

    #[tokio::test]
    async fn a_probe_answered_off_the_rfc_still_flips_the_verdict_up() {
        let upstream = upstream_answering(OFF_RFC).await;

        assert_eq!(probe(upstream).await, HealthState::Up);
    }

    #[tokio::test]
    async fn a_reply_off_the_rfc_leaves_the_verdict_up() {
        let (_listener, host, port) = destination().await;
        let hop = hop(upstream_answering(OFF_RFC).await, HealthState::Up, PATIENT);

        let failure = dial(&hop, &host, port, upstream_decision(RuleClass::Require, 1))
            .await
            .unwrap_err();

        assert!(
            UpstreamDown::carried_by(&failure).is_none(),
            "an upstream that answered at all is still serving: {failure}"
        );
        assert_eq!(verdict(&hop).state(), HealthState::Up);
    }

    #[tokio::test]
    async fn a_general_failure_reply_leaves_the_verdict_up() {
        let (_listener, host, port) = destination().await;
        let hop = hop(
            upstream_answering(GENERAL_FAILURE).await,
            HealthState::Up,
            PATIENT,
        );

        let failure = dial(&hop, &host, port, upstream_decision(RuleClass::Require, 1))
            .await
            .unwrap_err();

        assert!(
            UpstreamDown::carried_by(&failure).is_none(),
            "an upstream that answered 0x01 is still serving: {failure}"
        );
        assert_eq!(verdict(&hop).state(), HealthState::Up);
    }
}
