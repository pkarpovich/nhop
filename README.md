# nhop

[![CI](https://github.com/pkarpovich/nhop/actions/workflows/ci.yml/badge.svg)](https://github.com/pkarpovich/nhop/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Rule-based local proxy router for macOS.

Decides, per connection, what the next hop is: a corporate SOCKS5 proxy or the
destination itself. Runs as a background daemon with no GUI and no menu bar
presence; everything is driven from the CLI.

## Shape

- single binary: `nhop start` runs the daemon, every other subcommand is a client
  talking to it over a unix socket
- config is an executable script at `~/.config/nhop/init` that calls the CLI,
  so it can be fish, loops and all
- three rule classes: `require` (must go through the upstream, dialled whatever
  the health verdict says, error when it cannot be reached), `prefer` (try the
  upstream while the verdict is up, fall back to a direct connection) and
  `never` (always direct, matched before every other rule)
- the upstream is an ordered list: new connections go through the first entry
  that is up, and traffic returns to a higher-ranked entry only after it has
  stayed up for a minute
- listens for HTTP CONNECT and SOCKS5 on the ports the previous setup used, so
  clients pinned to them need no reconfiguration
- a `forward` opens a plain local port for one destination, so a client that
  speaks no proxy protocol still goes through the same rules

## Commands

`nhop start` is the daemon. Everything else connects to its socket, sends one
command and exits. The rule verbs and `upstream`, `listen`, `forward`, `on`,
`off` and `reload` mutate the ruleset; `status`, `rules`, `test`, `logs`, `tail` and
`doctor` read. Each of those six takes `--json` and then prints one JSON
document on stdout and nothing else. `nhop proxy status` is the exception: it
reads macOS rather than the daemon and prints three fixed lines.

| Command | What it does |
|---|---|
| `nhop start` | runs the daemon in the foreground until it is signalled |
| `nhop require <kind> <value>` | adds a rule that must traverse the upstream, dialled even while it is down |
| `nhop prefer <kind> <value>` | adds a rule that tries the upstream, direct when the verdict is down |
| `nhop never <kind> <value>` | adds a rule that is always dialled directly |
| `nhop upstream socks5://<ip>:<port> [socks5://<ip>:<port>...]` | points the router at its SOCKS5 upstreams, the first preferred and the rest as fallbacks in order |
| `nhop listen <http addr> <socks addr>` | moves the two front ends |
| `nhop forward <addr or port> <host>:<port>` | opens a local port whose every connection is routed to that destination |
| `nhop reload [path]` | re-runs the init script, or a different file and remembers it |
| `nhop on` | re-runs the remembered init script |
| `nhop off` | clears the live ruleset while both front ends keep listening |
| `nhop status` | reports uptime, listeners, forwards, the health of every upstream, last load, rule counts, system proxy |
| `nhop rules` | lists the live ruleset in declaration order |
| `nhop test <host>:<port>` | reports where a destination would be routed, without dialling it |
| `nhop logs` | prints the daemon log; `-f` follows, `--since 15m` limits the window |
| `nhop tail` | follows routing decisions as they are made |
| `nhop doctor` | runs the seven diagnostic checks |
| `nhop proxy on\|off\|status` | reads or sets the macOS proxy settings; `--service`, default `Wi-Fi` |

Exit codes: 0 success, 2 nothing there (no socket, no daemon, unknown thing), 3
upstream down, 4 malformed arguments, 1 everything else.

`nhop doctor` aggregates its own code from the checks - `daemon_reachable`,
`ports_bound`, `system_proxy`, `upstream_reachable`, `init_file`, `last_load`,
`log_writable` - rather than following that table: 0 when all seven pass, 3 when
`upstream_reachable` is the only failure, 1 otherwise. With no daemon answering
it still prints all seven, the unmade ones failed, and exits 1.

`--service` belongs to `nhop proxy` alone. The daemon always reads the `Wi-Fi`
service, so on a machine set up on another service `nhop status` reports the
system proxy as off and the `system_proxy` check of `nhop doctor` keeps failing.

## Rule classes

One canonical form, used on the command line and in the init file:

```
nhop <require|prefer|never> <suffix|cidr|port|keyword> <value>
```

The three classes differ only in what happens when the upstream is down:

- `require` - must traverse the upstream. The health verdict does not gate it:
  the selected upstream - or the first in the list while none is up - is dialled
  whatever its verdict says, with a budget of `REQUIRE_CONNECT_TIMEOUT`, 10
  seconds, and a failed dial is not retried on the next entry. Only an empty
  upstream list is refused before the network. When the dial does fail the
  connection fails the same way it always has: `502 Bad Gateway` on the HTTP
  front end, reply `0x04` on the SOCKS5 one, exit 3 from the CLI. For what only
  exists behind the upstream - an upstream that is merely slow still serves it,
  at the cost of waiting.
- `prefer` - tries the upstream and falls back to a direct connection when it is
  down. It is the class that reads the verdict, and its dial budget is
  `PREFER_CONNECT_TIMEOUT`, 2 seconds, because a fast fallback to the direct
  route it already has is the whole point. For public services routed through
  the upstream only for traffic volume.

  A connection that asked for the upstream and went direct anyway is marked in
  the log with a ` -> direct` suffix on the rule, so the silent fallback is
  visible:

  ```
  2026-09-03T19:53:11Z  teams.microsoft.com:443  upstream via rule 19 (prefer) -> direct  upstream down  431ms (dial 12ms)  -
  ```
- `never` - always dialled directly, and matched before every other rule.

That split is why nothing has to be toggled when the upstream goes away: bulk
traffic self-heals to direct and internal traffic fails honestly.

The four kinds:

- `suffix` - exact or dot-boundary match, case-insensitive, trailing dot stripped
- `cidr` - matches only hosts that are IP literals; a hostname never matches one
- `port` - exact equality, no ranges
- `keyword` - case-insensitive substring of the host, never of the port

Precedence: `never` rules first, then the rest in declaration order, first match
wins, no match is direct.

## Limits

The router carries TCP and nothing else. SOCKS5 `BIND` and `UDP ASSOCIATE` are
refused with reply `0x07`, so QUIC and every other UDP flow leaves the machine
without ever being routed; there is no DNS server and no TUN interception, so
only clients that use the system proxy or dial the two ports are covered at all.

The HTTP front end serves one request per connection: a `CONNECT` tunnel, or one
absolute-form plain-HTTP request with its body. Anything the client pipelines
behind that body is discarded rather than sent to the first request's next hop.
A request head over 8 KiB closes the connection without an answer.

An absolute-form request is rebuilt rather than forwarded byte for byte: the
target becomes origin-form, `Host` is regenerated from it as RFC 9112 requires
of a proxy, hop-by-hop fields are dropped and `Connection: close` is added.
`Transfer-Encoding` is kept, since the body travels with its framing intact.
The origin therefore ends the answer by closing, rather than the proxy
half-closing its write side - legal, but silently unanswered by some origins,
Apple's timestamp service among them.

Neither front end dials the address it accepted the connection on. A client that
asks nhop to connect it to nhop is answered `502 Bad Gateway` on the HTTP side
and reply `0x02` - RFC 1928's "connection not allowed by ruleset", which is what
a policy refusal is - on the SOCKS5 one, before any outbound socket is opened,
and the connection leaves one decision in the log carrying the refusal. The
destination is compared against the address the client actually reached, by IP
literal or by the name `localhost`; the unspecified addresses `0.0.0.0` and `::`
count as that address too, since connecting to one of them lands on a local one.
`nhop test` answers from the ruleset alone, so it still reports the route a
listening address would have taken - the front end refuses it at connection time
regardless. Two cases are deliberately out of scope: arriving on one front end
and asking for the other one's port, which costs a single useless connection
rather than a carousel, and short forms like `127.1` that only a resolver
expands - names are not resolved on the hot path.

## Forwards

The two front ends learn the destination from the client: a `CONNECT` line, a
SOCKS5 request. A forward is a third front end whose destination is fixed when
it is declared:

```fish
nhop forward 19000 app.internal.example.com:9000
nhop forward 127.0.0.1:19001 other.internal.example.com:9000
```

A bare port binds on `127.0.0.1`. Every connection accepted on the port is
routed exactly as a SOCKS5 request for that destination would be - the same
rule decision, the same dial, the same line in the log with the destination's
name on it - so a `require` rule covering the host sends the port through the
upstream with the name resolved there. The client connects to the local port as
if it were the service itself, which is what a client that speaks no proxy
protocol needs.

Two things follow from having no proxy protocol on the connection. A dial that
is refused or fails closes the client without an answer, because there is no
reply to carry one; the reason is on the log line. And a client that verifies
the name it dialled against what it is served sees the local address instead,
so it has to be told the name it should expect.

Forwards belong to the init file like rules do: a run declares the whole set,
an address declared twice fails the run on `add_forward`, and a commit closes
the ports the new set no longer names. A port that stays declared keeps its
listener and takes the new destination, so a reload never closes a port it is
about to reopen. `nhop off` leaves forwards bound, as it leaves the two front
ends bound: with the rules cleared they dial their destination directly.

## Long-lived connections

Every socket the router relays a connection over carries TCP keepalive: 15
seconds idle, 15 seconds between probes, 4 lost probes and the connection is
declared dead - health probes are exempt, since they live milliseconds. 15
seconds is what Go's dialer uses and sits well inside the safe band; Chrome does
the same at 45 for its own direct sockets. What it buys differs per hop, and
both halves are the point:

- **direct connections** cross the home NAT, so the probes refresh the router's
  mapping. Consumer routers drop idle established TCP long before the two hours
  RFC 5382 asks of them - the network this was written for cuts at about 25
  minutes - and a tunnel through nhop that sent no keepalive of its own died
  there while the browser's direct sockets survived. With keepalive, idle
  long-poll connections stop dying and the browser stops handing out dead
  pooled tunnels.
- **upstream connections** terminate on the LAN at the SOCKS5 proxy, so they
  refresh no NAT mapping. What keepalive buys there is bounded dead-peer
  detection: a powered-off proxy host surfaces in about 75 seconds instead of
  hanging until the OS gives up, so descriptors stop piling up in dying states.
  The hop onward from the proxy is beyond this router's reach.

The client half is loopback and gets nothing - loopback cannot die silently.

## The upstream verdict

`up` or `down`. `prefer` reads it - that is the whole of what it routes, the
choice between the upstream and the direct route waiting behind it. `require`
only writes it: it dials whenever an upstream is configured at all, so its
dials are evidence about the upstream rather than something the verdict may
veto. Every upstream in the list has a verdict of its own. A prober patrols
every upstream every 5 seconds in **both** states, starting with a probe as
soon as the daemon has an upstream address rather than after a first interval,
so a proxy that went away is found by the prober and not by whichever
connection dials next.

A probe that disagrees with the live verdict does not move it. It opens a
pending sequence, and a confirming probe a second later has to agree before the
verdict changes; anything else discards the sequence - a probe agreeing with the
current verdict, or a verdict moved by another path. That hysteresis is why one
missed probe against a momentarily loaded proxy, a transient loss or the instant
after the Mac wakes does not send `prefer` traffic direct, and why one stray
answer while the proxy host boots does not declare the upstream alive. It is
paid for in seconds: a verdict change lands within the probe interval plus
the confirm delay plus two probe timeouts - about ten seconds against a host
that black-holes, closer to six against one that refuses fast.

A real dial is not a probe. It is evidence a user already paid for, so it moves
the verdict at once in both directions and without hysteresis: an upstream-side
failure flips it down on that one failure, and a connection through the
upstream, or a SOCKS reply about the destination that proves the upstream is
serving, flips it up. Both writes are guarded by the address they were made
against, so a dial that started before a reload and lands after it cannot move
the verdict of an upstream it never touched.

Every turnover is written to the log as a line of its own, whichever path caused
it:

```
2026-09-03T19:28:46Z  verdict socks5://192.168.7.20:1080 up -> down  (dial)
```

The cause is `dial` or `probe`. In `--json` the same record is four fields,
`upstream`, `verdict_from`, `verdict_to` and `cause`; a line from a version
before the upstream list has no `upstream` and renders without the address. It is a log record only - `nhop tail`
streams routing decisions and never carries it.

Because `require` no longer refuses on the verdict, a genuinely dead upstream
costs one dial per connection instead of an instant refusal. Measured against
the real upstream host:

| Upstream state | Cost of one `require` dial |
|---|---|
| host up, proxy not started | about 1 s - the SYN is answered and refused |
| host powered off, first ~50 s | the full 10 s budget: the SYN queues behind an ARP that never answers and the kernel never fails the connect on its own |
| host powered off, afterwards | under 30 ms, until the kernel re-probes the neighbour and the 10 s window briefly returns |

That is the price of serving a slow upstream instead of declaring it dead:
without dialling, "off" and "stalled" are indistinguishable.

## Fallback upstreams

`nhop upstream` takes the whole list in order of preference:

```fish
nhop upstream socks5://192.0.2.10:1080 socks5://192.0.2.11:1080
```

The common shape is a primary that is sometimes off and a fallback that is
always on, both offering an equivalent SOCKS5 proxy into the same network. A
second `nhop upstream` line replaces the whole list, as it replaced the single
upstream before. An address named twice in one command fails the run, and the
previous list keeps serving. A one-entry list behaves exactly as the single
upstream always has, so an existing init file needs no change.

**Each entry has its own verdict.** The prober patrols every entry each round,
concurrently, with the hysteresis described above; a real dial moves the
verdict of the entry it dialled and of no other. A reload keeps the verdict of
every address the new list still names, so reordering or extending the list
does not send `prefer` traffic direct while the prober re-confirms. A new
address starts `down`, as every entry does when the daemon starts.

**Selection.** New connections go through the selected entry, which is:

1. the first entry in the list that is `up` and has stayed up for
   `RETURN_HOLD`, 60 seconds;
2. otherwise the `up` entry that has been up longest, ties going to list order;
3. otherwise nothing.

Losing traffic is immediate - an entry that goes `down` is never selected - but
winning it back waits for the hold. A primary that has just come back does not
take traffic from a fallback that is serving until it has stayed up a full
minute. The hold is there because a flapping primary is the normal failure: the
upstream this was written for turned its verdict over about every 30 seconds
while its host struggled, and twice that keeps such a primary from ever winning
traffic back, while one that is genuinely back takes over within a minute plus
one probe cycle. Step 2 keeps the cases with nothing held immediate: at start
every entry the prober confirms in the same round ties, so the primary serves
at once, and a fallback that came up first is not preempted by a primary that
came up a moment after it.

**Open connections are never moved.** A connection dials once, when it is
accepted, through the entry selected then, and keeps it until it ends. A switch
changes where the next connection goes and nothing else; there is no retry of
one connection on the next entry either, since that would stack dial budgets
into a hang no single budget explains.

What each class does with the list:

| Class | An entry is selected | Nothing is selected |
|---|---|---|
| `require` | dials it with the require budget | dials the first entry with the require budget; an empty list is refused before the network |
| `prefer` | dials it with the prefer budget, direct on failure | direct at once (`fallback_direct`) |
| `never` / no rule | direct | direct |

`require` dials the first entry when nothing is up because that is the one the
operator ranked first, and a successful dial flips its verdict up at once, which
makes it the selected entry for the connections after it. Forwards route
through the same rules and follow selection with nothing of their own.

**The cold-start window.** Right after the daemon starts, and after a reload
that adds addresses, the new entries are `down` until two agreeing probes. At
start the first round goes out at once, so the window is the confirm delay plus
the probe time, around a second. A reload does not wake the prober: the new
entries wait for the round it next starts, up to the 5 second probe interval,
so the window after a reload can reach about six seconds. During that window
`prefer` goes direct and `require` dials the first entry, so with the primary
off a connection made then can cost the full 10 second
`REQUIRE_CONNECT_TIMEOUT`.

**Up means the proxy answers, not that the network behind it works.** A probe
asks an entry to connect to its own address and counts any reply as `up`, and a
real dial that fails at the destination proves the proxy is serving, so it
counts as `up` too. A connection the proxy closes after it chose an auth
method, with no reply to the request, is such a reply: an `ssh -D` or `ssh -R`
dynamic forward refuses a destination it cannot open that way. A close before
the method reply, or a reset, still counts as `down`. An
entry whose SOCKS server is alive but whose own path into the remote network is
down therefore stays `up`, its dials fail at the destination, and no failover
happens even though the fallback would serve them.

`nhop status` prints one line per entry in list order, the first under
`upstream` and the rest under `fallback`, marking the selected one; a one-entry
list prints the single line it always has, with no mark. `--json` carries the
list as `upstreams`, each with `addr`, `health`, `health_changed_at` and
`selected`, beside the unchanged `upstream`, `health` and `health_changed_at`
of the first entry:

```
upstream      socks5://192.0.2.10:1080 down since 2026-02-02T02:40:00Z
fallback      socks5://192.0.2.11:1080 up since 2026-02-02T02:41:00Z (selected)
```

The log names the entry behind every turnover, and writes a line of its own
each time the selected entry changes, `none` standing for nothing selected. A
turnover names the address as it was first written: an entry a reload keeps
under another spelling (`192.0.2.10:1080` for `socks5://192.0.2.10:1080`) keeps
its verdict and its first spelling in verdict lines, and is no switch:

```
2026-10-07T09:12:31Z  verdict socks5://192.0.2.10:1080 up -> down  (dial)
2026-10-07T09:12:31Z  switch socks5://192.0.2.10:1080 -> socks5://192.0.2.11:1080  (down)
```

The cause of a switch is `down` (the selected entry was lost), `held` (a
higher-ranked entry stayed up for the hold), `recovered` (an entry came up
while none was selected) or `reload` (the list itself changed). In `--json` a
switch is `upstream_from`, `upstream_to` (empty for none) and `switch_cause`,
and a turnover gains `upstream`. Switches are log records only, like
turnovers - `nhop tail` never carries them - but every decision through an
upstream names the entry that carried it after the rule, as `via` in `--json`:

```
warehouse.corp.example:443  upstream via rule 2 (require) @ socks5://192.0.2.11:1080  upstream up  1204ms (dial 9ms)  -
```

`nhop doctor` keeps one `upstream_reachable` check. It connects to every entry
at once, fails only when none answers, and names each entry in its detail with
`reachable` or `unreachable` and its verdict. Failing whenever any entry is
unreachable would turn it red for the normal state of this feature, a primary
that is sometimes off. `nhop test` reports the entry a dial would use now: the
selected one, or the first while nothing is selected.

## Init file

`~/.config/nhop/init` is the profile. The daemon runs it as a program at start
and on `reload`, so its shebang picks the interpreter - fish, loops and all. It
runs with the working directory set to `~/.config/nhop` and the directory of the
running `nhop` binary prepended to `PATH`, so a plain `nhop` inside it reaches
the daemon whose run it belongs to.

Loads are atomic. The daemon stamps each run with an id, passes it to the script
as `NHOP_LOAD_ID`, and the CLI hands it back on every mutating command, so those
commands accumulate in a staging ruleset instead of touching live traffic. The
staged set goes live only when the script exits zero; a failed command, a
non-zero exit or a run exceeding 30 seconds leaves the previous ruleset serving
traffic and records which command failed in `nhop status`. A half-applied rule
set on a router means traffic silently taking the wrong path, which is why there
is no incremental mode. Anything the script spawns has to inherit that variable:
a command reaching the daemon without it while a run is in flight is refused.

A missing init file is not an error. Until the first load commits the ruleset is
empty and every connection is direct - `nhop status` says so.

`packaging/nhop.init.example` is a commented starting point with placeholders.

The daemon runs the script with whatever `PATH` its launcher gave it. Under
`brew services` that is Homebrew's own service path, which covers interpreters
installed by brew; a hand-written LaunchAgent has to set `PATH` itself, or the
script needs an absolute shebang.

### A worked example

Nothing below is real. It is the Scranton branch of the Dunder Mifflin Paper
Company, working from home after the Sabre acquisition, and it exists to show
what pushes a destination into one class rather than another.

The setup: a VM on the home LAN runs the corporate VPN client and exposes a
SOCKS5 proxy on `192.168.7.20:1080`. Everything Dunder Mifflin lives behind it.

```fish
#!/usr/bin/env fish

nhop upstream socks5://192.168.7.20:1080

# Home LAN and the branch printer. Matched before every other rule, so nothing
# below can accidentally drag them into the tunnel.
nhop never cidr 192.168.7.0/24
nhop never suffix pyramid.local

# Only reachable through the VPN, so a direct attempt cannot succeed - better a
# clear 502 than a minute of silence.
nhop require suffix corp.dundermifflin.com
nhop require keyword sabre   # sabre-erp, sabre-sso, whatever it is called this quarter

# Public, and routed through the VPN for policy rather than reachability. When
# the VM is off these keep working over the ordinary connection.
nhop prefer suffix dundermifflin.com
nhop prefer suffix wuphf.com

# The init file is a program, so the branch subnets are a loop. A cidr rule only
# ever catches a client that already dials an IP literal - nothing here resolves
# a hostname to an address to see whether it lands in one of these.
for subnet in 10.15.0.0/16 10.20.0.0/16 10.30.0.0/16 10.99.0.0/16
    nhop require cidr $subnet   # Scranton, Utica, Stamford, corporate NYC
end
```

The split is the whole point. `warehouse.corp.dundermifflin.com` is `require`
because it does not exist outside the VPN; `dundermifflin.com` is `prefer`
because it is a public website that merely ought to be reached from a corporate
address. With the VM shut down for the weekend the first fails - after a dial
that costs up to the 10 second `require` budget, not instantly - and the second
still loads, and no rule had to be edited to get there.

Check any of it without opening a connection. Rules are numbered from zero in
declaration order:

```
$ nhop test warehouse.corp.dundermifflin.com:443
upstream via rule 2 (require) to socks5://192.168.7.20:1080

$ nhop test pyramid.local:9100
never via rule 1 (never) to pyramid.local:9100

$ nhop test 10.15.4.9:445
upstream via rule 6 (require) to socks5://192.168.7.20:1080

$ nhop test example.net:443
direct via no rule to example.net:443
```

## Filesystem contract

| Path | Purpose |
|---|---|
| `~/.config/nhop/init` | executable rule script, run at daemon start and on `reload` |
| `~/.local/state/nhop/nhop.sock` | IPC socket, mode 0600 |
| `~/.local/state/nhop/nhop.pid` | single-instance guard, held under an advisory `flock` |
| `~/.local/state/nhop/nhop.log.<date>` | JSON-lines log, one file per day, 7 kept; `nhop logs` reads them all |
| `~/.local/state/nhop/launchd.{out,err}.log` | what launchd caught of stdout and stderr, startup failures only |

The socket deliberately does not live in `/tmp`: a world-writable socket would
let any local process rewrite this machine's traffic routing.

## Install

Two ways to get the daemon onto the machine: Homebrew, which is the normal one,
or a build from source. Both then need the same one-time configuration below -
the init file, the system proxy and the Local Network grant. Commands are
written for fish.

### Homebrew

```
brew install pkarpovich/apps/nhop
brew services start nhop
```

The formula installs the signed binary and writes and loads its own launch
agent, so the daemon starts at login and is restarted when it dies. That agent
runs with Homebrew's service `PATH`, which is what lets a `#!/usr/bin/env fish`
shebang in the init file resolve. Its stdout and stderr go to
`$(brew --prefix)/var/log/nhop.log` and `nhop.err.log`.

### From source

Building needs the pinned toolchain (`mise install`, Rust 1.97) and a `Developer
ID Application` identity in the login keychain; `mise run check` is the full
gate - `cargo fmt --check`, `cargo clippy --all-targets -D warnings`,
`cargo test`. Cutting a release is `docs/releasing.md`.

**1. Build and sign.** macOS denies local-subnet access to binaries that are not
properly signed and reports the denial as `No route to host`, so a Developer ID
signature is not optional here. The team id is the parenthesised suffix of the
identity, never a literal in this repo:

```
security find-identity -v -p codesigning
./scripts/build-signed.sh <TEAM_ID>
```

The script builds release, signs with the hardened runtime, verifies with
`codesign --verify --strict` and prints the identifier it signed under.

**2. Install the binary and the directories.**

```
mkdir -p ~/.local/bin ~/.config/nhop ~/.local/state/nhop
install -m 755 target/release/nhop ~/.local/bin/nhop
```

**3. Load the LaunchAgent.** The plist carries `{{HOME}}` where an absolute home
directory has to go, because launchd expands neither `~` nor `$HOME`:

```
sed "s|{{HOME}}|$HOME|g" packaging/dev.pkarpovich.nhop.plist \
    > ~/Library/LaunchAgents/dev.pkarpovich.nhop.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/dev.pkarpovich.nhop.plist
```

It sets `RunAtLoad` and `KeepAlive`, so launchd starts the daemon at login and
restarts it when it dies, and points stdout and stderr at
`~/.local/state/nhop/launchd.out.log` and `launchd.err.log`. Those two catch
startup failures only; the daemon's own JSON log is
`~/.local/state/nhop/nhop.log.<date>`, read with `nhop logs`. `PATH` is set in the
plist because launchd's default does not include Homebrew and
`#!/usr/bin/env fish` has to resolve.

### Configure

Both install paths end here.

**1. Write the init file.** It is the profile: the rule set is whatever this
script declares, and it is re-run on `nhop reload`.

```
mkdir -p ~/.config/nhop
curl -fsSL https://raw.githubusercontent.com/pkarpovich/nhop/main/packaging/nhop.init.example \
    -o ~/.config/nhop/init
$EDITOR ~/.config/nhop/init
chmod +x ~/.config/nhop/init
```

From a checkout, `cp packaging/nhop.init.example ~/.config/nhop/init` says the
same thing. The example ships with placeholders and its own first line is a
notice rather than a shebang - replace every line marked `# replace` and delete
that first line so the shebang leads. A missing init file is not an error; until
the first load commits, the ruleset is empty and every connection is direct.

**2. Point macOS at the daemon, once.** The daemon never touches the system
proxy itself:

```
sudo nhop proxy on
```

This asks the running daemon for its listen addresses and sets the HTTP, HTTPS
and SOCKS proxies of the Wi-Fi service to them, plus the bypass list
(`localhost`, `127.0.0.1`, `*.local`, `169.254/16`). Another service takes
`--service '<name>'`. Without root it refuses and prints the exact `sudo`
invocation instead of prompting. `sudo` keeps `HOME` on macOS, so root reaches
the operator's socket rather than root's own state directory.

**3. Grant Local Network access on first run.** macOS should prompt the first
time the daemon dials the upstream. If it does not, enable `nhop` by hand under
System Settings -> Privacy & Security -> Local Network. A denial surfaces as
`No route to host` rather than as a permission error, which is what `nhop
doctor` reports as a probable Local Network denial.

**4. Check the result.**

```
nhop doctor
nhop status
```

## Uninstall

The order matters. `sudo nhop proxy off` goes **first**: removing the agent
before it leaves macOS pointing every app at ports nothing listens on.

Installed with Homebrew:

```
sudo nhop proxy off
brew services stop nhop
brew uninstall nhop
rm -r ~/.config/nhop ~/.local/state/nhop
```

Installed from source:

```
sudo nhop proxy off
launchctl bootout gui/$(id -u)/dev.pkarpovich.nhop
rm ~/Library/LaunchAgents/dev.pkarpovich.nhop.plist
rm ~/.local/bin/nhop
rm -r ~/.config/nhop ~/.local/state/nhop
```

Confirm with `nhop proxy status` before removing the binary - all three settings
must read `off`.

## Agent-friendly by design

A router that decides where every connection goes is only as good as your ability
to ask it what it did. Everything it reports is machine-readable, so a coding
agent asked to work out why something is slow or unreachable can do it without
guessing:

- **`--json` on every read command** - `status`, `rules`, `test`, `logs`, `tail`,
  `doctor`. With the flag they print one JSON document on stdout and nothing
  else, so no output has to be scraped out of prose that changes wording later.
- **Exit codes carry meaning** - 0 success, 2 nothing there, 3 upstream down, 4
  malformed arguments, 1 everything else. A script can branch without reading a
  message.
- **The log is JSON lines**, one object per record - routing decisions, upstream
  verdict turnovers, upstream switches and the startup open-file limit - so `jq` answers questions
  the tool has no command for. Filter on the fields you want rather than reading
  every line as a decision.
- **No interactive prompts anywhere.** Every command either acts or fails with a
  message. Nothing waits on a human.

### Is it my proxy?

`nhop doctor` runs seven checks and exits non-zero if any fails. It is the first
thing to run and usually the last:

```
$ nhop doctor
ok    daemon_reachable  the daemon answered on ~/.local/state/nhop/nhop.sock
ok    ports_bound       http on 127.0.0.1:7890, socks5 on 127.0.0.1:7891
ok    system_proxy      Wi-Fi sends http and https to 127.0.0.1:7890 and socks to 127.0.0.1:7891
ok    upstream_reachable  socks5://… answered, the verdict is up
```

It knows one macOS trap by name: a denied Local Network permission surfaces as
`No route to host`, not as a permission error, so the `upstream_reachable` check
says so and names the remedy rather than reporting a routing fault.

### Why did this host go there?

`nhop test` answers without opening a connection, so it is safe to run against
production hostnames:

```
$ nhop test warehouse.internal.example:443 --json
{"decision":"upstream","rule_index":5,"class":"require","next_hop":"socks5://…"}
```

`rule_index` is the position in `nhop rules`, so the answer points at the exact
line of the init file that decided it. A destination that matches nothing comes
back as `direct` with a null rule.

### What actually happened to that request?

`nhop tail` follows decisions live; `nhop logs --since 15m` reads back. With
`--json` both feed `jq`. Which upstream hosts are slow:

```
nhop logs --since 1h --json |
  jq -rs '[.[] | select(.fields.decision=="upstream")]
          | group_by(.fields.host)
          | map({host: .[0].fields.host, worst: (map(.fields.duration_ms) | max)})
          | sort_by(-.worst) | .[:5][] | "\(.host)  \(.worst)ms"'
```

Only the connections that failed, with the reason:

```
nhop logs --since 1h --json |
  jq -r 'select(.fields.error) | "\(.fields.host):\(.fields.port)  \(.fields.error)"'
```

Every decision event carries `host`, `port`, `decision`, `rule_index`, `class`,
`upstream` (the verdict of the selected upstream at the time, `down` when none
was selected), `connect_ms`, `hop` (`direct`, `upstream` or `fallback_direct`,
the way the bytes actually went), `via` (the upstream that carried it, present
only when `hop` is `upstream`), `duration_ms` and `error`. The two timings answer different questions: `connect_ms` is the dial
alone, `duration_ms` the whole connection, so "slow to reach" and "held open for
an hour" stop looking alike. `connect_ms` is absent only when nothing was
dialled - a `require` destination with no upstream configured, or a request for
the front end's own listening address, the same two cases that leave `hop`
absent - and present on a failed dial as well, so an attempt that cost two
seconds before failing is still visible. The plain text form of `logs` and
`tail` carries it too, as a `(dial 37ms)` suffix on the lifetime. Hostnames and ports only - no request
bodies, headers or credentials are ever logged.

The first line of a run is not a decision but the open-file limit the daemon
raised itself to, as `open_files_soft` and `open_files_hard`. It is there because
running out of descriptors does not look like running out of descriptors: a
router spends two per connection, and once the table is full `getaddrinfo` has
none left either, so every destination starts failing to resolve. An `error` of
`Too many open files` or a burst of `failed to lookup address information` in the
log means the limit, not the network.

### Did my rule change land?

`nhop reload` re-runs the init script and either commits the whole new ruleset or
keeps the old one. `nhop status` then reports the outcome:

```
$ nhop status --json | jq '{last_load, rules}'
{"last_load":{"at":"…","outcome":"ok","command":null},"rules":{"require":9,"prefer":20,"never":5}}
```

An `outcome` of `failed` carries the command that broke in `command`, and the
previous ruleset is still the one serving traffic.

### Health gate in a script

```fish
if nhop doctor >/dev/null
    echo "routing is healthy"
else if test $status -eq 3
    echo "no upstream answers - require rules still dial the first one, prefer rules go direct"
end
```

## Three constraints behind the design

Each of these looks like an arbitrary choice and is not.

**The default ports are not a preference.** An API client on the target machine
is pinned to `127.0.0.1:7891` SOCKS5 by hand and ignores the macOS system proxy
entirely. That is why the front ends default to `127.0.0.1:7890` (HTTP) and
`127.0.0.1:7891` (SOCKS5), and why moving the SOCKS port with `nhop listen`
breaks that client silently - it will keep dialling 7891.

**The binary must be signed, and the failure does not look like a permission
problem.** macOS Local Network privacy denies local-subnet access to binaries
that are not properly signed and reports the denial as `EHOSTUNREACH`, "No route
to host" - never as a permission error. An ad-hoc-signed build therefore looks
like a broken upstream. `nhop doctor` names this: on `EHOSTUNREACH` while
dialling the upstream it reports a probable Local Network denial and the remedy.
The permission has to be confirmed under launchd, not only from a terminal.

**`nhop off` clears the rules but keeps both listeners bound, on purpose.** For
the pinned client above, a closed port is not "no proxying" - it is
`connection refused`, i.e. no connectivity at all. With the listeners up and the
ruleset empty every connection is served and dialled directly, which is what
"off" has to mean here. The same reasoning applies to stopping the daemon: don't,
unless the system proxy is off and the pinned client is expected to fail.
