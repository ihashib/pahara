//! Responder: a small root process that performs a fixed set of actions when the analyzer asks.
//! Accepts only the analyzer's uid (SO_PEERCRED), re-checks every request (never-ban list, private
//! and Tailscale ranges, current SSH sessions), takes lockdown and isolation settings from
//! root-owned config, and rate-limits. No shell: nft rulesets are built from typed values and
//! passed on stdin.

use std::collections::{BTreeSet, VecDeque};
use std::net::IpAddr;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::sys::{self, run, run_input, secs};

pub const SOCKET: &str = "/run/pahara-responder/responder.sock";
pub const BAN_TABLE: &str = "pahara";
pub const ISOLATE_TABLE: &str = "pahara_isolate";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "do", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Ban {
        ip: IpAddr,
        reason: String,
        /// What it blocks: one address can be many people (carrier-grade NAT).
        #[serde(default)]
        scope: Scope,
    },
    Unban {
        ip: IpAddr,
    },

    /// Cut the network except loopback, Tailscale, alert email, DNS, and SSH from
    /// response.isolate_allow_ssh_from (root-owned settings only, never from the request).
    Isolate {},
    Release {},
    Lockdown {
        reason: String,
    },

    /// Snapshot the machine; `pid` is the suspect, if known.
    Evidence {
        pid: Option<u32>,
        /// Suspect's parent at detection, used if the suspect already exited.
        #[serde(default)]
        parent: Option<u32>,
    },

    /// Stop (SIGSTOP) an AI agent and everything under it (only with agents.freeze). `agent_pid`
    /// must still be an agent; 0 means it is known only by `pid`'s environment.
    Freeze {
        agent_pid: u32,
        pid: Option<u32>,
    },

    /// Kill the process and end its login session (only with response.end_session). Nothing happens
    /// if the pid no longer runs `exe`.
    EndSession {
        pid: u32,
        exe: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub ok: bool,
    pub text: String,
}

fn reply(ok: bool, text: impl Into<String>) -> Reply {
    Reply {
        ok,
        text: text.into(),
    }
}

// ---------- server ----------

pub struct Opts {
    pub socket: PathBuf,
    pub state: PathBuf,
    /// uid allowed to send requests (the analyzer).
    pub allow_uid: u32,
}

pub fn serve(cfg: &Config, o: &Opts) -> Result<()> {
    std::fs::create_dir_all(o.state.join("evidence"))?;
    if let Some(d) = o.socket.parent() {
        std::fs::create_dir_all(d)?;
    }
    let _ = std::fs::remove_file(&o.socket);
    let l = UnixListener::bind(&o.socket)
        .with_context(|| format!("listening on {}", o.socket.display()))?;
    // only the analyzer's group may connect
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&o.socket, std::fs::Permissions::from_mode(0o660))?;
    std::os::unix::fs::chown(&o.socket, Some(0), crate::fsutil::gid_of("pahara"))?;
    // keep isolation in force: re-apply after a firewall reload or flush, and refresh per-service
    // exceptions (cgroup ids change on restart)
    {
        let (cfg, state) = (cfg.clone(), o.state.clone());
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(30));
                keep_isolated(&cfg, &state);
            }
        });
    }
    let mut bans: VecDeque<Instant> = VecDeque::new();
    let mut ends: VecDeque<Instant> = VecDeque::new();
    let mut last_evidence: Option<(Instant, String)> = None;
    let mut collecting: Option<std::thread::JoinHandle<()>> = None;
    for s in l.incoming().flatten() {
        let uid = crate::ipc::peer_uid(&s).unwrap_or(u32::MAX);
        if uid != o.allow_uid && uid != 0 {
            continue;
        }
        let mut s = s;
        let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
        let Ok(req) = read_json::<Request>(&mut s) else {
            continue;
        };
        let rep = match req {
            // lifting a response is root's job, never the analyzer's
            Request::Release {} | Request::Unban { .. } if uid != 0 => {
                reply(false, "only root may lift a response or a ban")
            }
            // bans have their own budget so a ban flood can't crowd out isolation or evidence
            Request::Ban { .. } => {
                while bans
                    .front()
                    .is_some_and(|t| t.elapsed() > Duration::from_secs(60))
                {
                    bans.pop_front();
                }
                if bans.len() >= 60 {
                    reply(false, "ban limit reached for this minute")
                } else {
                    bans.push_back(Instant::now());
                    handle(cfg, &o.state, req)
                }
            }
            // small budget for ending sessions
            Request::EndSession { .. } => {
                while ends
                    .front()
                    .is_some_and(|t| t.elapsed() > Duration::from_secs(60))
                {
                    ends.pop_front();
                }
                if ends.len() >= 5 {
                    reply(false, "session-ending limit reached for this minute")
                } else {
                    ends.push_back(Instant::now());
                    handle(cfg, &o.state, req)
                }
            }
            // one evidence collection per 10 minutes so a stream of signs can't fill the disk
            Request::Evidence { .. } => match &last_evidence {
                Some((t, text)) if t.elapsed() < Duration::from_secs(600) => reply(
                    true,
                    format!(
                        "evidence was saved {} s ago:\n{text}",
                        t.elapsed().as_secs()
                    ),
                ),
                // collected on a thread with a deadline: a hanging read (FUSE, stuck command) must
                // not block isolating, banning or releasing
                _ if collecting.as_ref().is_some_and(|h| !h.is_finished()) => {
                    reply(false, "evidence collection still running")
                }
                _ => {
                    let (tx, rx) = std::sync::mpsc::channel();
                    let (c, st) = (cfg.clone(), o.state.clone());
                    collecting = Some(std::thread::spawn(move || {
                        let _ = tx.send(handle(&c, &st, req));
                    }));
                    match rx.recv_timeout(Duration::from_secs(60)) {
                        Ok(r) => {
                            if r.ok {
                                last_evidence = Some((Instant::now(), r.text.clone()));
                            }
                            r
                        }
                        Err(_) => reply(
                            false,
                            "evidence collection is taking over a minute; it goes on in the background (sudo ls /var/lib/pahara/evidence)",
                        ),
                    }
                }
            },
            other => handle(cfg, &o.state, other),
        };
        let _ = write_json(&mut s, &rep);
    }
    Ok(())
}

fn handle(cfg: &Config, state: &Path, req: Request) -> Reply {
    let r = match req {
        Request::Ban { ip, reason, scope } => ban(cfg, ip, &reason, scope),
        Request::Unban { ip } => unban(ip),
        Request::Isolate {} => isolate(cfg, state),
        Request::Release {} => release(state),
        Request::Lockdown { reason } => {
            if state.join("LOCKDOWN").exists() {
                Ok("already in lockdown".into())
            } else {
                sys::syslog("pahara-responder", 2, &format!("lockdown: {reason}"));
                Ok(format!(
                    "LOCKDOWN: {}",
                    crate::lockdown::lock(cfg, state).join("; ")
                ))
            }
        }
        Request::Evidence { pid, parent } => evidence(state, pid, parent),
        Request::EndSession { pid, exe } => end_session(cfg, pid, &exe),
        Request::Freeze { agent_pid, pid } => freeze(cfg, state, agent_pid, pid),
    };
    match r {
        Ok(t) => reply(true, t),
        Err(e) => reply(false, format!("{e:#}")),
    }
}

// ---------- framing (as in ipc: 4-byte length + JSON, capped) ----------

fn write_json<T: Serialize>(s: &mut UnixStream, v: &T) -> Result<()> {
    use std::io::Write;
    let b = serde_json::to_vec(v)?;
    s.write_all(&(b.len() as u32).to_be_bytes())?;
    s.write_all(&b)?;
    Ok(())
}

fn read_json<T: for<'de> Deserialize<'de>>(s: &mut UnixStream) -> Result<T> {
    use std::io::Read;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut len = [0u8; 4];
    s.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    if n > 64 * 1024 {
        bail!("request too large");
    }
    let mut b = vec![0u8; n];
    s.read_exact(&mut b)?;
    Ok(serde_json::from_slice(&b)?)
}

/// Send a request (analyzer side).
pub fn ask(socket: &Path, req: &Request) -> Reply {
    let go = || -> Result<Reply> {
        let mut s = UnixStream::connect(socket)?;
        s.set_write_timeout(Some(Duration::from_secs(10)))?;
        write_json(&mut s, req)?;
        s.set_read_timeout(Some(Duration::from_secs(300)))?;
        read_json(&mut s)
    };
    go().unwrap_or_else(|e| reply(false, format!("responder unreachable: {e:#}")))
}

// ---------- bans ----------

/// Never banned: private, loopback, link-local, CGNAT/Tailscale (100.64/10), ULA (incl.
/// fd7a:115c:a1e0::/48), multicast, reserved, and NAT64 (one address stands for the whole IPv4
/// internet behind it).
pub fn reserved(ip: &IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_broadcast()
                || a.is_multicast()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x64 && s[1] == 0xff9b)
                || (s[0] == 0x2001 && s[1] == 0)
        }
    }
}

/// Ban scope: the address for IPv4, the /64 for IPv6 (one host can use any address in its /64).
pub fn ban_net(ip: IpAddr) -> IpNet {
    match ip.to_canonical() {
        IpAddr::V4(a) => IpNet::from(IpAddr::V4(a)),
        IpAddr::V6(a) => IpNet::V6(
            ipnet::Ipv6Net::new(a, 64)
                .expect("64 is a valid prefix")
                .trunc(),
        ),
    }
}

fn overlaps(a: &IpNet, b: &IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// An address or range from root-owned settings, as a network.
fn net_of(s: &str) -> Option<IpNet> {
    let s = s.trim();
    s.parse::<IpNet>().ok().map(|n| n.trunc()).or_else(|| {
        s.parse::<IpAddr>()
            .ok()
            .map(|a| IpNet::from(a.to_canonical()))
    })
}

/// Addresses with a logged-in SSH session (logind sessions). Open connections that haven't
/// authenticated don't count, otherwise a guesser could never be banned.
pub fn logged_in_peers() -> BTreeSet<IpAddr> {
    run("loginctl", &["list-sessions", "--no-legend"], secs(10))
        .stdout
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|id| !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric()))
        .take(500)
        .filter_map(|id| {
            run(
                "loginctl",
                &["show-session", id, "-p", "RemoteHost", "--value"],
                secs(5),
            )
            .stdout
            .trim()
            .parse::<IpAddr>()
            .ok()
        })
        .map(|a| a.to_canonical())
        .collect()
}

/// The machine's own addresses, gateways and DNS servers.
fn system_protected() -> Vec<(IpNet, String)> {
    let mut out = vec![];
    let json = |args: &[&str]| -> Vec<serde_json::Value> {
        serde_json::from_str(&run("ip", args, secs(10)).stdout).unwrap_or_default()
    };
    for link in json(&["-j", "addr", "show"]) {
        for a in link["addr_info"].as_array().into_iter().flatten() {
            if let Some(n) = a["local"].as_str().and_then(net_of) {
                out.push((n, "this machine's own address".to_string()));
            }
        }
    }
    for fam in ["-4", "-6"] {
        for r in json(&[fam, "-j", "route", "show", "default"]) {
            let hops = r["nexthops"].as_array().cloned().unwrap_or_default();
            for g in std::iter::once(&r).chain(hops.iter()) {
                if let Some(n) = g["gateway"].as_str().and_then(net_of) {
                    out.push((n, "a gateway of this machine".to_string()));
                }
            }
        }
    }
    for f in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"] {
        for l in sys::read_capped(Path::new(f), 64 << 10)
            .unwrap_or_default()
            .lines()
        {
            if let Some(n) = l
                .strip_prefix("nameserver")
                .map(|v| v.trim().split('%').next().unwrap_or(""))
                .and_then(net_of)
            {
                out.push((n, "a DNS server of this machine".to_string()));
            }
        }
    }
    out
}

/// (when read, protected networks with reason)
type Protected = (Instant, Vec<(IpNet, String)>);

/// Protected networks from settings and the system, refreshed at most once a minute.
fn protected(cfg: &Config) -> Vec<(IpNet, String)> {
    static CACHE: std::sync::Mutex<Option<Protected>> = std::sync::Mutex::new(None);
    let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if c.as_ref()
        .is_none_or(|(t, _)| t.elapsed() > Duration::from_secs(60))
    {
        *c = Some((Instant::now(), system_protected()));
    }
    let (_, sys_nets) = c.as_ref().expect("just filled");
    let mut nets = config_protected(cfg);
    nets.extend(sys_nets.iter().cloned());
    nets
}

fn config_protected(cfg: &Config) -> Vec<(IpNet, String)> {
    let mut v = vec![];
    for (list, why) in [
        (&cfg.autoban.never, "on the never-ban list"),
        (
            &cfg.response.isolate_allow_ssh_from,
            "your way in (isolate_allow_ssh_from)",
        ),
    ] {
        v.extend(
            list.iter()
                .filter_map(|s| net_of(s))
                .map(|n| (n, why.to_string())),
        );
    }
    v
}

/// Why `ip` must not be banned, or None.
pub fn never_ban_in(ip: &IpAddr, protected: &[(IpNet, String)]) -> Option<String> {
    if reserved(ip) {
        return Some("private, Tailscale or reserved address".into());
    }
    let net = ban_net(*ip);
    protected
        .iter()
        .find(|(p, _)| overlaps(&net, p))
        .map(|(p, why)| format!("{why}: {p}"))
}

pub fn never_ban(cfg: &Config, ip: &IpAddr) -> Option<String> {
    let nets = protected(cfg);
    if let Some(why) = never_ban_in(ip, &nets) {
        return Some(why);
    }
    let net = ban_net(*ip);
    logged_in_peers()
        .iter()
        .find(|p| net.contains(*p))
        .map(|p| format!("is logged in over SSH now: {p}"))
}

fn ensure_ban_table() -> Result<()> {
    let ports = ssh_ports()
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let now = run("nft", &["list", "table", "inet", BAN_TABLE], secs(10));
    if now.ok
        && ["sshban6", "webban6", "sshports"]
            .iter()
            .all(|x| now.stdout.contains(x))
    {
        // current layout: keep the bans, refresh the SSH ports
        let o = run_input(
            "nft",
            &["-f", "-"],
            &format!(
                "flush set inet {BAN_TABLE} sshports\nadd element inet {BAN_TABLE} sshports {{ {ports} }}\n"
            ),
            secs(10),
        );
        if !o.ok {
            bail!("nft refused the SSH ports: {}", o.stderr.trim());
        }
        return Ok(());
    }
    // missing or old layout: rebuild in one step (temporary bans start over)
    let rules = format!(
        "table inet {BAN_TABLE} {{}}\ndelete table inet {BAN_TABLE}\ntable inet {BAN_TABLE} {{\n{}}}\nadd element inet {BAN_TABLE} sshports {{ {ports} }}\n",
        ban_table()
    );
    let o = run_input("nft", &["-f", "-"], &rules, secs(20));
    if !o.ok {
        bail!("nft refused the ban table: {}", o.stderr.trim());
    }
    Ok(())
}

/// What a ban blocks. One IPv4 address can be a whole mobile network (carrier-grade NAT), so a
/// ban blocks no more than the attack needs: SSH guessing loses SSH, web probing loses the web
/// ports (for less time), a port scan loses everything but the web ports.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Ssh,
    Web,
    #[default]
    All,
}

impl Scope {
    fn set(self) -> &'static str {
        match self {
            Scope::Ssh => "sshban",
            Scope::Web => "webban",
            Scope::All => "banned",
        }
    }
}

pub const WEB_PORTS: &str = "80, 443";

/// The ban table: one set pair per scope, and the SSH ports (filled in separately).
fn ban_table() -> String {
    let mut t = String::from("  set sshports { type inet_service; }\n");
    for s in ["banned", "sshban", "webban"] {
        t += &format!(
            "  set {s}4 {{ type ipv4_addr; flags timeout; }}\n  set {s}6 {{ type ipv6_addr; flags interval, timeout; }}\n"
        );
    }
    t += &format!(
        "  chain input {{ type filter hook input priority -5; policy accept; \
         ip saddr @sshban4 tcp dport @sshports drop; ip6 saddr @sshban6 tcp dport @sshports drop; \
         ip saddr @webban4 meta l4proto {{ tcp, udp }} th dport {{ {WEB_PORTS} }} drop; ip6 saddr @webban6 meta l4proto {{ tcp, udp }} th dport {{ {WEB_PORTS} }} drop; \
         ip saddr @banned4 meta l4proto {{ tcp, udp }} th dport {{ {WEB_PORTS} }} accept; ip6 saddr @banned6 meta l4proto {{ tcp, udp }} th dport {{ {WEB_PORTS} }} accept; \
         ip saddr @banned4 drop; ip6 saddr @banned6 drop; }}\n"
    );
    // forwarded traffic is containers': their websites
    t += "  chain forward { type filter hook forward priority -5; policy accept; ip saddr @webban4 drop; ip6 saddr @webban6 drop; ip saddr @banned4 drop; ip6 saddr @banned6 drop; }\n";
    t
}

/// Set name and element text for a ban, built from a parsed address so it can't contain nft syntax.
fn ban_element(ip: IpAddr, scope: Scope) -> (String, String) {
    match ban_net(ip) {
        IpNet::V4(n) => (format!("{}4", scope.set()), n.addr().to_string()),
        n @ IpNet::V6(_) => (format!("{}6", scope.set()), n.to_string()),
    }
}

fn ban(cfg: &Config, ip: IpAddr, reason: &str, scope: Scope) -> Result<String> {
    if !cfg.autoban.enabled {
        bail!("autoban is off");
    }
    let ip = ip.to_canonical();
    if let Some(why) = never_ban(cfg, &ip) {
        return Ok(format!("not banned ({why}): {ip}"));
    }
    ensure_ban_table()?;
    let (set, el) = ban_element(ip, scope);
    let hours = match scope {
        Scope::Web => cfg.autoban.web_hours.max(1),
        _ => cfg.autoban.hours.max(1),
    };
    let o = run(
        "nft",
        &[
            "add",
            "element",
            "inet",
            BAN_TABLE,
            &set,
            &format!("{{ {el} timeout {hours}h }}"),
        ],
        secs(10),
    );
    if !o.ok && !o.stderr.contains("exists") {
        bail!("nft: {}", o.stderr.trim());
    }
    let what = match scope {
        Scope::Ssh => "from SSH",
        Scope::Web => "from the web ports",
        Scope::All => "from everything but the web ports",
    };
    let text = format!(
        "banned {el} {what} for {hours} h: {reason} (if that's you: sudo pahara unban {el} from another address, Tailscale or the provider's console)"
    );
    sys::syslog("pahara-responder", 4, &text);
    Ok(text)
}

fn unban(ip: IpAddr) -> Result<String> {
    let mut lifted = false;
    let mut el = String::new();
    for scope in [Scope::All, Scope::Ssh, Scope::Web] {
        let (set, e) = ban_element(ip, scope);
        el = e;
        lifted |= run(
            "nft",
            &[
                "delete",
                "element",
                "inet",
                BAN_TABLE,
                &set,
                &format!("{{ {el} }}"),
            ],
            secs(10),
        )
        .ok;
    }
    if !lifted {
        bail!("{el} is not banned");
    }
    Ok(format!("{el} let back in"))
}

pub fn bans() -> String {
    let mut out = String::new();
    for (set, what) in [
        ("banned", "all but web"),
        ("sshban", "SSH"),
        ("webban", "web"),
    ] {
        for fam in ["4", "6"] {
            let o = run(
                "nft",
                &["list", "set", "inet", BAN_TABLE, &format!("{set}{fam}")],
                secs(10),
            );
            if let Some(el) = o.stdout.split("elements = {").nth(1) {
                for e in el.split('}').next().unwrap_or("").split(',') {
                    let e = e.trim();
                    if !e.is_empty() {
                        out += &format!("{e}  ({what})\n");
                    }
                }
            }
        }
    }
    out
}

// ---------- isolation ----------

/// Ports sshd listens on (`sshd -T`), 22 if unknown.
pub fn ssh_ports() -> Vec<u16> {
    let mut p: Vec<u16> = run("sshd", &["-T"], secs(10))
        .stdout
        .lines()
        .filter_map(|l| l.strip_prefix("port "))
        .filter_map(|v| v.trim().parse().ok())
        .collect();
    if p.is_empty() {
        p.push(22);
    }
    p.sort_unstable();
    p.dedup();
    p
}

/// Way back in during isolation, from root-owned settings: (IPv4 nets, IPv6 nets).
pub fn allowed_networks(cfg: &Config) -> (Vec<String>, Vec<String>) {
    let (mut v4, mut v6) = (vec![], vec![]);
    for a in &cfg.response.isolate_allow_ssh_from {
        let net = match a.parse::<IpNet>() {
            Ok(n) => Some(n),
            Err(_) => a
                .parse::<IpAddr>()
                .ok()
                .map(|ip| IpNet::from(ip.to_canonical())),
        };
        match net {
            Some(n @ IpNet::V4(_)) => v4.push(n.trunc().to_string()),
            Some(n @ IpNet::V6(_)) => v6.push(n.trunc().to_string()),
            None => {}
        }
    }
    (v4, v6)
}

/// Tailscale counts as a way in only when connected; a logged-out or expired tailscaled still has
/// its interface.
fn tailscale_up() -> bool {
    std::path::Path::new("/sys/class/net/tailscale0").exists()
        && tailscale_connected(&run("tailscale", &["status", "--json"], secs(10)).stdout)
}

/// `tailscale status --json` reports "Running".
pub fn tailscale_connected(status_json: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(status_json)
        .is_ok_and(|v| v["BackendState"].as_str() == Some("Running"))
}

/// Ports alerts are sent on (SMTP, plus https push, webhook and heartbeat). During isolation the
/// analyzer can only reach these and DNS.
pub fn alert_ports(cfg: &Config) -> Vec<u16> {
    let mut p: Vec<u16> = crate::mail::Endpoint::parse(&cfg.mail.smtp_url)
        .map(|e| e.port)
        .into_iter()
        .collect();
    for u in [
        &cfg.ntfy.url,
        &cfg.webhook.url,
        &cfg.heartbeat.url,
        &cfg.heartbeat.audit_url,
    ] {
        p.extend(https_port(u));
    }
    p.sort_unstable();
    p.dedup();
    p
}

/// Port of an https:// URL (443 by default); None otherwise.
fn https_port(url: &str) -> Option<u16> {
    let rest = url.strip_prefix("https://")?;
    let auth = rest.split(['/', '?', '#']).next()?;
    let hostport = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    let port = match hostport.strip_prefix('[') {
        Some(v6) => {
            let after = v6.split_once(']')?.1;
            after.strip_prefix(':').unwrap_or(after)
        }
        None => hostport.split_once(':').map_or("", |(_, p)| p),
    };
    if port.is_empty() {
        Some(443)
    } else {
        port.parse::<u16>().ok().filter(|p| *p > 0)
    }
}

pub fn isolate_rules(
    v4: &[String],
    v6: &[String],
    ports: &[u16],
    cgroups: &[String],
    analyzer_uid: Option<u32>,
    alert_ports: &[u16],
) -> String {
    let el = |v: &[String]| {
        if v.is_empty() {
            String::new()
        } else {
            format!(" elements = {{ {} }}", v.join(", "))
        }
    };
    // tailnet: sshd's ports plus 22 for Tailscale SSH
    let mut tports: Vec<u16> = ports.to_vec();
    tports.push(22);
    tports.sort_unstable();
    tports.dedup();
    let tports = tports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let ports = ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let cg: String = cgroups
        .iter()
        .map(|c| format!("    socket cgroupv2 level 2 \"system.slice/{c}\" accept\n"))
        .collect();
    // the analyzer parses attacker-written text, so during isolation it only gets DNS and the alert
    // ports
    let skuid = analyzer_uid
        .map(|u| {
            let mut r =
                format!("    meta skuid {u} meta l4proto {{ tcp, udp }} th dport 53 accept\n");
            if !alert_ports.is_empty() {
                let p = alert_ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                r += &format!("    meta skuid {u} tcp dport {{ {p} }} accept\n");
            }
            r
        })
        .unwrap_or_default();
    format!(
        "table inet {ISOLATE_TABLE} {{}}
delete table inet {ISOLATE_TABLE}
table inet {ISOLATE_TABLE} {{
  set ssh4 {{ type ipv4_addr; flags interval;{} }}
  set ssh6 {{ type ipv6_addr; flags interval;{} }}
  chain input {{
    type filter hook input priority -20; policy drop;
    iif lo accept
    iifname \"tailscale0\" tcp dport {{ {tports} }} accept
    udp dport 41641 accept
    ct state established,related accept
    icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, nd-redirect, packet-too-big }} accept
    icmp type {{ destination-unreachable, time-exceeded }} accept
    udp sport 67 udp dport 68 accept
    udp sport 547 udp dport 546 accept
    ip saddr @ssh4 tcp dport {{ {ports} }} accept
    ip6 saddr @ssh6 tcp dport {{ {ports} }} accept
  }}
  chain output {{
    type filter hook output priority -20; policy drop;
    oif lo accept
    oifname \"tailscale0\" tcp sport {{ {tports} }} accept
    icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, packet-too-big }} accept
    udp sport 68 udp dport 67 accept
    udp sport 546 udp dport 547 accept
{cg}{skuid}    ip daddr @ssh4 tcp sport {{ {ports} }} accept
    ip6 daddr @ssh6 tcp sport {{ {ports} }} accept
  }}
  chain forward {{ type filter hook forward priority -20; policy drop; }}
}}
",
        el(v4),
        el(v6)
    )
}

/// Services whose traffic keeps flowing during isolation: tailscaled, resolvers (for alert email),
/// syslog forwarding. Only running ones; nft rejects missing cgroups.
fn exempt_units() -> Vec<String> {
    [
        "tailscaled.service",
        "systemd-resolved.service",
        "unbound.service",
        "dnsmasq.service",
        "named.service",
        "bind9.service",
        "rsyslog.service",
        "syslog-ng.service",
    ]
    .iter()
    .filter(|u| run("systemctl", &["is-active", "--quiet", u], secs(10)).ok)
    .map(|u| u.to_string())
    .collect()
}

fn analyzer_uid() -> Option<u32> {
    sys::read("/etc/passwd")?
        .lines()
        .find(|l| l.starts_with("pahara:"))?
        .split(':')
        .nth(2)?
        .parse()
        .ok()
}

fn apply_isolation(cfg: &Config) -> Result<usize> {
    let (v4, v6) = allowed_networks(cfg);
    let rules = isolate_rules(
        &v4,
        &v6,
        &ssh_ports(),
        &exempt_units(),
        analyzer_uid(),
        &alert_ports(cfg),
    );
    let o = run_input("nft", &["-f", "-"], &rules, secs(20));
    if !o.ok {
        bail!("nft refused the isolation rules: {}", o.stderr.trim());
    }
    Ok(v4.len() + v6.len())
}

fn isolated() -> bool {
    run("nft", &["list", "table", "inet", ISOLATE_TABLE], secs(10)).ok
}

/// Isolate, keep and release are serialized so the 30 s keeper can't re-apply a table a release
/// just removed.
static ISOLATION: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn isolate(cfg: &Config, state: &Path) -> Result<String> {
    let _one = ISOLATION.lock().unwrap_or_else(|e| e.into_inner());
    if isolated() {
        // table without a flag (manual or older version): adopt it so it's kept and timed
        if !state.join("ISOLATED").exists() {
            let when = jiff::Zoned::now().strftime("%F %T %Z").to_string();
            crate::fsutil::write_atomic(
                &state.join("ISOLATED"),
                format!("{when}\n").as_bytes(),
                0o600,
            )?;
        }
        return Ok("already isolated".into());
    }
    let (v4, v6) = allowed_networks(cfg);
    if v4.is_empty() && v6.is_empty() && !tailscale_up() {
        // no way back in: lock down instead (services stop, network stays)
        sys::syslog(
            "pahara-responder",
            2,
            "no way back in for isolation (no Tailscale, no isolate_allow_ssh_from): locking down instead",
        );
        if state.join("LOCKDOWN").exists() {
            return Ok("already in lockdown (isolation needs Tailscale or response.isolate_allow_ssh_from)".into());
        }
        return Ok(format!(
            "LOCKDOWN instead of isolation (no way back in is set up: no Tailscale, no response.isolate_allow_ssh_from): {}",
            crate::lockdown::lock(cfg, state).join("; ")
        ));
    }
    let n = apply_isolation(cfg)?;
    let when = jiff::Zoned::now().strftime("%F %T %Z").to_string();
    crate::fsutil::write_atomic(
        &state.join("ISOLATED"),
        format!("{when}\n").as_bytes(),
        0o600,
    )?;
    sys::syslog("pahara-responder", 2, "machine isolated from the network");
    Ok(format!(
        "ISOLATED the machine from the network: only {}SSH from {n} listed address range(s) still work; containers, tunnels and websites are cut off{}",
        if tailscale_up() { "Tailscale and " } else { "" },
        if cfg.response.isolate_max_hours > 0 {
            format!(
                "; it ends by itself after {} h",
                cfg.response.isolate_max_hours
            )
        } else {
            String::new()
        }
    ))
}

/// While isolated, re-apply every 30 s so a firewall reload or flush can't lift it, and service
/// exceptions follow restarts.
fn keep_isolated(cfg: &Config, state: &Path) {
    let _one = ISOLATION.lock().unwrap_or_else(|e| e.into_inner());
    if !state.join("ISOLATED").exists() {
        return;
    }
    let made = std::fs::metadata(state.join("ISOLATED"))
        .and_then(|m| m.modified())
        .ok();
    if from_before_boot(made, boot_time()) {
        let r = release_now(state);
        sys::syslog(
            "pahara-responder",
            2,
            &format!("isolation lifted: the machine was restarted since it began: {r:?}"),
        );
        return;
    }
    // optional time limit (response.isolate_max_hours)
    let max = u64::from(cfg.response.isolate_max_hours);
    let age = made.and_then(|t| t.elapsed().ok());
    if max > 0 && age.is_some_and(|a| a > Duration::from_secs(max * 3600)) {
        let r = release_now(state);
        sys::syslog(
            "pahara-responder",
            2,
            &format!("isolation ended by itself after {max} h (response.isolate_max_hours): {r:?}"),
        );
        return;
    }
    let was = isolated();
    if apply_isolation(cfg).is_ok() && !was {
        sys::syslog(
            "pahara-responder",
            2,
            "isolation had been removed (firewall reload or flush?); applied again",
        );
    }
}

pub fn release(state: &Path) -> Result<String> {
    let _one = ISOLATION.lock().unwrap_or_else(|e| e.into_inner());
    release_now(state)
}

/// Lift isolation (caller holds the ISOLATION lock).
fn release_now(state: &Path) -> Result<String> {
    // remove the table first and the flag only after, so a failed release keeps both and the time
    // limit still counts
    if isolated() {
        let o = run("nft", &["delete", "table", "inet", ISOLATE_TABLE], secs(10));
        if !o.ok || isolated() {
            bail!("could not lift the isolation: {}", o.stderr.trim());
        }
        let _ = std::fs::remove_file(state.join("ISOLATED"));
        return Ok("network isolation lifted".into());
    }
    let had_flag = std::fs::remove_file(state.join("ISOLATED")).is_ok();
    Ok(if had_flag {
        "network isolation lifted (its firewall table was already gone)".into()
    } else {
        "not isolated".into()
    })
}

/// Boot time from /proc/stat.
fn boot_time() -> Option<std::time::SystemTime> {
    let secs = sys::read("/proc/stat")?
        .lines()
        .find_map(|l| l.strip_prefix("btime "))?
        .trim()
        .parse::<u64>()
        .ok()?;
    Some(std::time::UNIX_EPOCH + Duration::from_secs(secs))
}

/// Isolation started before the last boot. A reboot from the provider panel needs no login, so it's
/// always a way out.
fn from_before_boot(
    flag: Option<std::time::SystemTime>,
    boot: Option<std::time::SystemTime>,
) -> bool {
    matches!((flag, boot), (Some(f), Some(b)) if f < b)
}

// ---------- evidence ----------

/// Copy the suspect's exe via /proc/PID/exe (works for deleted files); regular files up to 256 MiB.
fn copy_exe(exe: &Path, to: &Path) -> Result<()> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    const CAP: u64 = 256 << 20;
    let f = std::fs::File::open(exe)?;
    let m = f.metadata()?;
    if !m.is_file() {
        bail!("not a regular file");
    }
    if m.len() > CAP {
        bail!("larger than 256 MiB ({} bytes)", m.len());
    }
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(to)?;
    std::io::copy(&mut f.take(CAP), &mut out)?;
    Ok(())
}

/// Keep the newest `keep` evidence sets, delete older ones.
fn prune_evidence(base: &Path, keep: usize) {
    let mut stamps: Vec<String> = std::fs::read_dir(base)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter_map(|n| n.strip_suffix(".tar.gz").map(String::from).or(Some(n)))
        .filter(|n| n.len() == 15 && n.as_bytes()[8] == b'-')
        .collect();
    stamps.sort_unstable();
    stamps.dedup();
    let old = stamps.len().saturating_sub(keep);
    for st in &stamps[..old] {
        let _ = std::fs::remove_file(base.join(format!("{st}.tar.gz")));
        if std::fs::symlink_metadata(base.join(st)).is_ok_and(|m| m.is_dir()) {
            let _ = std::fs::remove_dir_all(base.join(st));
        }
    }
}

/// Free bytes on the filesystem holding `p`.
fn free_bytes(p: &Path) -> Option<u64> {
    let st = rustix::fs::statvfs(p).ok()?;
    Some(st.f_bavail.saturating_mul(st.f_frsize))
}

fn evidence(state: &Path, pid: Option<u32>, parent: Option<u32>) -> Result<String> {
    let stamp = jiff::Zoned::now().strftime("%Y%m%d-%H%M%S").to_string();
    let base = state.join("evidence");
    std::fs::create_dir_all(&base)?;
    // root only regardless of umask (the analyzer's group can enter the parent)
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700))?;
    }
    prune_evidence(&base, 9);
    // never fill the disk the audit log lives on (auditd may stop when full)
    if free_bytes(&base).is_some_and(|f| f < 512 << 20) {
        bail!("less than 512 MiB free: no evidence saved");
    }
    let d = base.join(&stamp);
    std::fs::create_dir_all(d.join("files"))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))?;
    }
    let put = |name: &str, text: &str| {
        let _ = crate::fsutil::write_atomic(&d.join(name), text.as_bytes(), 0o600);
    };
    put(
        "processes.txt",
        &run(
            "ps",
            &["-eo", "pid,ppid,user,lstart,etime,args", "--forest"],
            secs(30),
        )
        .stdout,
    );
    put("connections.txt", &run("ss", &["-tunapH"], secs(30)).stdout);
    put(
        "sessions.txt",
        &format!(
            "{}\n{}\n{}",
            run("who", &["-a"], secs(10)).stdout,
            run("loginctl", &["list-sessions", "--no-legend"], secs(10)).stdout,
            run("last", &["-n", "30", "-a"], secs(10)).stdout
        ),
    );
    put(
        "kernel.txt",
        &format!(
            "{}\ntainted: {}",
            sys::read("/proc/modules").unwrap_or_default(),
            sys::read("/proc/sys/kernel/tainted").unwrap_or_default()
        ),
    );
    put(
        "auth-3h.txt",
        &run(
            "journalctl",
            &[
                "--since",
                "-3h",
                "-q",
                "-o",
                "short-iso",
                "SYSLOG_IDENTIFIER=sshd",
                "+",
                "SYSLOG_IDENTIFIER=sshd-session",
                "+",
                "SYSLOG_IDENTIFIER=sudo",
                "+",
                "SYSLOG_IDENTIFIER=su",
            ],
            secs(60),
        )
        .stdout,
    );
    if let Some(a) = sys::read_tail(Path::new("/var/log/audit/audit.log"), 8 << 20) {
        let lines: Vec<&str> = a.lines().collect();
        put(
            "audit-tail.log",
            &lines[lines.len().saturating_sub(5000)..].join("\n"),
        );
    }
    // root's files: regular, capped. Home files: read_in_home (no symlinks, owner or root only)
    let mut copy: Vec<(String, Option<String>)> = vec![];
    for f in [
        "/etc/passwd",
        "/etc/ld.so.preload",
        "/root/.ssh/authorized_keys",
    ] {
        copy.push((f.to_string(), sys::read_capped(Path::new(f), 1 << 20)));
    }
    for (_, uid, home, _) in sys::login_users() {
        if uid != 0 {
            let text = sys::read_in_home(Path::new(&home), ".ssh/authorized_keys", uid, 1 << 20);
            copy.push((format!("{home}/.ssh/authorized_keys"), text));
        }
    }
    for dir in ["/var/spool/cron/crontabs", "/etc/cron.d"] {
        for e in std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .take(500)
        {
            if e.file_type().is_ok_and(|t| t.is_file()) {
                copy.push((
                    e.path().display().to_string(),
                    sys::read_capped(&e.path(), 1 << 20),
                ));
            }
        }
    }
    for (f, text) in copy {
        if let Some(t) = text {
            let _ = crate::fsutil::write_atomic(
                &d.join("files").join(f.replace('/', "%")),
                t.as_bytes(),
                0o600,
            );
        }
    }
    let mut suspect = String::new();
    let mut p = pid;
    // short commands are gone by now: note it and start from the parent
    if let Some(n) = pid.filter(|n| !Path::new(&format!("/proc/{n}")).exists()) {
        suspect += &format!("== pid {n}: already exited\n");
        p = parent;
    }
    // copy the binary only from the suspect itself, not its parent
    let suspect_alive = p == pid;
    for i in 0..12 {
        let Some(n) = p.filter(|n| *n > 1) else { break };
        let dir = PathBuf::from(format!("/proc/{n}"));
        if !dir.exists() {
            break;
        }
        let cmd = sys::read_capped(&dir.join("cmdline"), 8192)
            .unwrap_or_default()
            .replace('\0', " ");
        let link = |x: &str| {
            std::fs::read_link(dir.join(x))
                .map(|p| p.display().to_string())
                .unwrap_or_default()
        };
        let status = sys::read_capped(&dir.join("status"), 8192).unwrap_or_default();
        let keep: Vec<&str> = status
            .lines()
            .filter(|l| {
                ["Name:", "Uid:", "Gid:", "PPid:"]
                    .iter()
                    .any(|k| l.starts_with(k))
            })
            .collect();
        suspect += &format!(
            "== pid {n}\n{}\nexe {}\ncwd {}\n{}\n",
            cmd.trim(),
            link("exe"),
            link("cwd"),
            keep.join("\n")
        );
        if i == 0 && suspect_alive {
            match copy_exe(&dir.join("exe"), &d.join("suspect.bin")) {
                Ok(()) => {
                    suspect += &format!(
                        "sha256 {}\n",
                        sys::sha256_file(&d.join("suspect.bin")).unwrap_or_default()
                    );
                }
                Err(e) => suspect += &format!("program not copied: {e}\n"),
            }
            let fds: Vec<String> = std::fs::read_dir(dir.join("fd"))
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| std::fs::read_link(e.path()).ok())
                .map(|p| p.display().to_string())
                .collect();
            suspect += &format!("open: {}\n", fds.join(" "));
            put(
                "suspect-environ.txt",
                &sys::read_capped(&dir.join("environ"), 64 << 10)
                    .unwrap_or_default()
                    .replace('\0', "\n"),
            );
        }
        p = status
            .lines()
            .find_map(|l| l.strip_prefix("PPid:"))
            .and_then(|v| v.trim().parse().ok());
    }
    put("suspect.txt", &suspect);
    let tar = base.join(format!("{stamp}.tar.gz"));
    let o = run(
        "tar",
        &[
            "-czf",
            &tar.display().to_string(),
            "-C",
            &base.display().to_string(),
            &stamp,
        ],
        secs(120),
    );
    if o.ok {
        let _ = std::fs::remove_dir_all(&d);
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tar, std::fs::Permissions::from_mode(0o600));
    }
    let saved = if o.ok {
        tar.display().to_string()
    } else {
        d.display().to_string()
    };
    let who = run("who", &[], secs(10)).stdout;
    Ok(format!(
        "Evidence (root only): {saved}\n\n== The process and its parents\n{}\n== Logged in now\n{}",
        if suspect.is_empty() {
            "(no process)\n"
        } else {
            &suspect
        },
        who
    ))
}

// ---------- ending a session ----------

pub const FROZEN: &str = "frozen-agents.json";

/// One frozen agent: what `pahara agents resume` or `kill` acts on.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Frozen {
    pub tool: String,
    pub agent_pid: u32,
    pub pids: Vec<u32>,
    /// Each pid's start time (clock ticks since boot): a pid seen later with another start time
    /// is a different process and is never signalled.
    #[serde(default)]
    pub starts: Vec<u64>,
    pub at: String,
}

/// When a process started, in clock ticks since boot (field 22 of /proc/PID/stat).
pub fn start_time(pid: u32) -> Option<u64> {
    let stat = sys::read(&format!("/proc/{pid}/stat"))?;
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

/// Signal a recorded process only if it is still the one recorded.
pub fn signal_same(pid: u32, start: Option<u64>, sig: rustix::process::Signal) -> bool {
    match start {
        Some(t) if start_time(pid) != Some(t) => false,
        _ => signal(pid, sig),
    }
}

pub fn frozen(state: &Path) -> Vec<Frozen> {
    sys::read_capped(&state.join(FROZEN), 1 << 20)
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

pub fn save_frozen(state: &Path, list: &[Frozen]) -> Result<()> {
    crate::fsutil::write_atomic(
        &state.join(FROZEN),
        serde_json::to_string(list)?.as_bytes(),
        0o600,
    )
}

/// A process and everything started under it.
pub fn tree(root: u32) -> Vec<u32> {
    let mut parent = std::collections::HashMap::<u32, Vec<u32>>::new();
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|p| p.parse::<u32>().ok()) else {
            continue;
        };
        let ppid = sys::read(&format!("/proc/{pid}/stat"))
            .and_then(|s| {
                s.rsplit_once(')')
                    .and_then(|(_, r)| r.split_whitespace().nth(1).map(String::from))
            })
            .and_then(|p| p.parse::<u32>().ok());
        if let Some(pp) = ppid {
            parent.entry(pp).or_default().push(pid);
        }
    }
    let mut out = vec![root];
    let mut seen = std::collections::HashSet::from([root]);
    let mut i = 0;
    while i < out.len() && out.len() < 10_000 {
        for k in parent.get(&out[i]).into_iter().flatten() {
            if seen.insert(*k) {
                out.push(*k);
            }
        }
        i += 1;
    }
    out
}

/// Send a signal through a pidfd, so a reused pid is never hit.
pub fn signal(pid: u32, sig: rustix::process::Signal) -> bool {
    let Some(p) = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    else {
        return false;
    };
    rustix::process::pidfd_open(p, rustix::process::PidfdFlags::empty())
        .and_then(|fd| rustix::process::pidfd_send_signal(&fd, sig))
        .is_ok()
}

fn freeze(cfg: &Config, state: &Path, agent_pid: u32, pid: Option<u32>) -> Result<String> {
    if !cfg.agents.freeze {
        bail!("freezing agents is off (agents.freeze)");
    }
    let spec = cfg.agents.spec();
    let exe_args = crate::watch::agents::exe_args;
    // check for ourselves what the request says: the analyzer is not trusted with signals
    let (root, tool) = if agent_pid > 1 {
        let (e, a) = exe_args(agent_pid);
        match spec.tool_of(&e, &a) {
            Some(t) => (agent_pid, t),
            None => bail!("pid {agent_pid} is not an agent (any more): nothing touched"),
        }
    } else {
        let p = pid.filter(|p| *p > 1).context("no process to stop")?;
        let env = sys::read_proc_memory(p, "environ").unwrap_or_default();
        let uid_of = |p: u32| {
            sys::read(&format!("/proc/{p}/status")).and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("Uid:"))
                    .and_then(|u| u.split_whitespace().next()?.parse::<u32>().ok())
            })
        };
        let account = uid_of(p).and_then(|u| {
            sys::login_users()
                .into_iter()
                .find(|x| x.1 == u && cfg.agents.users.contains(&x.0))
        });
        match (spec.marked(&env), account) {
            (Some((t, _)), _) => (p, t),
            // an agent account: from the highest of its processes above this one
            (None, Some(acct)) => {
                let mut top = p;
                for _ in 0..64 {
                    let up = sys::read(&format!("/proc/{top}/stat")).and_then(|s| {
                        s.rsplit_once(')')
                            .and_then(|(_, r)| r.split_whitespace().nth(1)?.parse::<u32>().ok())
                    });
                    match up {
                        Some(u) if u > 1 && uid_of(u) == Some(acct.1) => top = u,
                        _ => break,
                    }
                }
                (top, format!("account {}", acct.0))
            }
            (None, None) => bail!("pid {p} is not an agent's (any more): nothing touched"),
        }
    };
    let mut stopped = vec![];
    // twice: what the tree started while the first round ran
    for _ in 0..2 {
        for p in tree(root) {
            if stopped.contains(&p) || p <= 1 {
                continue;
            }
            let (e, _) = exe_args(p);
            // spared only if it really is the system's own: an agent can name a copy sshd
            if crate::lockdown::really_kept(p, &e) {
                continue;
            }
            if signal(p, rustix::process::Signal::STOP) {
                stopped.push(p);
            }
        }
    }
    if stopped.is_empty() {
        bail!("{tool} (pid {root}) exited before it could be stopped");
    }
    let mut list = frozen(state);
    list.retain(|f| f.agent_pid != root);
    list.push(Frozen {
        tool: tool.clone(),
        agent_pid: root,
        starts: stopped
            .iter()
            .map(|p| start_time(*p).unwrap_or(0))
            .collect(),
        pids: stopped.clone(),
        at: jiff::Zoned::now().strftime("%F %T %Z").to_string(),
    });
    save_frozen(state, &list)?;
    Ok(format!(
        "stopped {tool} (pid {root}) and {} process(es) under it; nothing was killed. sudo pahara agents resume (or kill)",
        stopped.len().saturating_sub(1)
    ))
}

fn end_session(cfg: &Config, pid: u32, exe: &str) -> Result<String> {
    use std::os::fd::AsRawFd;
    if !cfg.response.end_session {
        bail!("ending sessions is off (response.end_session)");
    }
    let p = rustix::process::Pid::from_raw(i32::try_from(pid)?).context("bad pid")?;
    // the pidfd pins the process, so a reused pid can't be hit
    let fd = rustix::process::pidfd_open(p, rustix::process::PidfdFlags::empty())
        .context("the process has already exited")?;
    let dir = PathBuf::from(format!("/proc/{pid}"));
    let now_exe = std::fs::read_link(dir.join("exe"))
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    if !exe.is_empty() && now_exe != exe {
        bail!("pid {pid} is now {now_exe}, not {exe}: nothing touched");
    }
    let info = sys::read(&format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).unwrap_or_default();
    let still = info
        .lines()
        .find_map(|l| l.strip_prefix("Pid:"))
        .map(str::trim)
        == Some(pid.to_string().as_str());
    if !still {
        bail!("the process exited while being checked: nothing touched");
    }
    let cgroup = sys::read_capped(&dir.join("cgroup"), 4096).unwrap_or_default();
    let session = cgroup
        .split('/')
        .find_map(|c| {
            c.strip_prefix("session-")
                .and_then(|r| r.split(".scope").next())
        })
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric()))
        .map(String::from);
    let Some(session) = session else {
        bail!("pid {pid} is not part of a login session (a service?): nothing touched");
    };
    rustix::process::pidfd_send_signal(&fd, rustix::process::Signal::KILL).context("kill")?;
    let ended = run("loginctl", &["terminate-session", &session], secs(20)).ok;
    Ok(format!(
        "killed {now_exe} (pid {pid}){}",
        if ended {
            format!(" and ended login session {session}")
        } else {
            String::new()
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_ban_private_tailscale_or_listed() {
        let mut cfg = Config::default();
        cfg.autoban.never = vec!["198.51.100.0/24".into(), "203.0.113.7".into()];
        cfg.response.isolate_allow_ssh_from = vec!["2001:db8:aa:bb::5".into()];
        let mut p = config_protected(&cfg);
        p.push((
            "192.0.2.1/32".parse().unwrap(),
            "a gateway of this machine".into(),
        ));
        for ip in [
            "10.1.2.3",
            "192.168.1.1",
            "127.0.0.1",
            "100.101.102.103",
            "fd7a:115c:a1e0::1",
            "::ffff:10.0.0.1",
            "224.0.0.1",
            "0.1.2.3",
            "ff02::1",
            "64:ff9b::808:808",
            "198.51.100.42",
            "::ffff:198.51.100.42",
            "203.0.113.7",
            "::ffff:203.0.113.7",
            "192.0.2.1",
            // same /64 as the configured way in: banning it would cut it off
            "2001:db8:aa:bb::dead",
        ] {
            assert!(never_ban_in(&ip.parse().unwrap(), &p).is_some(), "{ip}");
        }
        for ip in ["45.33.32.156", "2001:db8:aa:bc::1", "::ffff:45.33.32.156"] {
            assert!(never_ban_in(&ip.parse().unwrap(), &p).is_none(), "{ip}");
        }
    }

    #[test]
    fn a_frozen_pid_reused_later_is_never_signalled() {
        let me = std::process::id();
        let t = start_time(me).expect("own start time");
        // another start time: not the recorded process, nothing sent
        assert!(!signal_same(me, Some(t + 1), rustix::process::Signal::CONT));
        assert!(signal_same(me, Some(t), rustix::process::Signal::CONT));
    }

    #[test]
    fn bans_cover_the_address_or_its_ipv6_64() {
        assert_eq!(
            ban_element("::ffff:45.33.32.156".parse().unwrap(), Scope::All),
            ("banned4".into(), "45.33.32.156".into())
        );
        assert_eq!(
            ban_element("2001:db8:1:2:3:4:5:6".parse().unwrap(), Scope::Ssh),
            ("sshban6".into(), "2001:db8:1:2::/64".into())
        );
    }

    #[test]
    fn a_ban_blocks_only_what_the_attack_needs() {
        let t = ban_table();
        assert!(
            t.contains("ip saddr @sshban4 tcp dport @sshports drop"),
            "{t}"
        );
        assert!(
            t.contains("ip saddr @webban4 meta l4proto { tcp, udp } th dport { 80, 443 } drop")
        );
        // a scanner's address may be shared by real visitors: the web ports stay open to it
        let i = t
            .find("@banned4 meta l4proto { tcp, udp } th dport { 80, 443 } accept")
            .unwrap();
        assert!(i < t.find("ip saddr @banned4 drop").unwrap());
        // SSH bans don't touch forwarded (container) traffic
        let fwd = t.lines().find(|l| l.contains("chain forward")).unwrap();
        assert!(!fwd.contains("sshban"));
        // old requests (no scope) still parse, as a full ban
        let r: Request =
            serde_json::from_str(r#"{"do":"ban","ip":"192.0.2.1","reason":"x"}"#).unwrap();
        assert!(matches!(
            r,
            Request::Ban {
                scope: Scope::All,
                ..
            }
        ));
    }

    #[test]
    fn isolation_rules_only_hold_typed_networks_and_keep_the_way_in() {
        let mut cfg = Config::default();
        cfg.response.isolate_allow_ssh_from = vec![
            "203.0.113.5".into(),
            "198.51.100.0/24".into(),
            "2001:db8::/48".into(),
            "::ffff:192.0.2.9".into(),
            "junk; flush ruleset".into(),
        ];
        let (v4, v6) = allowed_networks(&cfg);
        assert_eq!(
            v4,
            vec!["203.0.113.5/32", "198.51.100.0/24", "192.0.2.9/32"],
            "ranges kept, mapped IPv4 canonical, junk dropped"
        );
        assert_eq!(v6, vec!["2001:db8::/48"]);
        let r = isolate_rules(
            &v4,
            &v6,
            &[22, 2222],
            &["tailscaled.service".into()],
            Some(997),
            &[443, 465],
        );
        assert!(
            r.contains(
                "flags interval; elements = { 203.0.113.5/32, 198.51.100.0/24, 192.0.2.9/32 }"
            ),
            "{r}"
        );
        assert!(r.contains("tcp dport { 22, 2222 }") && r.contains("tcp sport { 22, 2222 }"));
        assert!(
            r.contains("nd-neighbor-solicit") && r.contains("udp sport 68 udp dport 67 accept"),
            "IPv6 ND and DHCP keep the machine reachable"
        );
        assert!(
            r.contains("meta skuid 997 tcp dport { 443, 465 } accept")
                && r.contains("meta skuid 997 meta l4proto { tcp, udp } th dport 53 accept"),
            "the analyzer by uid (stable across restarts), to the alert ports and DNS only"
        );
        assert!(
            !r.contains("meta skuid 997 accept"),
            "no open internet for the analyzer"
        );
        assert!(r.contains("socket cgroupv2 level 2 \"system.slice/tailscaled.service\" accept"));
        // tailnet carries SSH only, no blanket accept an exit node could turn into an internet path
        assert!(
            !r.contains("iifname \"tailscale0\" accept")
                && !r.contains("oifname \"tailscale0\" accept")
        );
        assert!(r.contains("iifname \"tailscale0\" tcp dport { 22, 2222 } accept"));
        assert!(
            r.starts_with("table inet pahara_isolate {}\ndelete table inet pahara_isolate\n"),
            "atomic replace"
        );
        assert!(!r.contains("flush ruleset"));
        let empty = isolate_rules(&[], &[], &[22], &[], None, &[]);
        assert!(empty.contains("set ssh4 { type ipv4_addr; flags interval; }"));
        // no alert ports known: DNS only (nft rejects an empty set)
        let none = isolate_rules(&[], &[], &[22], &[], Some(997), &[]);
        assert!(none.contains("th dport 53 accept") && !none.contains("tcp dport {  }"));
    }

    #[test]
    fn alert_ports_come_from_the_alert_settings() {
        let mut cfg = Config::default();
        cfg.mail.smtp_url = "smtp://mail.example.com".into();
        cfg.ntfy.url = "https://ntfy.example.com/topic".into();
        cfg.webhook.url = "https://user@hooks.example.com:8443/x?y=1".into();
        cfg.heartbeat.url = "https://[2001:db8::1]:9443/ping".into();
        cfg.heartbeat.audit_url = "http://plain.example.com/".into();
        assert_eq!(alert_ports(&cfg), vec![443, 587, 8443, 9443]);
        assert_eq!(https_port("https://[2001:db8::1]/p"), Some(443));
        assert_eq!(https_port("https://h:0/"), None);
        assert_eq!(https_port("https://h:x/"), None);
        assert_eq!(
            alert_ports(&Config::default()),
            vec![465],
            "Gmail by default"
        );
    }

    #[test]
    fn tailscale_counts_only_when_connected() {
        assert!(tailscale_connected(
            r#"{"BackendState":"Running","Self":{}}"#
        ));
        for s in [
            r#"{"BackendState":"NeedsLogin"}"#,
            r#"{"BackendState":"Stopped"}"#,
            r#"{"BackendState":"NeedsMachineAuth"}"#,
            "",
            "failed to connect to local tailscaled",
        ] {
            assert!(!tailscale_connected(s), "{s}");
        }
    }

    #[test]
    fn an_isolation_from_before_a_restart_is_not_kept() {
        use std::time::{Duration, UNIX_EPOCH};
        let t = |s| Some(UNIX_EPOCH + Duration::from_secs(s));
        assert!(from_before_boot(t(100), t(200)));
        assert!(!from_before_boot(t(300), t(200)));
        assert!(!from_before_boot(None, t(200)), "unknown: keep it");
        assert!(!from_before_boot(t(100), None), "unknown: keep it");
        assert!(boot_time().is_some(), "/proc/stat has btime");
    }

    #[test]
    fn requests_are_strict() {
        let ok: Request =
            serde_json::from_str(r#"{"do":"ban","ip":"45.33.32.156","reason":"scan"}"#).unwrap();
        assert!(matches!(ok, Request::Ban { .. }));
        // isolation takes no addresses from the request
        assert!(
            serde_json::from_str::<Request>(r#"{"do":"isolate","ssh_from":["6.6.6.6"]}"#).is_err()
        );
        assert!(serde_json::from_str::<Request>(r#"{"do":"isolate"}"#).is_ok());
        assert!(
            serde_json::from_str::<Request>(
                r#"{"do":"ban","ip":"1.2.3.4; flush ruleset","reason":"x"}"#
            )
            .is_err()
        );
        assert!(serde_json::from_str::<Request>(r#"{"do":"run","cmd":"rm -rf /"}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"do":"release","extra":1}"#).is_err());
    }
}
