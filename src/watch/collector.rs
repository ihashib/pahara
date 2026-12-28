//! Root collector: follows logs and reads system state, forwards raw lines and facts to the
//! analyzer. No parsing, no network. It does diff changed root-owned files so their contents never
//! leave root.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::Duration;

use anyhow::Result;

use crate::ipc::{self, Change, Minute, Msg, Proc, State};
use crate::sys::{self, run, secs, which};

pub struct Opts {
    pub socket: PathBuf,
    pub state: PathBuf,
    pub audit_log: PathBuf,
    /// Seconds between fact rounds (60; shorter in tests).
    pub tick: u64,
    /// Web access logs to forward.
    pub web_logs: Vec<PathBuf>,
    /// How to recognise AI agents; None: off.
    pub agents: Option<super::agents::Spec>,
}

const MAX_LINE: usize = 64 * 1024;
/// Max bytes queued for the analyzer (plus a 20,000 message cap), so a flood of long lines can't
/// grow the collector until it's killed.
const QUEUE_BYTES: usize = 64 << 20;
static QUEUED: AtomicUsize = AtomicUsize::new(0);
static DROPPED: AtomicU64 = AtomicU64::new(0);

fn weight(m: &Msg) -> usize {
    match m {
        Msg::Journal { line }
        | Msg::Kernel { line }
        | Msg::Audit { line }
        | Msg::Package { line }
        | Msg::Docker { line }
        | Msg::Web { line } => line.len() + 64,
        _ => 4096,
    }
}

/// Queue a message. Anything that would exceed QUEUE_BYTES is dropped and counted (the count is
/// reported every minute). Err if the receiver is gone.
fn put(tx: &SyncSender<Msg>, m: Msg) -> Result<(), ()> {
    let w = weight(&m);
    if QUEUED.fetch_add(w, Ordering::SeqCst) + w > QUEUE_BYTES {
        QUEUED.fetch_sub(w, Ordering::SeqCst);
        DROPPED.fetch_add(1, Ordering::SeqCst);
        return Ok(());
    }
    tx.send(m).map_err(|_| {
        QUEUED.fetch_sub(w, Ordering::SeqCst);
    })
}

const SECRET: [&str; 3] = ["/etc/shadow", "/etc/gshadow", "/etc/pahara/secrets.toml"];

/// Compared every round instead of every fifth: these are how root access is kept (extra uid 0,
/// preloaded library, root key, sudo rights), and a change made and reverted between checks would
/// be missed. They're small.
const CRITICAL: [&str; 9] = [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/ld.so.preload",
    "/etc/ssh/sshd_config",
    "/root/.ssh/authorized_keys",
    "/root/.ssh/authorized_keys2",
];

pub fn run_collector(o: Opts) -> Result<()> {
    std::fs::create_dir_all(o.state.join("snap"))?;
    let (tx, rx) = sync_channel::<Msg>(20_000);
    spawn_cmd(tx.clone(), "journalctl", journal_args(), |line| {
        Msg::Journal { line }
    });
    spawn_cmd(
        tx.clone(),
        "journalctl",
        ["-k", "-f", "-n0", "-q", "-o", "json"]
            .map(String::from)
            .to_vec(),
        |line| Msg::Kernel { line },
    );
    spawn_cmd(
        tx.clone(),
        "docker",
        [
            "events",
            "--format",
            "{{json .}}",
            "--filter",
            "type=container",
            "--filter",
            "type=image",
        ]
        .map(String::from)
        .to_vec(),
        |line| Msg::Docker { line },
    );
    let audit = o.audit_log.clone();
    let t = tx.clone();
    let agents = o.agents.clone();
    std::thread::spawn(move || {
        let tagger = std::cell::RefCell::new(super::agents::Tagger::new(
            agents.clone().unwrap_or_default(),
            agents.is_some(),
        ));
        follow_file(&audit, &t, |l| {
            (l.starts_with("type=SYSCALL")
                || l.starts_with("type=EXECVE")
                || l.starts_with("type=CWD")
                || l.starts_with("type=EOE")
                || l.starts_with("type=PROCTITLE")
                || l.starts_with("type=USER_LOGIN"))
            .then(|| Msg::Audit {
                line: tagger.borrow_mut().tag(l),
            })
        })
    });
    for pkglog in [
        "/var/log/dpkg.log",
        "/var/log/dnf.rpm.log",
        "/var/log/pacman.log",
    ] {
        if Path::new(pkglog).exists() {
            let t = tx.clone();
            std::thread::spawn(move || {
                follow_file(Path::new(pkglog), &t, |l| {
                    Some(Msg::Package {
                        line: l.to_string(),
                    })
                })
            });
        }
    }
    for web in o.web_logs.clone() {
        let t = tx.clone();
        std::thread::spawn(move || {
            follow_file(&web, &t, |l| {
                Some(Msg::Web {
                    line: l.to_string(),
                })
            })
        });
    }
    let (t, state, tick) = (tx.clone(), o.state.clone(), o.tick);
    std::thread::spawn(move || poll(&t, &state, tick));
    drop(tx);
    send_loop(&o.socket, rx);
    Ok(())
}

fn journal_args() -> Vec<String> {
    let ids = [
        "sshd",
        "sshd-session",
        "sudo",
        "su",
        "useradd",
        "userdel",
        "usermod",
        "groupadd",
        "groupdel",
        "gpasswd",
        "passwd",
        "chpasswd",
        "chage",
        "pkexec",
        "systemd-logind",
        "systemd-journald",
        "gdm-password",
        "lightdm",
        "sddm-helper",
        "login",
        "auditd",
    ];
    let mut a: Vec<String> = ["-f", "-n0", "-q", "-o", "json"].map(String::from).to_vec();
    for (i, id) in ids.iter().enumerate() {
        if i > 0 {
            a.push("+".into());
        }
        a.push(format!("SYSLOG_IDENTIFIER={id}"));
    }
    a
}

/// Deliver messages, reconnecting when the analyzer restarts. Up to 20,000 wait in between.
fn send_loop(socket: &Path, rx: Receiver<Msg>) {
    let mut conn: Option<UnixStream> = None;
    let mut pending: Option<Msg> = None;
    loop {
        let m = match pending.take() {
            Some(m) => m,
            None => match rx.recv() {
                Ok(m) => {
                    QUEUED.fetch_sub(weight(&m), Ordering::SeqCst);
                    m
                }
                Err(_) => return,
            },
        };
        if conn.is_none() {
            match UnixStream::connect(socket) {
                Ok(mut s) => {
                    if ipc::write(
                        &mut s,
                        &Msg::Hello {
                            version: ipc::VERSION,
                        },
                    )
                    .is_ok()
                    {
                        conn = Some(s);
                    }
                }
                Err(_) => {
                    std::thread::sleep(Duration::from_secs(5));
                    pending = Some(m);
                    continue;
                }
            }
        }
        // too large to send: drop and count it, retrying would block everything behind it
        if !ipc::fits(&m) {
            DROPPED.fetch_add(1, Ordering::SeqCst);
            continue;
        }
        if let Some(s) = conn.as_mut()
            && ipc::write(s, &m).is_err()
        {
            conn = None;
            pending = Some(m);
        }
    }
}

/// Run a program (no shell), forward each line, restart it if it exits.
fn spawn_cmd(tx: SyncSender<Msg>, prog: &'static str, args: Vec<String>, wrap: fn(String) -> Msg) {
    std::thread::spawn(move || {
        loop {
            let Some(path) = which(prog) else { return };
            let child = Command::new(path)
                .args(&args)
                .env_clear()
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .env("LC_ALL", "C")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn();
            if let Ok(mut c) = child {
                let out = c.stdout.take().expect("piped");
                for line in BufReader::new(out.take(u64::MAX))
                    .lines()
                    .map_while(Result::ok)
                {
                    if line.len() <= MAX_LINE && put(&tx, wrap(line)).is_err() {
                        let _ = c.kill();
                        return;
                    }
                }
                let _ = c.wait();
            }
            std::thread::sleep(Duration::from_secs(10));
        }
    });
}

/// Open a log to follow: regular file only, no symlink at the end, non-blocking. Whoever can write
/// the log's dir must not be able to point it at a FIFO, device or root-only file.
fn open_log(path: &Path) -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    if !std::fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    f.metadata().ok()?.is_file().then_some(f)
}

/// Follow a log from its end across rotation (new inode or truncation). Reads at most 8 MiB per
/// half second in 1 MiB chunks; jumps over 64 MiB are skipped.
fn follow_file(path: &Path, tx: &SyncSender<Msg>, pick: impl Fn(&str) -> Option<Msg>) {
    const PIECE: u64 = 1 << 20;
    const JUMP: u64 = 64 << 20;
    let mut f: Option<(std::fs::File, u64, u64)> = None; // (file, inode, offset)
    let mut buf = String::new();
    loop {
        if f.is_none()
            && let Some(mut file) = open_log(path)
        {
            let ino = file.metadata().map(|m| m.ino()).unwrap_or(0);
            let end = file.seek(SeekFrom::End(0)).unwrap_or(0);
            f = Some((file, ino, end));
        }
        if let Some((file, ino, off)) = f.as_mut() {
            let len = file.metadata().map(|m| m.len()).unwrap_or(0);
            if len > *off + JUMP {
                *off = file.seek(SeekFrom::End(0)).unwrap_or(len);
                buf.clear();
                DROPPED.fetch_add(1, Ordering::SeqCst);
            }
            for _ in 0..8 {
                let mut chunk = Vec::new();
                let _ = (&*file).take(PIECE).read_to_end(&mut chunk);
                *off += chunk.len() as u64;
                buf.push_str(&String::from_utf8_lossy(&chunk));
                while let Some(i) = buf.find('\n') {
                    let line: String = buf.drain(..=i).collect();
                    let line = line.trim_end();
                    if line.len() <= MAX_LINE
                        && let Some(m) = pick(line)
                        && put(tx, m).is_err()
                    {
                        return;
                    }
                }
                if buf.len() > MAX_LINE {
                    buf.clear();
                }
                if (chunk.len() as u64) < PIECE {
                    break;
                }
            }
            match std::fs::symlink_metadata(path) {
                Ok(m) if m.ino() != *ino || m.len() < *off => {
                    // rotated or truncated: reopen from the start
                    f = open_log(path).map(|file| {
                        let ino = file.metadata().map(|m| m.ino()).unwrap_or(0);
                        (file, ino, 0)
                    });
                    buf.clear();
                }
                Err(_) => f = None,
                _ => {}
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn poll(tx: &SyncSender<Msg>, state: &Path, tick: u64) {
    let mut n: u64 = 0;
    let mut listed = std::collections::HashSet::new();
    loop {
        // all files every fifth round, critical ones every round
        files(tx, state, !n.is_multiple_of(5));
        let st = n.is_multiple_of(5).then(|| Box::new(state_facts()));
        if put(
            tx,
            Msg::Facts {
                minute: Box::new(minute_facts(&mut listed)),
                state: st,
            },
        )
        .is_err()
        {
            return;
        }
        n += 1;
        std::thread::sleep(Duration::from_secs(tick));
    }
}

// ---------- watched files ----------

/// Files to watch. Files in a home carry (home, owner) and are read with sys::read_in_home, never
/// through a symlink the user planted.
fn watched() -> BTreeMap<PathBuf, Option<(PathBuf, u32)>> {
    let mut out = BTreeMap::new();
    let fixed = [
        "/etc/passwd",
        "/etc/group",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/ssh/sshd_config",
        "/etc/crontab",
        "/etc/hosts",
        "/etc/ld.so.preload",
        "/etc/pahara/config.toml",
        "/etc/pahara/secrets.toml",
        "/etc/default/ufw",
        "/etc/ufw/ufw.conf",
        "/etc/fail2ban/jail.local",
        "/root/.ssh/authorized_keys",
        "/root/.ssh/authorized_keys2",
        "/root/.ssh/rc",
        "/root/.ssh/config",
        "/root/.bashrc",
        "/root/.profile",
        // programs run at login, boot or on a schedule, and library/name lookup config
        "/etc/anacrontab",
        "/etc/profile",
        "/etc/bash.bashrc",
        "/etc/environment",
        "/etc/ld.so.conf",
        "/etc/rc.local",
        "/etc/sudo.conf",
        "/etc/nsswitch.conf",
        "/etc/ssh/sshrc",
        "/etc/modules",
        "/etc/systemd/system.conf",
        "/etc/pam.conf",
    ];
    out.extend(
        fixed
            .iter()
            .map(PathBuf::from)
            .filter(|p| p.is_file())
            .map(|p| (p, None)),
    );
    for dir in [
        "/etc/sudoers.d",
        "/etc/ssh/sshd_config.d",
        "/etc/cron.d",
        "/var/spool/cron",
        "/etc/ufw",
        "/etc/fail2ban/jail.d",
        "/etc/pam.d",
        "/etc/systemd/system",
        "/etc/systemd/user",
        "/usr/local/lib/systemd/system",
        "/etc/cron.hourly",
        "/etc/cron.daily",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
        "/etc/profile.d",
        "/etc/ld.so.conf.d",
        "/etc/modprobe.d",
        "/etc/modules-load.d",
        "/etc/udev/rules.d",
        "/etc/apt/apt.conf.d",
        "/etc/update-motd.d",
        "/etc/init.d",
        "/etc/polkit-1/rules.d",
    ] {
        let mut stack = vec![PathBuf::from(dir)];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                match e.file_type() {
                    Ok(t) if t.is_dir() => stack.push(e.path()),
                    // symlinks count too: `systemctl enable` and `mask` only create links
                    Ok(t) if t.is_file() || t.is_symlink() => {
                        out.insert(e.path(), None);
                    }
                    _ => {}
                }
            }
        }
    }
    for (_, uid, home) in sys::all_accounts() {
        if home == "/root" {
            continue; // in the fixed list
        }
        for f in [
            ".ssh/authorized_keys",
            ".ssh/authorized_keys2",
            ".ssh/rc",
            ".ssh/config",
            ".bashrc",
            ".bash_profile",
            ".bash_login",
            ".profile",
            ".zshrc",
            ".zprofile",
            ".zshenv",
        ] {
            let p = Path::new(&home).join(f);
            if std::fs::symlink_metadata(&p).is_ok() {
                out.insert(p, Some((PathBuf::from(&home), uid)));
            }
        }
    }
    out
}

fn snap_name(p: &Path) -> String {
    p.display().to_string().replace('/', "%")
}

static KEY_BODY: std::sync::LazyLock<regex::Regex> =
    std::sync::LazyLock::new(|| regex::Regex::new(r"[A-Za-z0-9+/=]{40,}").unwrap());

/// Removed and added lines (order kept, repeats counted), key bodies shortened, capped.
pub fn diff(old: &str, new: &str) -> Vec<String> {
    let mut left: BTreeMap<&str, i64> = BTreeMap::new();
    for l in new.lines() {
        *left.entry(l).or_default() += 1;
    }
    let mut out = vec![];
    for l in old.lines() {
        match left.get_mut(l) {
            Some(c) if *c > 0 => *c -= 1,
            _ => out.push(format!("-{l}")),
        }
    }
    let mut right: BTreeMap<&str, i64> = BTreeMap::new();
    for l in old.lines() {
        *right.entry(l).or_default() += 1;
    }
    for l in new.lines() {
        match right.get_mut(l) {
            Some(c) if *c > 0 => *c -= 1,
            _ => out.push(format!("+{l}")),
        }
    }
    out.into_iter()
        .take(30)
        .map(|l| clean(&KEY_BODY.replace_all(&l, "..."), 200))
        .collect()
}

fn files(tx: &SyncSender<Msg>, state: &Path, critical_only: bool) {
    let snap = state.join("snap");
    let first = !state.join("initialized").exists();
    if critical_only && first {
        return; // the first full round records how things are
    }
    let now = watched();
    for (p, home) in now
        .iter()
        .filter(|(p, _)| !critical_only || CRITICAL.contains(&p.to_string_lossy().as_ref()))
    {
        let secret = SECRET.contains(&p.to_string_lossy().as_ref());
        let s = snap.join(snap_name(p));
        let content = match home {
            Some((h, uid)) => p
                .strip_prefix(h)
                .ok()
                .and_then(|rel| sys::home_file_state(h, &rel.to_string_lossy(), *uid, 1 << 20)),
            None if secret => sys::sha256_file(p),
            // a symlink is recorded as its target, never followed
            None if std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()) => {
                std::fs::read_link(p)
                    .ok()
                    .map(|t| format!("link -> {}\n", t.display()))
            }
            // over 1 MiB: the start plus the full hash, so padding can't hide changes
            None => sys::read_capped(p, 1 << 20).map(|t| match std::fs::metadata(p) {
                Ok(m) if m.len() > 1 << 20 => format!(
                    "{t}\n(larger than 1 MiB: {} bytes, sha256 {})\n",
                    m.len(),
                    sys::sha256_file(p).unwrap_or_default()
                ),
                _ => t,
            }),
        };
        let Some(content) = content else { continue };
        match sys::read_capped(&s, 1 << 20) {
            None => {
                if !first {
                    let _ = put(
                        tx,
                        Msg::FileChanged {
                            path: p.display().to_string(),
                            change: Change::New,
                            diff: if secret { vec![] } else { diff("", &content) },
                            secret,
                        },
                    );
                }
            }
            Some(old) if old != content => {
                let _ = put(
                    tx,
                    Msg::FileChanged {
                        path: p.display().to_string(),
                        change: Change::Changed,
                        diff: if secret { vec![] } else { diff(&old, &content) },
                        secret,
                    },
                );
            }
            _ => continue,
        }
        let _ = crate::fsutil::write_atomic(&s, content.as_bytes(), 0o600);
    }
    // a critical-only round can't tell which other files were removed
    for e in std::fs::read_dir(&snap)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|_| !critical_only)
    {
        let p = PathBuf::from(e.file_name().to_string_lossy().replace('%', "/"));
        if !now.contains_key(&p) {
            let _ = put(
                tx,
                Msg::FileChanged {
                    path: p.display().to_string(),
                    change: Change::Removed,
                    diff: vec![],
                    secret: false,
                },
            );
            let _ = std::fs::remove_file(e.path());
        }
    }
    if first {
        let _ = std::fs::write(state.join("initialized"), b"");
    }
}

// ---------- facts ----------

/// `listed`: temp-dir pids already reported. New ones go first, so a flood of decoy processes only
/// delays the real one by a few minutes.
fn minute_facts(listed: &mut std::collections::HashSet<u32>) -> Minute {
    let mut m = Minute {
        dropped: DROPPED.load(Ordering::SeqCst),
        ..Default::default()
    };
    for e in std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
    {
        let n = e.file_name().to_string_lossy().into_owned();
        if n == "lo"
            || ["docker", "br-", "veth", "virbr", "vnet"]
                .iter()
                .any(|p| n.starts_with(p))
        {
            continue;
        }
        let num = |f: &str| {
            sys::read_capped(&e.path().join("statistics").join(f), 64)
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(0)
        };
        m.net.push((n, num("rx_bytes"), num("tx_bytes")));
    }
    m.load1 = sys::read("/proc/loadavg")
        .and_then(|s| s.split_whitespace().next()?.parse().ok())
        .unwrap_or(0.0);
    m.cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    let mi = sys::read("/proc/meminfo").unwrap_or_default();
    let kb = |k: &str| {
        mi.lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|r| r.split_whitespace().next()?.parse().ok())
            .unwrap_or(0)
    };
    (m.mem_total_kb, m.mem_avail_kb) = (kb("MemTotal:"), kb("MemAvailable:"));
    let df = run("df", &["--output=pcent,used", "-B1G", "/"], secs(10)).stdout;
    if let Some(l) = df.lines().nth(1) {
        let w: Vec<&str> = l.split_whitespace().collect();
        m.disk_pct = w
            .first()
            .and_then(|p| p.trim_end_matches('%').parse().ok())
            .unwrap_or(0);
        m.disk_used_gb = w.get(1).and_then(|p| p.parse().ok()).unwrap_or(0);
    }
    // /proc/PID/cmdline goes through the process's memory, which a FUSE mount can stall forever:
    // read it in a child killed after 3 s, with at most 20 s per round
    let started = std::time::Instant::now();
    let cmdline = |pid: u32| {
        if started.elapsed() > Duration::from_secs(20) {
            return "(command line not read: time budget used)".to_string();
        }
        clean(
            run("ps", &["-o", "args=", "-p", &pid.to_string()], secs(3))
                .stdout
                .trim(),
            200,
        )
    };
    for l in run("ps", &["-eo", "pid=,pcpu=,etimes=,user=,comm="], secs(20))
        .stdout
        .lines()
    {
        let w: Vec<&str> = l.split_whitespace().collect();
        if w.len() < 5 {
            continue;
        }
        let (pcpu, et): (f32, u64) = (w[1].parse().unwrap_or(0.0), w[2].parse().unwrap_or(0));
        if pcpu > 80.0 && et > 1800 && m.hot.len() < MAX_HOT {
            let pid = w[0].parse().unwrap_or(0);
            m.hot.push(Proc {
                pid,
                user: w[3].into(),
                pcpu,
                minutes: et / 60,
                exe: w[4].into(),
                cmd: cmdline(pid),
                container: sys::container_of(pid).unwrap_or_default(),
            });
        }
    }
    for l in run("ss", &["-tnpH", "state", "established"], secs(20))
        .stdout
        .lines()
    {
        let w: Vec<&str> = l.split_whitespace().collect();
        if w.len() < 4 {
            continue;
        }
        let (local, peer) = (w[2], w[3]);
        let Some((ip, port)) = peer.rsplit_once(':') else {
            continue;
        };
        if m.conns.len() >= MAX_CONNS {
            m.conns_more += 1;
            continue;
        }
        let prog = w.get(4).and_then(|u| u.split('"').nth(1)).unwrap_or("");
        let prog = clean(prog, 64);
        m.conns.push((
            local.into(),
            ip.trim_matches(['[', ']']).into(),
            port.parse().unwrap_or(0),
            prog,
        ));
    }
    let mut temp: Vec<(u32, String)> = vec![];
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let exe = match std::fs::read_link(e.path().join("exe")) {
            Ok(x) => x,
            Err(err) => {
                if err.kind() == std::io::ErrorKind::PermissionDenied {
                    m.exe_unreadable += 1;
                }
                continue;
            }
        };
        let exe = exe.display().to_string();
        let path = exe.trim_end_matches(" (deleted)");
        let in_temp = [
            "/tmp/",
            "/var/tmp/",
            "/dev/shm/",
            "/run/shm/",
            "/run/lock/",
            "/run/user/",
        ]
        .iter()
        .any(|d| path.starts_with(d));
        // no file: from memory (runc's own copy aside), or deleted with nothing in its place (a
        // program still running after an upgrade has its new file at the same path)
        let memfd = exe.starts_with("/memfd:") && !exe.starts_with("/memfd:runc_cloned");
        let gone = exe.ends_with(" (deleted)")
            && !in_temp
            && std::fs::symlink_metadata(e.path().join("root").join(path.trim_start_matches('/')))
                .is_err();
        if let Some((remote, outbound)) = shell_socket(pid, &exe)
            && m.socket_shells.len() < MAX_TEMP
        {
            m.socket_shells.push((proc_of(pid, &exe), remote, outbound));
        }
        if (memfd || gone) && m.fileless.len() < MAX_TEMP {
            m.fileless.push(proc_of(pid, &exe));
        } else if in_temp {
            temp.push((pid, exe));
        }
    }
    // forget pids that are gone
    let alive: std::collections::HashSet<u32> = temp.iter().map(|(p, _)| *p).collect();
    listed.retain(|p| alive.contains(p));
    temp.sort_by_key(|(pid, _)| listed.contains(pid));
    for (pid, exe) in temp {
        if m.temp_exes.len() >= MAX_TEMP {
            m.temp_more += 1;
            continue;
        }
        listed.insert(pid);
        let mut p = proc_of(pid, &exe);
        p.cmd = cmdline(pid);
        m.temp_exes.push(p);
    }
    for p in m.fileless.iter_mut() {
        p.cmd = cmdline(p.pid);
    }
    for (p, _, _) in m.socket_shells.iter_mut() {
        p.cmd = cmdline(p.pid);
    }
    m.proc_reads_stuck = sys::proc_reads_stuck();
    m
}

/// A process for an alert: exe, account, container (no command line: see `cmdline`).
fn proc_of(pid: u32, exe: &str) -> Proc {
    let uid = sys::read(&format!("/proc/{pid}/status")).and_then(|s| {
        s.lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|u| u.split_whitespace().next()?.parse::<u32>().ok())
    });
    let user = uid
        .map(|u| {
            sys::all_accounts()
                .into_iter()
                .find(|a| a.1 == u)
                .map(|a| a.0)
                .unwrap_or_else(|| u.to_string())
        })
        .unwrap_or_default();
    Proc {
        pid,
        user,
        exe: clean(exe, 300),
        container: sys::container_of(pid).unwrap_or_default(),
        ..Default::default()
    }
}

const SHELLS: [&str; 7] = ["bash", "sh", "dash", "zsh", "ksh", "fish", "busybox"];

/// A shell whose stdin, stdout or stderr is a TCP connection to another machine: (remote
/// address, outbound). Outbound (it connected out) is a reverse shell; inbound (from a listening
/// port) is a bind shell or an inetd-style service.
fn shell_socket(pid: u32, exe: &str) -> Option<(String, bool)> {
    let base = exe.trim_end_matches(" (deleted)").rsplit('/').next()?;
    if !SHELLS.contains(&base) {
        return None;
    }
    let inodes: Vec<String> = (0..3)
        .filter_map(|fd| std::fs::read_link(format!("/proc/{pid}/fd/{fd}")).ok())
        .filter_map(|l| {
            l.to_str()?
                .strip_prefix("socket:[")?
                .strip_suffix(']')
                .map(String::from)
        })
        .collect();
    if inodes.is_empty() {
        return None;
    }
    // the process's own network namespace: containers included
    let mut table = String::new();
    for f in ["tcp", "tcp6"] {
        table += &sys::read_capped(Path::new(&format!("/proc/{pid}/net/{f}")), 4 << 20)
            .unwrap_or_default();
    }
    tcp_peer(&table, &inodes)
}

/// From /proc/net/tcp text: the remote address of the first socket with one of `inodes`, and
/// whether it was made outbound (its local port isn't listening). Loopback peers don't count.
pub fn tcp_peer(table: &str, inodes: &[String]) -> Option<(String, bool)> {
    let rows: Vec<Vec<&str>> = table
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|w| w.len() > 9 && w[0].ends_with(':'))
        .collect();
    let port = |a: &str| a.rsplit(':').next().map(String::from);
    let listening: std::collections::BTreeSet<String> = rows
        .iter()
        .filter(|w| w[3] == "0A")
        .filter_map(|w| port(w[1]))
        .collect();
    let row = rows
        .iter()
        .find(|w| inodes.contains(&w[9].to_string()) && (w[3] == "01" || w[3] == "08"))?;
    let (ip, p) = row[2].rsplit_once(':')?;
    let ip = hex_ip(ip)?;
    if ip.is_loopback() {
        return None;
    }
    let remote = format!("{ip}:{}", u16::from_str_radix(p, 16).ok()?);
    let outbound = !port(row[1]).is_some_and(|lp| listening.contains(&lp));
    Some((remote, outbound))
}

/// An address as /proc/net/tcp writes it: 32-bit words in host (little-endian) order.
fn hex_ip(h: &str) -> Option<std::net::IpAddr> {
    let words: Vec<u32> = (0..h.len() / 8)
        .map(|i| {
            let word = h.get(i * 8..i * 8 + 8)?;
            u32::from_str_radix(word, 16).ok().map(u32::swap_bytes)
        })
        .collect::<Option<_>>()?;
    match words.len() {
        1 => Some(std::net::Ipv4Addr::from(words[0]).into()),
        4 => {
            let mut b = [0u8; 16];
            for (i, w) in words.iter().enumerate() {
                b[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
            }
            Some(std::net::IpAddr::from(std::net::Ipv6Addr::from(b)).to_canonical())
        }
        _ => None,
    }
}

/// User-controlled text (path, command line) made safe for one alert line: control chars escaped,
/// max `max` chars.
fn clean(s: &str, max: usize) -> String {
    s.chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .take(max)
        .collect()
}

// every list is capped so the facts always fit in one message, whatever users do
const MAX_TEMP: usize = 50;
const MAX_HOT: usize = 50;
const MAX_CONNS: usize = 5000;
const MAX_LISTEN: usize = 2000;
const MAX_KEYS: usize = 2000;

/// Whether the process in an ss "users:((...pid=N...))" field really is `name`: its exe (from
/// /proc/PID/exe) has that name and real uid is 0.
fn is_root_program(users: &str, name: &str) -> bool {
    let Some(pid) = users
        .split("pid=")
        .nth(1)
        .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|p| p.parse::<u32>().ok())
    else {
        return false;
    };
    let exe_ok = std::fs::read_link(format!("/proc/{pid}/exe"))
        .is_ok_and(|p| p.file_name().is_some_and(|f| f == name));
    let root = sys::read_capped(Path::new(&format!("/proc/{pid}/status")), 8192)
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|v| v.split_whitespace().next().map(|u| u == "0"))
        .unwrap_or(false);
    exe_ok && root
}

fn state_facts() -> State {
    let mut s = State::default();
    for l in run("ss", &["-tulnpH"], secs(20)).stdout.lines() {
        let w: Vec<&str> = l.split_whitespace().collect();
        if w.len() < 5 {
            continue;
        }
        let addr = w[4].replace("%tailscale0", "");
        let users = w.get(6).copied().unwrap_or("");
        let prog = users.split('"').nth(1).unwrap_or("");
        if addr.starts_with("127.")
            || addr.starts_with("[::1]")
            || addr.starts_with("[::ffff:127.")
            || w[4].contains("%lo:")
            || (prog == "tailscaled" && is_root_program(users, "tailscaled"))
        {
            continue;
        }
        let entry = clean(&format!("{} {addr} {prog}", w[0]), 200)
            .trim_end()
            .to_string();
        if addr.starts_with("100.") || addr.starts_with("[fd7a:") {
            s.tailnet_ports.push(entry);
        } else if !(w[0] == "udp" && prog == "cloudflared" && is_root_program(users, "cloudflared"))
        {
            s.ports.push(entry);
        }
    }
    for list in [&mut s.ports, &mut s.tailnet_ports] {
        list.sort();
        list.dedup();
        if list.len() > MAX_LISTEN {
            let more = list.len() - MAX_LISTEN;
            list.truncate(MAX_LISTEN);
            list.push(format!("(and {more} more listening sockets not listed)"));
        }
    }
    if which("tailscale").is_some() {
        let v: serde_json::Value =
            serde_json::from_str(&run("tailscale", &["status", "--json"], secs(20)).stdout)
                .unwrap_or_default();
        if let Some(peers) = v["Peer"].as_object() {
            s.tailnet = peers
                .values()
                .take(MAX_LISTEN)
                .map(|p| {
                    clean(
                        &format!(
                            "{} ({})",
                            p["HostName"].as_str().unwrap_or("?"),
                            p["OS"].as_str().unwrap_or("?")
                        ),
                        200,
                    )
                })
                .collect();
            s.tailnet.sort();
        }
        s.tailscale_serve = run("tailscale", &["serve", "status"], secs(20))
            .stdout
            .chars()
            .take(32 << 10)
            .collect();
    }
    // failed commands return "?..." so the analyzer doesn't mistake "unreadable" for "changed" or
    // "off"
    let fw = |o: sys::Out| {
        if o.ok {
            o.stdout
        } else {
            format!(
                "?could not read the firewall: {}",
                o.stderr.lines().last().unwrap_or("").trim()
            )
        }
    };
    s.firewall = (if which("ufw").is_some() {
        fw(run("ufw", &["status", "verbose"], secs(30)))
    } else if which("firewall-cmd").is_some() {
        fw(run("firewall-cmd", &["--list-all"], secs(30)))
    } else {
        String::new()
    })
    .chars()
    .take(256 << 10)
    .collect();
    s.modules = sys::read("/proc/modules")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .map(String::from)
        .collect();
    s.modules.sort();
    s.fail2ban = run("systemctl", &["is-active", "--quiet", "fail2ban"], secs(10)).ok;
    for f in [
        "/var/log/wtmp",
        "/var/log/btmp",
        "/var/log/lastlog",
        "/var/log/auth.log",
        "/var/log/secure",
        "/var/log/audit/audit.log",
    ] {
        if let Ok(m) = std::fs::symlink_metadata(f) {
            use std::os::unix::fs::MetadataExt;
            s.logs.push((f.to_string(), m.ino(), m.len()));
        }
    }
    s.failed_units = run(
        "systemctl",
        &[
            "list-units",
            "--failed",
            "--plain",
            "--no-legend",
            "--type=service,timer",
        ],
        secs(20),
    )
    .stdout
    .lines()
    .filter_map(|l| l.split_whitespace().next())
    .filter(|u| u.starts_with("pahara") || *u == "auditd.service")
    .map(String::from)
    .collect();
    s.tainted = sys::read("/proc/sys/kernel/tainted")
        .unwrap_or_default()
        .trim()
        .to_string();
    // key names for login alerts; home key files are read with sys::read_in_home and passed to
    // ssh-keygen on stdin
    let mut homes = vec![("/root".to_string(), 0u32)];
    homes.extend(sys::login_users().into_iter().map(|u| (u.2, u.1)));
    'homes: for (h, uid) in homes {
        for f in [".ssh/authorized_keys", ".ssh/authorized_keys2"] {
            let Some(text) = sys::read_in_home(Path::new(&h), f, uid, 1 << 20) else {
                continue;
            };
            for l in sys::run_input("ssh-keygen", &["-lf", "-"], &text, secs(10))
                .stdout
                .lines()
            {
                if s.key_names.len() >= MAX_KEYS {
                    break 'homes;
                }
                let w: Vec<&str> = l.split_whitespace().collect();
                if w.len() >= 3 {
                    let comment = w[2..w.len().saturating_sub(1).max(3)].join(" ");
                    s.key_names.insert(clean(w[1], 100), clean(&comment, 100));
                }
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_corrupt_socket_table_cannot_panic() {
        // the address is cut every 8 bytes: here byte 8 is inside a character
        for ip in [
            "1234567\u{e9}",
            "\u{fffd}\u{fffd}\u{fffd}",
            "0100007\u{e9}0100007F",
        ] {
            let t = format!("0: 0100007F:1F90 {ip}:1F90 01 0 0 0 0 0 77 x");
            assert_eq!(tcp_peer(&t, &["77".into()]), None);
        }
    }

    #[test]
    fn a_shell_on_a_connection_it_made_is_outbound() {
        let t = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1000 1 0 100 0 0 10 0
   1: 0F02000A:D2F0 0A01A8C0:115C 01 00000000:00000000 00:00000000 00000000  1000        0 2000 1 0 20 4 30 10 -1
   2: 0F02000A:0016 0B01A8C0:C350 01 00000000:00000000 00:00000000 00000000     0        0 3000 1 0 20 4 30 10 -1
   3: 0100007F:D2F1 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 4000 1 0 20 4 30 10 -1
";
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        // 10.0.2.15:53999 -> 192.168.1.10:4444
        assert_eq!(
            tcp_peer(t, &s(&["2000"])),
            Some(("192.168.1.10:4444".into(), true))
        );
        // into the listening SSH port: inbound
        assert_eq!(
            tcp_peer(t, &s(&["3000"])),
            Some(("192.168.1.11:50000".into(), false))
        );
        // the far end hung up (CLOSE_WAIT) but the shell still holds the connection: still seen
        let closing = t.replace(
            "0A01A8C0:115C 01 00000000:00000000 00:00000000 00000000  1000",
            "0A01A8C0:115C 08 00000000:00000000 00:00000000 00000000  1000",
        );
        assert_eq!(
            tcp_peer(&closing, &s(&["2000"])),
            Some(("192.168.1.10:4444".into(), true))
        );
        // loopback and unknown sockets: nothing
        assert_eq!(tcp_peer(t, &s(&["4000"])), None);
        assert_eq!(tcp_peer(t, &s(&["9"])), None);
    }

    #[test]
    fn diffs_show_what_changed_and_hide_key_bodies() {
        let d = diff("a\nb\nc\n", "a\nc\nd\n");
        assert_eq!(d, vec!["-b", "+d"]);
        let d = diff(
            "",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoodKeyBodyThatIsLongEnoughToHide me@x\n",
        );
        assert_eq!(d, vec!["+ssh-ed25519 ... me@x"]);
        let d = diff("x\nx\n", "x\n");
        assert_eq!(d, vec!["-x"]);
    }
}
