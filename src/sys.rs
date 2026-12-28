//! Running programs and reading files without a shell: fixed argument lists, timeouts, output and
//! size caps.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const OUTPUT_CAP: usize = 32 * 1024 * 1024;

/// Program search path, in order (never the caller's PATH).
const SEARCH: [&str; 6] = [
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

/// Full paths are used as given (from root-owned settings); bare names are looked up in SEARCH.
pub fn which(name: &str) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let exec = |p: &str| {
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    if name.starts_with('/') {
        return exec(name).then(|| name.to_string());
    }
    if name.is_empty() || name.contains('/') {
        return None;
    }
    SEARCH
        .iter()
        .map(|d| format!("{d}/{name}"))
        .find(|p| exec(p))
}

pub fn has(name: &str) -> bool {
    which(name).is_some()
}

#[derive(Debug, Default)]
pub struct Out {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Run `prog args...` from the fixed search path with a clean environment, no stdin, and a timeout.
pub fn run(prog: &str, args: &[&str], timeout: Duration) -> Out {
    run_env(prog, args, &[], timeout)
}

pub fn run_env(prog: &str, args: &[&str], env: &[(&str, &str)], timeout: Duration) -> Out {
    exec(prog, args, env, None, None, timeout)
}

/// `run` as `nobody` (no groups), for programs that parse untrusted data.
pub fn run_as_nobody(prog: &str, args: &[&str], timeout: Duration) -> Out {
    exec(prog, args, &[], None, Some((65534, 65534)), timeout)
}

/// `run` with `input` on stdin (e.g. a ruleset for `nft -f -`).
pub fn run_input(prog: &str, args: &[&str], input: &str, timeout: Duration) -> Out {
    exec(
        prog,
        args,
        &[],
        Some(input.as_bytes().to_vec()),
        None,
        timeout,
    )
}

/// Read a pipe into a shared buffer (at most `cap` bytes), so partial output is available even if
/// the pipe never closes.
fn drain(
    mut r: impl Read + Send + 'static,
    cap: usize,
    done: std::sync::mpsc::Sender<()>,
) -> std::sync::Arc<std::sync::Mutex<Vec<u8>>> {
    let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let b = buf.clone();
    std::thread::spawn(move || {
        let mut piece = [0u8; 16 * 1024];
        while let Ok(n) = r.read(&mut piece) {
            if n == 0 {
                break;
            }
            let mut v = b.lock().unwrap_or_else(|e| e.into_inner());
            let room = cap.saturating_sub(v.len());
            v.extend_from_slice(&piece[..n.min(room)]);
        }
        let _ = done.send(());
    });
    buf
}

/// Run in a new process group with a clean environment and a deadline. On timeout the group is
/// killed. A leftover helper holding the output open gets 2 more seconds after the program exits,
/// then the group is killed.
fn exec(
    prog: &str,
    args: &[&str],
    env: &[(&str, &str)],
    input: Option<Vec<u8>>,
    user: Option<(u32, u32)>,
    timeout: Duration,
) -> Out {
    use std::io::Write;
    use std::os::unix::process::CommandExt;
    let Some(path) = which(prog) else {
        return Out {
            stderr: format!("{prog}: not installed"),
            ..Default::default()
        };
    };
    let mut cmd = Command::new(path);
    cmd.args(args)
        .env_clear()
        .env("PATH", SEARCH.join(":"))
        .env("LC_ALL", "C")
        .process_group(0)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    if let Some((uid, gid)) = user {
        // std drops supplementary groups when changing uid
        cmd.uid(uid).gid(gid).current_dir("/");
    }
    let Ok(mut child) = cmd.spawn() else {
        return Out {
            stderr: format!("{prog}: could not start"),
            ..Default::default()
        };
    };
    let group = rustix::process::Pid::from_raw(child.id() as i32);
    let kill_group = || {
        if let Some(g) = group {
            let _ = rustix::process::kill_process_group(g, rustix::process::Signal::KILL);
        }
    };
    if let (Some(mut si), Some(data)) = (child.stdin.take(), input) {
        std::thread::spawn(move || {
            let _ = si.write_all(&data);
        });
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let out = drain(child.stdout.take().expect("piped"), OUTPUT_CAP, tx.clone());
    let err = drain(child.stderr.take().expect("piped"), 1024 * 1024, tx);
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if start.elapsed() > timeout => {
                kill_group();
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => break None,
        }
    };
    let mut closed = 0;
    while closed < 2 && rx.recv_timeout(Duration::from_secs(2)).is_ok() {
        closed += 1;
    }
    if closed < 2 {
        kill_group();
        while closed < 2 && rx.recv_timeout(Duration::from_secs(1)).is_ok() {
            closed += 1;
        }
    }
    let take = |b: &std::sync::Arc<std::sync::Mutex<Vec<u8>>>| {
        String::from_utf8_lossy(&b.lock().unwrap_or_else(|e| e.into_inner())).into_owned()
    };
    let stdout = take(&out);
    let mut stderr = take(&err);
    if status.is_none() {
        stderr.push_str(&format!("\n{prog}: stopped after {}s", timeout.as_secs()));
    }
    Out {
        ok: status.is_some_and(|s| s.success()),
        stdout,
        stderr,
    }
}

pub fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// Open a regular file for reading. FIFOs, devices, sockets and dirs are refused before opening;
/// opened non-blocking and re-checked.
pub fn open_regular(path: &Path) -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    f.metadata().ok()?.is_file().then_some(f)
}

/// Container of a process from its cgroup (Docker, containerd, Kubernetes, Podman, LXC): short id
/// or LXC name. None for host processes or ones already gone.
pub fn container_of(pid: u32) -> Option<String> {
    container_in(&read_capped(
        Path::new(&format!("/proc/{pid}/cgroup")),
        64 << 10,
    )?)
}

pub fn container_in(cgroup: &str) -> Option<String> {
    for line in cgroup.lines() {
        let path = line.rsplit(':').next().unwrap_or("");
        for part in path.split('/').rev() {
            let id = part
                .strip_prefix("docker-")
                .or_else(|| part.strip_prefix("cri-containerd-"))
                .or_else(|| part.strip_prefix("crio-"))
                .or_else(|| part.strip_prefix("libpod-"))
                .map(|x| x.trim_end_matches(".scope"))
                .unwrap_or(part);
            if id.len() >= 32 && id.chars().all(|c| c.is_ascii_hexdigit()) {
                // a bare 64-hex part only counts under a container manager's dir
                let managed = ["docker", "kubepods", "containerd", "libpod", "crio", "lxc"]
                    .iter()
                    .any(|m| path.contains(m));
                if managed {
                    return Some(id[..12].to_string());
                }
            }
        }
        if let Some(name) = path
            .split("/lxc/")
            .nth(1)
            .or_else(|| path.split("/lxc.payload.").nth(1))
        {
            let name = name.split('/').next().unwrap_or("");
            if !name.is_empty() {
                return Some(name.chars().take(40).collect());
            }
        }
    }
    None
}

/// Reads of /proc/PID/{cmdline,environ} stuck right now.
static STUCK: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// /proc/PID/cmdline or environ, at most 64 KiB. These read the process's memory, which it can back
/// with a FUSE file that never answers: the read runs on its own thread and is given up after
/// 300 ms. After 8 stuck reads, none are tried (None) until one of them comes back.
pub fn read_proc_memory(pid: u32, file: &str) -> Option<Vec<u8>> {
    use std::sync::atomic::Ordering;
    if STUCK.load(Ordering::Relaxed) >= 8 {
        return None;
    }
    let path = format!("/proc/{pid}/{file}");
    let (tx, rx) = std::sync::mpsc::channel();
    STUCK.fetch_add(1, Ordering::Relaxed);
    std::thread::Builder::new()
        .name("proc-read".into())
        .spawn(move || {
            let r = std::fs::File::open(&path).ok().and_then(|f| {
                let mut b = Vec::new();
                f.take(64 << 10).read_to_end(&mut b).ok().map(|_| b)
            });
            STUCK.fetch_sub(1, Ordering::Relaxed);
            let _ = tx.send(r);
        })
        .ok()?;
    rx.recv_timeout(Duration::from_millis(300)).ok().flatten()
}

/// True while reads of process memory are being skipped because earlier ones never returned.
pub fn proc_reads_stuck() -> bool {
    STUCK.load(std::sync::atomic::Ordering::Relaxed) >= 8
}

/// At most `cap` bytes of a regular file (see `open_regular`).
pub fn read_capped(path: &Path, cap: u64) -> Option<String> {
    let f = open_regular(path)?;
    let mut b = Vec::new();
    f.take(cap).read_to_end(&mut b).ok()?;
    Some(String::from_utf8_lossy(&b).into_owned())
}

/// Last `bytes` of a regular file, starting at a line boundary.
pub fn read_tail(path: &Path, bytes: u64) -> Option<String> {
    use std::io::{Seek, SeekFrom};
    let mut f = open_regular(path)?;
    let len = f.metadata().ok()?.len();
    let from = len.saturating_sub(bytes);
    f.seek(SeekFrom::Start(from)).ok()?;
    let mut b = Vec::new();
    f.take(bytes).read_to_end(&mut b).ok()?;
    let t = String::from_utf8_lossy(&b).into_owned();
    Some(match (from > 0, t.find('\n')) {
        (true, Some(i)) => t[i + 1..].to_string(),
        _ => t,
    })
}

/// Read a text file. None if missing or unreadable.
pub fn read(path: &str) -> Option<String> {
    read_capped(Path::new(path), 16 * 1024 * 1024)
}

/// Read `rel` inside a user-owned `home` as root: no symlink below `home` is followed, FIFOs and
/// devices aren't opened, and only regular files owned by root or `owner` are read (max `cap`
/// bytes).
pub fn read_in_home(home: &Path, rel: &str, owner: u32, cap: u64) -> Option<String> {
    use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat, openat2};
    use std::os::unix::fs::MetadataExt;
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let base = openat(
        CWD,
        home,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let fd = match openat2(
        &base,
        rel,
        flags,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::BENEATH,
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOSYS) => {
            // kernels before 5.6: walk each component without following symlinks
            let mut dir = base;
            let parts: Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
            let (last, dirs) = parts.split_last()?;
            for d in dirs {
                if *d == ".." {
                    return None;
                }
                dir = openat(
                    &dir,
                    *d,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .ok()?;
            }
            openat(&dir, *last, flags | OFlags::NOFOLLOW, Mode::empty()).ok()?
        }
        Err(_) => return None,
    };
    let f = std::fs::File::from(fd);
    let m = f.metadata().ok()?;
    if !m.file_type().is_file() || (m.uid() != 0 && m.uid() != owner) {
        return None;
    }
    let mut b = Vec::new();
    f.take(cap).read_to_end(&mut b).ok()?;
    Some(String::from_utf8_lossy(&b).into_owned())
}

/// Files larger than this aren't hashed (sparse multi-TB files).
pub const HASH_CAP: u64 = 1 << 30;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// SHA-256 as lowercase hex (AWS-LC).
pub fn sha256_hex(b: &[u8]) -> String {
    hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b).as_ref())
}

/// SHA-256 of a regular file up to HASH_CAP bytes.
pub fn sha256_file(path: &Path) -> Option<String> {
    let mut f = open_regular(path)?;
    if f.metadata().ok()?.len() > HASH_CAP {
        return None;
    }
    let mut h = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut buf = vec![0u8; 64 * 1024];
    let mut seen = 0u64;
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        seen += n as u64;
        if seen > HASH_CAP {
            return None;
        }
        h.update(&buf[..n]);
    }
    Some(hex(h.finish().as_ref()))
}

pub fn lines(s: &str) -> BTreeSet<String> {
    s.lines()
        .map(str::trim_end)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect()
}

/// Accounts with a login shell: (name, uid, home, shell). Non-root accounts whose uid is 0 as glibc
/// parses it, regardless of shell. glibc uses strtoul: leading blanks, one sign, digits; "-N"
/// wraps, then truncated to 32 bits.
pub fn second_roots(passwd: &str) -> Vec<String> {
    passwd
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter(|l| l.split(':').nth(2).is_some_and(uid_field_is_root))
        .filter_map(|l| l.split(':').next().map(String::from))
        .filter(|n| n != "root")
        .collect()
}

fn uid_field_is_root(f: &str) -> bool {
    let t = f.trim_start();
    let (neg, digits) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let digits = digits.trim_end();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    // past 64 bits strtoul returns ULONG_MAX
    let Ok(n) = digits.parse::<u64>() else {
        return false;
    };
    let v = if neg { n.wrapping_neg() } else { n };
    v as u32 == 0
}

/// Every account with a home, any shell: (name, uid, home). nologin accounts can still use SSH keys
/// for tunnels.
pub fn all_accounts() -> Vec<(String, u32, String)> {
    let mut seen = BTreeSet::new();
    read("/etc/passwd")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() >= 7 && f[5].starts_with('/') && f[5] != "/").then(|| {
                (
                    f[0].to_string(),
                    f[2].trim().parse().unwrap_or(u32::MAX),
                    f[5].to_string(),
                )
            })
        })
        .filter(|(_, _, h)| seen.insert(h.clone()))
        .take(5000)
        .collect()
}

/// A key file in a home as comparable text: its content (read_in_home), or a marker line for
/// symlinks (with target), non-regular files or wrong owners, and for files over `cap` (with the
/// full hash).
pub fn home_file_state(home: &Path, rel: &str, owner: u32, cap: u64) -> Option<String> {
    let p = home.join(rel);
    let meta = std::fs::symlink_metadata(&p).ok()?;
    if meta.file_type().is_symlink() {
        let to = std::fs::read_link(&p)
            .map(|t| t.display().to_string())
            .unwrap_or_default();
        return Some(format!(
            "(a link, not followed by pahara; sshd may follow it) -> {}\n",
            line_safe_path(&to)
        ));
    }
    let Some(mut text) = read_in_home(home, rel, owner, cap) else {
        return Some("(not a regular file owned by its user or root: not read)\n".into());
    };
    if meta.len() > cap {
        text += &format!(
            "\n(larger than {cap} bytes: {} bytes, sha256 {}; only the start was read)\n",
            meta.len(),
            sha256_file(&p).unwrap_or_default()
        );
    }
    Some(text)
}

fn line_safe_path(s: &str) -> String {
    s.chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

pub fn login_users() -> Vec<(String, u32, String, String)> {
    read("/etc/passwd")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() >= 7).then(|| {
                (
                    f[0].to_string(),
                    f[2].parse().unwrap_or(u32::MAX),
                    f[5].to_string(),
                    f[6].to_string(),
                )
            })
        })
        .filter(|(_, _, _, sh)| {
            !(sh.ends_with("nologin") || sh.ends_with("false") || sh.ends_with("sync"))
        })
        .collect()
}

/// Send one message to the local syslog socket. Priority: authpriv (10) * 8 + severity.
pub fn syslog(tag: &str, severity: u8, msg: &str) {
    let clean: String = msg
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(2000)
        .collect();
    let line = format!("<{}>{tag}: {clean}", 10 * 8 + severity.min(7));
    if let Ok(s) = std::os::unix::net::UnixDatagram::unbound() {
        let _ = s.send_to(line.as_bytes(), "/dev/log");
    }
}

/// Hostname via uname(), which works in every sandbox (ProcSubset=pid and Landlock hide /proc/sys).
pub fn hostname() -> String {
    let n = rustix::system::uname();
    let name = n.nodename().to_string_lossy().trim().to_string();
    if name.is_empty() {
        "localhost".into()
    } else {
        name
    }
}

/// HTTP agent: HTTPS only (certificates checked), no redirects, no proxy from the environment, 15 s
/// total.
fn web() -> ureq::Agent {
    let cfg = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .https_only(true)
        .max_redirects(0)
        .proxy(None)
        .build();
    ureq::Agent::new_with_config(cfg)
}

/// One HTTPS GET (heartbeat pings).
pub fn ping(url: &str) -> Result<(), String> {
    web().get(url).call().map(|_| ()).map_err(|e| e.to_string())
}

/// POST `body`; Ok only on 2xx (the response body isn't read).
pub fn post(url: &str, headers: &[(&str, String)], body: &[u8]) -> Result<(), String> {
    let mut req = web().post(url);
    for (k, v) in headers {
        req = req.header(*k, v.as_str());
    }
    req.send(body).map(|_| ()).map_err(|e| e.to_string())
}

/// A UDP socket ("udp 192.0.2.5:38975 firefox") on a port from the range Linux hands out at random.
/// Browsers, video calls and device discovery open and close these all day.
pub fn random_udp(entry: &str) -> bool {
    let mut w = entry.split_whitespace();
    w.next() == Some("udp")
        && w.next()
            .and_then(|a| a.rsplit(':').next()?.parse::<u16>().ok())
            .is_some_and(|port| (32768..=60999).contains(&port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn containers_are_told_apart_from_the_host() {
        let id = "3f2a9c1be0d84e7a9b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a";
        for cg in [
            format!("0::/system.slice/docker-{id}.scope"),
            format!("0::/docker/{id}"),
            format!("0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-{id}.scope"),
            format!("0::/machine.slice/libpod-{id}.scope/container"),
        ] {
            assert_eq!(container_in(&cg).as_deref(), Some("3f2a9c1be0d8"), "{cg}");
        }
        assert_eq!(
            container_in("0::/lxc.payload.web1/init.scope").as_deref(),
            Some("web1")
        );
        for host in [
            "0::/system.slice/ssh.service",
            "0::/user.slice/user-1000.slice/session-3.scope",
            "0::/init.scope",
            "0::/system.slice/pahara-collector.service",
            "",
        ] {
            assert_eq!(container_in(host), None, "{host}");
        }
        assert_eq!(
            container_of(std::process::id()),
            container_in(&read_capped(Path::new("/proc/self/cgroup"), 4096).unwrap_or_default())
        );
    }

    #[test]
    fn runs_with_fixed_args_and_no_shell() {
        let o = run("echo", &["$(id)", ";", "ls"], secs(5));
        assert!(o.ok);
        assert_eq!(o.stdout.trim(), "$(id) ; ls");
    }

    #[test]
    fn missing_programs_and_timeouts_are_reported() {
        assert!(!run("no-such-program-here", &[], secs(1)).ok);
        let o = run("sleep", &["5"], Duration::from_millis(200));
        assert!(!o.ok && o.stderr.contains("stopped after"));
    }

    #[test]
    fn programs_cannot_make_run_wait_forever() {
        // a leftover helper holding the output open
        let t = Instant::now();
        let o = run("sh", &["-c", "sleep 300 & echo hi"], secs(20));
        assert!(o.ok && o.stdout.trim() == "hi", "{o:?}");
        assert!(t.elapsed() < Duration::from_secs(6), "{:?}", t.elapsed());
        // past the deadline the whole group is killed
        let t = Instant::now();
        let o = run("sh", &["-c", "sleep 300 & sleep 300"], secs(1));
        assert!(!o.ok && o.stderr.contains("stopped after 1s"));
        assert!(t.elapsed() < Duration::from_secs(6));
        // input the program never reads
        let t = Instant::now();
        let o = run_input("sh", &["-c", "sleep 300"], &"x".repeat(1 << 20), secs(1));
        assert!(!o.ok);
        assert!(t.elapsed() < Duration::from_secs(6));
        // normal I/O still works
        assert_eq!(run_input("cat", &[], "abc", secs(5)).stdout, "abc");
    }

    #[test]
    fn second_roots_are_found_however_written() {
        let p = "root:x:0:0::/root:/bin/bash\na:x:00:0::/:/bin/sh\nb:x: 0:0::/:/bin/sh\nc:x:+0:0::/:/bin/sh\nd:x:0:0::/:/tmp/nologin\ne:x:1000:1000::/home/e:/bin/bash\nf:x:10:0::/:/bin/sh\ng:x:-0:0::/:/bin/sh\nh:x:-4294967296:0::/:/bin/sh\ni:x:4294967296:0::/:/bin/sh\nj:x:-1:0::/:/bin/sh\nk:x:99999999999999999999:0::/:/bin/sh";
        assert_eq!(second_roots(p), ["a", "b", "c", "d", "g", "h", "i"]);
    }

    #[test]
    fn only_regular_files_are_read() {
        let d = std::env::temp_dir().join(format!("pahara-reg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let fifo = d.join("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        // a plain open() would block forever
        assert_eq!(read_capped(&fifo, 10), None);
        assert_eq!(sha256_file(&fifo), None);
        assert_eq!(read_capped(Path::new("/dev/null"), 10), None);
        assert_eq!(read_capped(&d, 10), None);
        let f = d.join("log");
        std::fs::write(&f, "one\ntwo\nthree\n").unwrap();
        assert_eq!(read_tail(&f, 8).as_deref(), Some("three\n"));
        assert_eq!(read_tail(&f, 100).as_deref(), Some("one\ntwo\nthree\n"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn home_files_are_read_safely() {
        use std::os::unix::fs::symlink;
        let me = crate::fsutil::euid().unwrap();
        let h = std::env::temp_dir().join(format!("pahara-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&h);
        std::fs::create_dir_all(h.join(".ssh")).unwrap();
        std::fs::write(h.join(".ssh/authorized_keys"), b"ssh-ed25519 AAAA me").unwrap();
        assert_eq!(
            read_in_home(&h, ".ssh/authorized_keys", me, 1024).as_deref(),
            Some("ssh-ed25519 AAAA me")
        );
        // symlink to another file: refused
        symlink("/etc/hostname", h.join(".ssh/authorized_keys2")).unwrap();
        assert!(read_in_home(&h, ".ssh/authorized_keys2", me, 1024).is_none());
        // symlinked dir: refused
        std::fs::create_dir_all(h.join("real")).unwrap();
        std::fs::write(h.join("real/authorized_keys"), b"x").unwrap();
        std::fs::remove_dir_all(h.join(".ssh")).unwrap();
        symlink(h.join("real"), h.join(".ssh")).unwrap();
        assert!(read_in_home(&h, ".ssh/authorized_keys", me, 1024).is_none());
        // a FIFO never blocks
        std::fs::remove_file(h.join(".ssh")).unwrap();
        std::fs::create_dir_all(h.join(".ssh")).unwrap();
        assert!(
            run(
                "mkfifo",
                &[&h.join(".ssh/authorized_keys").display().to_string()],
                secs(5)
            )
            .ok
        );
        let t = std::time::Instant::now();
        assert!(read_in_home(&h, ".ssh/authorized_keys", me, 1024).is_none());
        assert!(t.elapsed() < Duration::from_secs(2));
        // owned by someone else (not root, not the owner): refused
        assert!(
            read_in_home(Path::new("/etc"), "hostname", 4242, 1024).is_some(),
            "root-owned is fine"
        );
        std::fs::remove_dir_all(&h).unwrap();
    }

    #[test]
    fn random_udp_is_udp_on_a_high_port() {
        assert!(random_udp("udp 192.0.2.5:38975"));
        assert!(random_udp("udp [fd00::1]:60999 chrome"));
        assert!(!random_udp("udp 0.0.0.0:32767 app"));
        assert!(!random_udp("udp 0.0.0.0:61000 app"));
        assert!(!random_udp("udp 224.0.0.251:5353 chrome"));
        assert!(!random_udp("tcp 0.0.0.0:38975 nc"));
        assert!(!random_udp("(and 3 more listening sockets not listed)"));
    }

    #[test]
    fn hashes() {
        let p = std::env::temp_dir().join(format!("pahara-hash-{}", std::process::id()));
        std::fs::write(&p, b"abc").unwrap();
        assert_eq!(
            sha256_file(&p).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        std::fs::remove_file(p).unwrap();
    }
}
