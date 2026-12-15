//! Docker exposure, certificates, backups, and the outside port scan.

use std::collections::BTreeSet;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use super::{Ctx, Report};
use crate::sys::{self, has, run, secs};

pub(super) fn docker(ctx: &Ctx, r: &mut Report) {
    if !has("docker") || !run("docker", &["info"], secs(30)).ok {
        return;
    }
    // only dockerd counts; anyone can `nc -l 2375`
    let ss = run("ss", &["-tlnpH"], secs(20)).stdout;
    for l in ss.lines() {
        let w: Vec<&str> = l.split_whitespace().collect();
        let (Some(addr), prog) = (w.get(3), w.get(5).copied().unwrap_or("")) else {
            continue;
        };
        if !(addr.ends_with(":2375") || addr.ends_with(":2376")) {
            continue;
        }
        let local = addr.starts_with("127.") || addr.starts_with("[::1]");
        if !prog.contains("\"dockerd\"") {
            r.warn(format!(
                "something other than dockerd listens on Docker's API port: {addr} {prog}"
            ));
        } else if addr.ends_with(":2375") && !local {
            r.review(
                "Docker API open without TLS on port 2375: anyone who reaches it owns the machine",
            );
        } else {
            r.warn(format!("Docker API listens on a TCP port ({addr})"));
        }
    }
    let ps = run(
        "docker",
        &["ps", "--format", "{{.Names}}\t{{.Ports}}"],
        secs(30),
    )
    .stdout;
    let public = public_container_ports(&ps);
    let public = ctx.lists.put("docker-public", &public);
    ctx.lists.seed("docker-public");
    for p in ctx.lists.added("docker-public", &public) {
        r.warn(format!(
            "container port open to the internet (Docker goes around ufw): {p}"
        ));
    }
    if !public.is_empty() {
        r.fix("Docker ports: publish them on 127.0.0.1 only (\"127.0.0.1:8080:80\") and put a proxy in front; ufw does not filter Docker ports");
    }
    let ids = run("docker", &["ps", "-q"], secs(30)).stdout;
    let ids: Vec<&str> = ids.split_whitespace().collect();
    if !ids.is_empty() {
        let mut args = vec!["inspect", "-f", "{{.Config.User}}"];
        args.extend(&ids);
        let users = run("docker", &args, secs(60)).stdout;
        let root = users
            .lines()
            .filter(|u| u.trim().is_empty() || u.trim() == "root" || u.trim() == "0")
            .count();
        if root > 0 {
            r.info(format!("{root} of {} running containers run as root inside (set USER in their images where you can)", ids.len()));
        }
    }
}

/// "name 0.0.0.0:8080->80/tcp" for ports published on all addresses.
pub(super) fn public_container_ports(ps: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in ps.lines() {
        let Some((name, ports)) = line.split_once('\t') else {
            continue;
        };
        for p in ports.split(", ").map(str::trim) {
            if p.starts_with("0.0.0.0:") || p.starts_with(":::") || p.starts_with("[::]:") {
                out.insert(format!("{name} {p}"));
            }
        }
    }
    out
}

/// Expand `*` in path components: "/etc/letsencrypt/live/*/cert.pem".
pub(super) fn glob(pattern: &str) -> Vec<PathBuf> {
    let mut paths = vec![PathBuf::from("/")];
    for part in pattern.trim_start_matches('/').split('/') {
        let mut next = vec![];
        for base in &paths {
            if part.contains('*') {
                let (pre, post) = part.split_once('*').unwrap_or((part, ""));
                for e in std::fs::read_dir(base).into_iter().flatten().flatten() {
                    let n = e.file_name().to_string_lossy().into_owned();
                    if n.starts_with(pre) && n.ends_with(post) && n.len() >= pre.len() + post.len()
                    {
                        next.push(e.path());
                    }
                }
            } else {
                let p = base.join(part);
                if p.exists() {
                    next.push(p);
                }
            }
        }
        paths = next;
    }
    paths.sort();
    paths
}

/// One DER element: (tag, contents, rest). Definite lengths up to 4 bytes.
fn der(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let first = *b.get(1)?;
    let (len, head) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let len = b
            .get(2..2 + n)?
            .iter()
            .fold(0usize, |a, x| (a << 8) | usize::from(*x));
        (len, 2 + n)
    };
    let end = head.checked_add(len)?;
    Some((tag, b.get(head..end)?, b.get(end..)?))
}

fn base64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace()) {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// notAfter of the first certificate in PEM text. Parsed in safe Rust so no external parser runs as
/// root on files containers or web servers control.
pub(super) fn not_after(pem: &str) -> Option<jiff::Timestamp> {
    let body: String = pem
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN CERTIFICATE-----"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END CERTIFICATE-----"))
        .collect();
    let bytes = base64(&body)?;
    let (0x30, cert, _) = der(&bytes)? else {
        return None;
    };
    let (0x30, tbs, _) = der(cert)? else {
        return None;
    };
    let mut rest = tbs;
    if rest.first() == Some(&0xa0) {
        rest = der(rest)?.2; // version
    }
    for _ in 0..3 {
        rest = der(rest)?.2; // serial number, signature algorithm, issuer
    }
    let (0x30, validity, _) = der(rest)? else {
        return None;
    };
    let (tag, t, _) = der(der(validity)?.2)?;
    let t = std::str::from_utf8(t).ok()?.strip_suffix('Z')?;
    let full = match (tag, t.len()) {
        (0x17, 12) => {
            let yy: u32 = t[..2].parse().ok()?;
            format!("{}{t}", if yy < 50 { "20" } else { "19" })
        }
        (0x18, 14) => t.to_string(),
        _ => return None,
    };
    let dt = jiff::civil::DateTime::strptime("%Y%m%d%H%M%S", &full).ok()?;
    Some(dt.to_zoned(jiff::tz::TimeZone::UTC).ok()?.timestamp())
}

fn days_until(t: jiff::Timestamp, now: jiff::Timestamp) -> i64 {
    (t.as_second() - now.as_second()).div_euclid(86_400)
}

/// Certificate file text: regular files only, and never through a symlink under docker volumes.
fn cert_text(p: &Path) -> Option<String> {
    if p.starts_with("/var/lib/docker") && !std::fs::symlink_metadata(p).ok()?.is_file() {
        return None;
    }
    sys::read_capped(p, 256 << 10)
}

pub(super) fn certificates(ctx: &Ctx, r: &mut Report) {
    let mut files: BTreeSet<PathBuf> = BTreeSet::new();
    for pat in [
        "/etc/letsencrypt/live/*/cert.pem",
        "/var/lib/caddy/.local/share/caddy/certificates/*/*/*.crt",
        "/var/lib/docker/volumes/*/_data/caddy/certificates/*/*/*.crt",
        "/var/lib/docker/volumes/*/_data/certificates/*/*/*.crt",
    ] {
        files.extend(glob(pat));
    }
    for conf in glob("/etc/nginx/*.conf")
        .into_iter()
        .chain(glob("/etc/nginx/*/*"))
    {
        for l in sys::read_capped(&conf, 1 << 20).unwrap_or_default().lines() {
            if let Some(p) = l.trim().strip_prefix("ssl_certificate ") {
                files.insert(PathBuf::from(p.trim().trim_end_matches(';')));
            }
        }
    }
    files.extend(ctx.cfg.certs.files.iter().map(PathBuf::from));
    let warn_days = i64::from(ctx.cfg.certs.warn_days);
    let now = jiff::Timestamp::now();
    let mut flagged = false;
    let mut judge = |r: &mut Report, what: String, end: Option<jiff::Timestamp>| match end
        .map(|t| days_until(t, now))
    {
        Some(d) if d < 0 => {
            r.warn(format!("certificate EXPIRED {} days ago: {what}", -d));
            flagged = true;
        }
        Some(d) if d <= warn_days => {
            r.warn(format!("certificate expires in {d} days: {what}"));
            flagged = true;
        }
        Some(_) => {}
        None => r.warn(format!("could not read the certificate of {what}")),
    };
    let mut checked = 0;
    for f in &files {
        if let Some(text) = cert_text(f) {
            checked += 1;
            judge(r, f.display().to_string(), not_after(&text));
        }
    }
    for h in &ctx.cfg.certs.hosts {
        let hp = if h.contains(':') {
            h.clone()
        } else {
            format!("{h}:443")
        };
        let host = hp.rsplit_once(':').map_or(hp.as_str(), |x| x.0).to_string();
        if !has("openssl") {
            r.warn(format!(
                "site {hp}: openssl is not installed, so it was not checked"
            ));
            continue;
        }
        // openssl talks to the site as nobody, so the reply isn't parsed as root
        let s = sys::run_as_nobody(
            "openssl",
            &["s_client", "-connect", &hp, "-servername", &host],
            secs(20),
        )
        .stdout;
        judge(r, format!("site {hp}"), not_after(&s));
        checked += 1;
    }
    if flagged {
        r.fix("Certificates: renew (sudo certbot renew; Caddy renews itself, so check its logs if it didn't); add sites to watch in certs.hosts");
    }
    if checked > 0 {
        r.info(format!("certificates checked: {checked}"));
    }
}

pub(super) fn backups(ctx: &Ctx, r: &mut Report) {
    let b = &ctx.cfg.backups;
    if b.paths.is_empty() && b.check_command.is_empty() {
        r.info(
            "no backups set up to check (backups.paths / backups.check_command in the settings)",
        );
        return;
    }
    let sizes_path = ctx.state.join("backup-sizes");
    let mut sizes: Vec<(u64, String)> = sys::read_capped(&sizes_path, 1 << 20)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            l.split_once(' ')
                .and_then(|(s, p)| Some((s.parse().ok()?, p.to_string())))
        })
        .collect();
    for p in &b.paths {
        let Some((mtime, size)) = newest_file(Path::new(p)) else {
            r.warn(format!("no backup files in {p}"));
            r.fix(format!(
                "Backups: check that the backup job runs and writes to {p}"
            ));
            continue;
        };
        let hours = SystemTime::now()
            .duration_since(mtime)
            .unwrap_or_default()
            .as_secs()
            / 3600;
        if hours > u64::from(b.max_age_hours) {
            r.warn(format!("newest backup in {p} is {hours} hours old"));
            r.fix("Backups: the backup job has stopped; look at its log / timer");
        }
        if let Some((prev, _)) = sizes.iter().find(|(_, q)| q == p)
            && *prev > 0
            && size * 100 / prev < 50
        {
            r.warn(format!("newest backup in {p} is less than half the size of the last one ({size} vs {prev} bytes)"));
        }
        sizes.retain(|(_, q)| q != p);
        sizes.push((size, p.clone()));
    }
    let text: String = sizes.iter().map(|(s, p)| format!("{s} {p}\n")).collect();
    let _ = crate::fsutil::write_atomic(&sizes_path, text.as_bytes(), 0o600);
    if let Some((prog, args)) = b.check_command.split_first() {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let o = run(prog, &args, secs(3600));
        if !o.ok {
            let tail: Vec<&str> = o
                .stderr
                .lines()
                .chain(o.stdout.lines())
                .rev()
                .take(3)
                .collect();
            r.warn(format!(
                "backup check failed: {}",
                tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
            ));
            r.fix(format!(
                "Backups: run the check by hand ({}) and repair the repository",
                b.check_command.join(" ")
            ));
        }
    }
}

/// Newest file below `root` (symlinks not followed), at most 500,000 entries.
fn newest_file(root: &Path) -> Option<(SystemTime, u64)> {
    let mut best: Option<(SystemTime, u64)> = None;
    let mut stack = vec![root.to_path_buf()];
    let mut budget = 500_000u32;
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            budget = budget.saturating_sub(1);
            if budget == 0 {
                return best;
            }
            let Ok(m) = e.metadata() else { continue };
            if m.is_dir() {
                stack.push(e.path());
            } else if let Ok(t) = m.modified()
                && best.is_none_or(|(bt, _)| t > bt)
            {
                best = Some((t, m.len()));
            }
        }
    }
    best
}

const COMMON_PORTS: [u16; 58] = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 631, 993, 995, 1080,
    1433, 1521, 2049, 2375, 2376, 3000, 3001, 3306, 3389, 4444, 5000, 5432, 5555, 5601, 5900, 6379,
    6443, 7000, 7777, 8000, 8008, 8080, 8081, 8085, 8443, 8888, 9000, 9001, 9090, 9200, 9300,
    10250, 11211, 27017, 31337, 50000, 1337, 4443,
];

pub(super) fn outside_scan(ctx: &Ctx, r: &mut Report) {
    let ports: Vec<u16> = if ctx.cfg.scan.outside_ports.is_empty() {
        COMMON_PORTS.to_vec()
    } else {
        ctx.cfg.scan.outside_ports.clone()
    };
    for target in &ctx.cfg.scan.outside_targets {
        let Some(open) = reachable(target, &ports) else {
            r.warn(format!(
                "outside check: '{target}' could not be resolved, so it was not checked"
            ));
            continue;
        };
        // nothing answering looks like a ban or a dead host: report it and keep the previous state
        if open.is_empty() {
            r.warn(format!("outside check: nothing on {target} answered; it may be down or may have banned this machine (put this machine's address in its autoban.never), so it was not really checked"));
            continue;
        }
        let name = format!(
            "outside-{}",
            target
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                    c
                } else {
                    '_'
                })
                .collect::<String>()
        );
        let set: BTreeSet<String> = open.iter().map(u16::to_string).collect();
        let set = ctx.lists.put(&name, &set);
        ctx.lists.seed(&name);
        for p in ctx.lists.added(&name, &set) {
            r.warn(format!("port {p} on {target} is now reachable from outside (it wasn't at the baseline): check that machine; its own report can't be trusted if it doesn't show this port"));
        }
        let list: Vec<String> = open.iter().map(u16::to_string).collect();
        r.info(format!(
            "reachable from here on {target}: {}",
            if list.is_empty() {
                "nothing".into()
            } else {
                list.join(" ")
            }
        ));
    }
}

/// Open ports on `target`; None if it doesn't resolve.
fn reachable(target: &str, ports: &[u16]) -> Option<Vec<u16>> {
    let addr = (target, 0u16).to_socket_addrs().ok()?.next()?;
    let mut open = Vec::new();
    for chunk in ports.chunks(32) {
        let handles: Vec<_> = chunk
            .iter()
            .map(|&p| {
                let mut a = addr;
                a.set_port(p);
                std::thread::spawn(move || {
                    TcpStream::connect_timeout(&a, Duration::from_secs(2))
                        .is_ok()
                        .then_some(p)
                })
            })
            .collect();
        open.extend(handles.into_iter().filter_map(|h| h.join().ok().flatten()));
    }
    open.sort_unstable();
    Some(open)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERT_2027: &str = "-----BEGIN CERTIFICATE-----\nMIIBbTCCAROgAwIBAgIUdC7gvPYFbRGaiwZAQAAK1a5ttPMwCgYIKoZIzj0EAwIw\nDDEKMAgGA1UEAwwBdDAeFw0yNjEyMTUwNjQ2MDRaFw0yNzAxMTQwNjQ2MDRaMAwx\nCjAIBgNVBAMMAXQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARjVi5niSYP+w0n\nTL9RBVueLyJDZ7dSypBZclHmCQ5txO16WEuRXNG/RksqdYMofedZ9HjVyYPvOELq\nXg0Gf9ulo1MwUTAdBgNVHQ4EFgQUvDYDt0Dhi5AdxaPpHlm9DS5xLWEwHwYDVR0j\nBBgwFoAUvDYDt0Dhi5AdxaPpHlm9DS5xLWEwDwYDVR0TAQH/BAUwAwEB/zAKBggq\nhkjOPQQDAgNIADBFAiEAx+zAmpY4vJRbLdUjLjA6cOpKW2iN1GB8G3wBDH23LgIC\nIHRlR7gVYI01x529NLvwBh1BKKtiyD17dW6wBBdr0PuM\n-----END CERTIFICATE-----";
    const CERT_2054: &str = "-----BEGIN CERTIFICATE-----\nMIIBcDCCARWgAwIBAgIUf9cBlH/+zY7+wgR5tCnbb71D+bwwCgYIKoZIzj0EAwIw\nDDEKMAgGA1UEAwwBdDAgFw0yNjEyMTUwNjQ2MDVaGA8yMDU0MDUwMjA2NDYwNVow\nDDEKMAgGA1UEAwwBdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABCw0w9e5GEk2\nwfMCpNyajg29Ca2RPQLgT5u0k5HIytHFcrEHjZPB/D6Q/iJ0cNzpLDE5CmaRMYso\nGEKpD/6FRAGjUzBRMB0GA1UdDgQWBBTnZ4IOXxjtt+ZeTWw6B3mrXDVNVjAfBgNV\nHSMEGDAWgBTnZ4IOXxjtt+ZeTWw6B3mrXDVNVjAPBgNVHRMBAf8EBTADAQH/MAoG\nCCqGSM49BAMCA0kAMEYCIQCZHL+2NMYT5p4y6vD+VanC8f0HSghr6YHzLeW41kI3\nLgIhALgi5pq/L6CKOhhxLFuQJaeStl3aa9aWW1s+MMkjKk9H\n-----END CERTIFICATE-----";

    #[test]
    fn certificate_dates_are_read_without_openssl() {
        // openssl x509 -enddate: Jan 14 06:46:04 2027 GMT (UTCTime), May 2 06:46:05 2054 GMT
        // (GeneralizedTime)
        assert_eq!(
            not_after(CERT_2027).map(|t| t.to_string()),
            Some("2027-01-14T06:46:04Z".into())
        );
        assert_eq!(
            not_after(CERT_2054).map(|t| t.to_string()),
            Some("2054-05-02T06:46:05Z".into())
        );
        // s_client output: text around the certificate
        assert!(not_after(&format!("CONNECTED\nsubject=x\n{CERT_2027}\n---\n")).is_some());
        let now: jiff::Timestamp = "2027-01-04T06:46:04Z".parse().unwrap();
        assert_eq!(days_until(not_after(CERT_2027).unwrap(), now), 10);
        for bad in [
            "",
            "garbage",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
            "-----BEGIN CERTIFICATE-----\nMIIBAAAA\n-----END CERTIFICATE-----",
        ] {
            assert_eq!(not_after(bad), None, "{bad}");
        }
        // every truncation of a real certificate fails cleanly
        let body: String = CERT_2027
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let der = base64(&body).unwrap();
        for n in 0..der.len() {
            let _ = der_walk(&der[..n]);
        }
    }

    fn der_walk(b: &[u8]) -> Option<()> {
        let (_, c, _) = der(b)?;
        der(c).map(|_| ())
    }

    #[test]
    fn public_docker_ports() {
        let ps =
            "web\t0.0.0.0:8080->80/tcp, :::8080->80/tcp\ndb\t127.0.0.1:5432->5432/tcp\nworker\t";
        let p = public_container_ports(ps);
        assert_eq!(p.len(), 2);
        assert!(p.iter().all(|x| x.starts_with("web ")));
    }

    #[test]
    fn globbing() {
        let found = glob("/proc/self/*tatus");
        assert!(found.iter().any(|p| p.ends_with("status")));
        assert!(glob("/no/such/*/thing").is_empty());
    }

    #[test]
    fn scanning_localhost_finds_an_open_port() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        assert_eq!(reachable("127.0.0.1", &[port]), Some(vec![port]));
    }
}
