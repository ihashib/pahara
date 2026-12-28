//! Break-in signs: snapshots of keys, accounts, setuid files, system files, sudoers, startup files,
//! ports, Tailscale and containers compared with the baseline, plus SSH, sudo, firewall and process
//! checks.

use std::collections::BTreeSet;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use super::{Ctx, Report};
use crate::sys::{self, has, run, secs};

pub(super) fn snapshot_and_compare(ctx: &Ctx, r: &mut Report) {
    let l = &ctx.lists;

    // --- SSH keys and accounts
    let keys = l.put("keys", &authorized_keys());
    let privileged = privileged_homes();
    for k in l.added("keys", &keys) {
        // a key on root or an admin account needs root to add, so it's a review item; a user adding
        // their own key is normal (and must not trigger a response)
        if privileged
            .iter()
            .any(|h| k.starts_with(&format!("{h}/.ssh/")))
        {
            r.review(format!(
                "new SSH key on an admin account: {}",
                short_key(&k)
            ));
        } else {
            r.warn(format!(
                "new SSH key on an ordinary account: {}",
                short_key(&k)
            ));
        }
    }
    for k in l.gone("keys", &keys) {
        r.warn(format!("SSH key removed: {}", short_key(&k)));
    }
    let users: BTreeSet<String> = sys::login_users()
        .into_iter()
        .map(|(n, uid, _, sh)| format!("{n} {uid} {sh}"))
        .collect();
    let users = l.put("users", &users);
    for n in sys::second_roots(&sys::read("/etc/passwd").unwrap_or_default()) {
        r.crit(format!("uid 0 account: {n}"));
    }
    for u in l.added("users", &users) {
        r.review(format!("new login user: {u}"));
    }
    // glibc reads the whole file: anything non-blank anywhere counts
    let preload_len = std::fs::metadata("/etc/ld.so.preload")
        .map(|m| m.len())
        .unwrap_or(0);
    if let Some(p) =
        sys::read("/etc/ld.so.preload").filter(|p| !p.trim().is_empty() || preload_len > 16 << 20)
    {
        r.crit(format!(
            "/etc/ld.so.preload is set (rootkit sign, {preload_len} bytes): {}",
            super::line_safe(p.trim().chars().take(200).collect::<String>().as_str())
        ));
    }

    // --- setuid files, changed system files, sudoers, startup files
    let (found, complete) = setuid_files();
    if !complete {
        r.warn("the setuid search stopped after 5 million entries: some folders were not searched");
    }
    for p in found.keys().filter(|p| p.chars().any(char::is_control)) {
        r.review(format!(
            "setuid file with control characters in its name (a way to hide in listings): {}",
            super::line_safe(p)
        ));
    }
    let suid = l.put("suid", &found.keys().cloned().collect());
    let attrs = l.put(
        "suid-attrs",
        &found.iter().map(|(p, a)| format!("{p}\t{a}")).collect(),
    );
    l.seed("suid-attrs");
    let new_paths: BTreeSet<String> = l.added("suid", &suid).into_iter().collect();
    for f in &new_paths {
        use std::os::unix::fs::MetadataExt;
        let Ok(m) = std::fs::symlink_metadata(f) else {
            continue;
        };
        let root_power = (m.mode() & 0o4000 != 0 && m.uid() == 0)
            || (m.mode() & 0o2000 != 0 && privileged_gid(m.gid()));
        if !root_power {
            r.warn(format!(
                "new setuid/setgid file of an ordinary user (gives no extra rights): {f}"
            ));
        } else if !owned_by_package(f) {
            r.review(format!("new setuid-root file that no package owns: {f}"));
        } else if setuid_added_later(f) {
            r.review(format!(
                "setuid-root bit set on a package's file after the package installed it (chmod u+s is a classic backdoor): {f}"
            ));
        } else {
            r.warn(format!("new setuid-root file from a package: {f}"));
        }
    }
    // known setuid file whose mode, owner or content changed (binary replaced in place)
    for e in l.added("suid-attrs", &attrs) {
        let Some((p, a)) = e.split_once('\t') else {
            continue;
        };
        if new_paths.contains(p) {
            continue;
        }
        let mut w = a.split(' ');
        let (mode, uid, gid) = (
            u32::from_str_radix(w.next().unwrap_or("0"), 8).unwrap_or(0),
            w.next()
                .and_then(|x| x.parse::<u32>().ok())
                .unwrap_or(u32::MAX),
            w.next()
                .and_then(|x| x.parse::<u32>().ok())
                .unwrap_or(u32::MAX),
        );
        if (mode & 0o4000 != 0 && uid == 0) || (mode & 0o2000 != 0 && privileged_gid(gid)) {
            if package_changes_file(p) {
                r.review(format!(
                    "setuid-root file changed and no longer matches its package: {p} ({a})"
                ));
            } else {
                r.warn(format!(
                    "setuid-root file changed (a package update?): {p} ({a})"
                ));
            }
        }
    }
    let changed = l.put("pkgverify", &package_changes());
    for f in l.added("pkgverify", &changed) {
        r.crit(format!("system file differs from its package: {f}"));
    }
    let sudoers = l.put("sudoers", &hashes(&["/etc/sudoers"], &["/etc/sudoers.d"]));
    for s in l.added("sudoers", &sudoers) {
        r.review(format!(
            "sudoers changed: {}",
            s.split_once(' ').map_or(s.as_str(), |x| x.1)
        ));
    }
    let persist = l.put(
        "persist",
        &hashes(
            &["/etc/crontab", "/etc/rc.local"],
            &[
                "/etc/cron.d",
                "/var/spool/cron",
                "/etc/systemd/system",
                "/etc/cron.hourly",
                "/etc/cron.daily",
                "/etc/cron.weekly",
            ],
        ),
    );
    for s in l.added("persist", &persist) {
        r.warn(format!(
            "startup/cron file new or changed: {}",
            s.split_once(' ').map_or(s.as_str(), |x| x.1)
        ));
    }

    // --- ports, Tailscale, containers
    let (mut public, mut tailnet_ports) = listening();
    if ctx.cfg.workstation() {
        public.retain(|p| !sys::random_udp(p));
        tailnet_ports.retain(|p| !sys::random_udp(p));
    }
    let public = l.put("ports", &public);
    for p in l.added("ports", &public) {
        r.warn(format!("new public port: {p}"));
    }
    let tsp = l.put("tsports", &tailnet_ports);
    l.seed("tsports");
    for p in l.added("tsports", &tsp) {
        r.warn(format!("new port on the Tailscale network: {p}"));
    }
    if has("tailscale") {
        let devices = l.put("tailnet", &tailnet_devices());
        l.seed("tailnet");
        for d in l.added("tailnet", &devices) {
            r.warn(format!(
                "new device on the Tailscale network: {}",
                d.split_once(' ').map_or(d.as_str(), |x| x.1)
            ));
        }
        let serve = run("tailscale", &["serve", "status", "--json"], secs(20)).stdout;
        let serve_v: serde_json::Value = serde_json::from_str(&serve).unwrap_or_default();
        let canon: BTreeSet<String> = [serde_json::to_string(&serve_v).unwrap_or_default()].into();
        let canon = l.put("tsserve", &canon);
        l.seed("tsserve");
        if !l.added("tsserve", &canon).is_empty() {
            r.warn("Tailscale serve/funnel settings changed (tailscale serve status)");
        }
        if serve_v
            .get("AllowFunnel")
            .and_then(|f| f.as_object())
            .is_some_and(|f| !f.is_empty())
        {
            r.warn(
                "Tailscale Funnel is on: something on this machine is open to the whole internet",
            );
        }
        if !run(
            "systemctl",
            &["is-active", "--quiet", "tailscaled"],
            secs(10),
        )
        .ok
        {
            r.warn("Tailscale is not running");
        }
    }
    if has("docker") {
        let ps = run(
            "docker",
            &["ps", "--format", "{{.Names}} {{.Image}}"],
            secs(30),
        );
        if ps.ok {
            let images: BTreeSet<String> = ps
                .stdout
                .lines()
                .filter_map(|l| l.split_whitespace().nth(1))
                .map(String::from)
                .collect();
            let images = l.put("images", &images);
            l.seed("images");
            for i in l.added("images", &images) {
                r.warn(format!("container from an image not seen before: {i}"));
            }
            let risky = l.put("risky-containers", &risky_containers());
            for c in l.added("risky-containers", &risky) {
                r.review(format!("container with host access: {c}"));
            }
        }
    }

    // --- running processes (not baselined)
    for (pid, uid, exe, comm) in processes() {
        if [
            "/tmp/",
            "/var/tmp/",
            "/dev/shm/",
            "/run/shm/",
            "/run/lock/",
            "/run/user/",
        ]
        .iter()
        .any(|d| exe.starts_with(d))
        {
            if uid == 0 {
                r.review(format!(
                    "program running as root from a temp folder: pid {pid} {exe}"
                ));
            } else {
                r.warn(format!(
                    "program running from a temp folder: pid {pid} {exe} (uid {uid})"
                ));
            }
        }

        const MINERS: [&str; 10] = [
            "xmrig",
            "kinsing",
            "kdevtmpfsi",
            "kthreaddi",
            "minerd",
            "cpuminer",
            "xmr-stak",
            "nbminer",
            "lolminer",
            "watchbog",
        ];
        // critical only with root-level proof: the exe itself (from /proc/PID/exe) has a miner's
        // name AND real uid is 0. A name alone is a warning (ln -s /usr/bin/su ~/xmrig gives a
        // process named xmrig with euid 0).
        let file = exe
            .trim_end_matches(" (deleted)")
            .rsplit('/')
            .next()
            .unwrap_or("");
        let exe_is_miner = MINERS.iter().any(|m| file.starts_with(m));
        if exe_is_miner && uid == 0 {
            r.crit(format!("miner running as root: pid {pid} {exe}"));
        } else if exe_is_miner || MINERS.iter().any(|m| comm.starts_with(m)) {
            r.warn(format!(
                "miner-named program: pid {pid} name {} file {} (real uid {uid})",
                super::line_safe(&comm),
                super::line_safe(&exe)
            ));
        }
    }

    // --- SSH settings vs baseline
    if has("sshd") {
        let now = run("sshd", &["-T"], secs(10));
        if now.ok {
            let now_set = l.put("sshd", &sys::lines(&now.stdout));
            l.seed("sshd");
            let was = l.base("sshd").unwrap_or(now_set.clone());
            let get = |s: &BTreeSet<String>, k: &str| {
                s.iter()
                    .find_map(|l| l.strip_prefix(&format!("{k} ")).map(String::from))
                    .unwrap_or_default()
            };
            if get(&was, "passwordauthentication") == "no"
                && get(&now_set, "passwordauthentication") == "yes"
            {
                r.review("SSH accepts passwords again");
            }
            if ["no", "prohibit-password", "without-password"]
                .contains(&get(&was, "permitrootlogin").as_str())
                && get(&now_set, "permitrootlogin") == "yes"
            {
                r.review("SSH allows root login with a password again");
            }
            // settings that control who gets in and how: any change is root's doing
            const DOORS: [&str; 17] = [
                "authorizedkeysfile",
                "authorizedkeyscommand",
                "authorizedkeyscommanduser",
                "authorizedprincipalsfile",
                "authorizedprincipalscommand",
                "trustedusercakeys",
                "revokedkeys",
                "permitemptypasswords",
                "kbdinteractiveauthentication",
                "hostbasedauthentication",
                "pubkeyauthentication",
                "allowusers",
                "allowgroups",
                "denyusers",
                "forcecommand",
                "port",
                "listenaddress",
            ];
            for k in DOORS {
                let (a, b) = (get(&was, k), get(&now_set, k));
                if a != b {
                    r.review(format!("SSH setting {k} changed: '{a}' -> '{b}'"));
                }
            }
        }
    }
    use crate::watch::detect::{self, Find};
    let since = since_last_run(ctx);
    let log: Vec<Find> = journal(&["sshd", "sshd-session"], &since)
        .iter()
        .flat_map(detect::journal_checked)
        .collect();
    let mut fails = 0u32;
    let mut forged = 0u32;
    let known_ips_path = ctx.state.join("ssh-ips");
    let mut known = sys::read_capped(&known_ips_path, 1 << 20)
        .map(|t| sys::lines(&t))
        .unwrap_or_default();
    let first = known.is_empty();
    // key first, then a code: not a password login
    let keyed: BTreeSet<(String, u16)> = log
        .iter()
        .filter_map(|f| match f {
            Find::Partial { ip, port, .. } => Some((ip.clone(), *port)),
            _ => None,
        })
        .collect();
    for f in &log {
        match f {
            Find::SshFail { .. } => fails += 1,
            Find::Alert { text, .. } if text.starts_with("FORGED LOG LINE") => forged += 1,
            Find::Login {
                user,
                ip,
                port,
                method,
                ..
            } => {
                if method == "password"
                    || (method.starts_with("keyboard-interactive")
                        && !keyed.contains(&(ip.clone(), *port)))
                {
                    r.review(format!("SSH password login: {user} from {ip}"));
                }
                if known.insert(ip.clone()) && !first {
                    r.warn(format!("SSH login by {user} from a new address {ip}"));
                }
            }
            _ => {}
        }
    }
    if forged > 0 {
        r.warn(format!(
            "{forged} log lines since the last audit claimed to be from sshd but came from another program (forged): \
             sudo journalctl -t sshd -t sshd-session --since {since} -o verbose"
        ));
    }
    if fails > ctx.cfg.thresholds.ssh_fail_warn {
        r.warn(format!("{fails} failed SSH attempts since the last audit"));
    } else {
        r.info(format!("{fails} failed SSH attempts since the last audit"));
    }
    if ctx.mode != super::Mode::DryRun {
        let _ = crate::fsutil::write_atomic(
            &known_ips_path,
            (known.into_iter().collect::<Vec<_>>().join("\n") + "\n").as_bytes(),
            0o600,
        );
    }
    let sudo_fail = journal(&["sudo"], &since)
        .iter()
        .filter(|e| detect::believable(e) && e.msg.contains("authentication failure"))
        .count();
    if sudo_fail > 3 {
        r.warn(format!(
            "{sudo_fail} failed sudo passwords since the last audit"
        ));
    }
    if has("ufw") {
        let o = run("ufw", &["status"], secs(20));
        if !o.ok {
            r.warn(format!(
                "could not check the firewall: ufw status failed ({})",
                o.stderr.lines().last().unwrap_or("").trim()
            ));
        } else if !o.stdout.contains("Status: active") {
            r.warn("firewall (ufw) is off");
        }
    } else if has("firewall-cmd") {
        if !run("firewall-cmd", &["--state"], secs(20)).ok {
            r.warn("firewall (firewalld) is off");
        }
    } else {
        r.info("no ufw or firewalld on this machine");
    }
    if has("fail2ban-client")
        && !run("systemctl", &["is-active", "--quiet", "fail2ban"], secs(10)).ok
    {
        r.warn("fail2ban is not running");
    }
}

pub(super) fn info(_ctx: &Ctx, r: &mut Report) {
    if let Some(p) = sys::read("/var/run/reboot-required.pkgs") {
        let pk: BTreeSet<String> = sys::lines(&p);
        r.info(format!(
            "reboot asked for by: {}",
            pk.into_iter().collect::<Vec<_>>().join(" ")
        ));
    }
    let df = run("df", &["--output=pcent", "/"], secs(10)).stdout;
    if let Some(pct) = df
        .lines()
        .nth(1)
        .and_then(|l| l.trim().trim_end_matches('%').parse::<u32>().ok())
        && pct >= 90
    {
        r.info(format!("disk / is {pct}% full"));
    }
    if has("fail2ban-client") {
        let s = run("fail2ban-client", &["status", "sshd"], secs(10)).stdout;
        if let Some(n) = s
            .lines()
            .find_map(|l| l.split_once("Currently banned:"))
            .map(|x| x.1.trim().to_string())
        {
            r.info(format!("fail2ban banned now: {n}"));
        }
    }
}

// ---------- collectors ----------

fn authorized_keys() -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    // every account with a home, whatever its shell (a nologin account's keys still allow tunnels)
    let mut accounts: Vec<(String, u32)> = vec![("/root".into(), 0)];
    accounts.extend(
        sys::all_accounts()
            .into_iter()
            .filter(|u| u.2 != "/root")
            .map(|u| (u.2, u.1)),
    );
    for (home, uid) in accounts {
        // exactly the files sshd reads by default (not authorized_keys.bak). Symlinks, unreadable
        // or oversized files show as marker lines.
        for name in ["authorized_keys", "authorized_keys2"] {
            let Some(text) =
                sys::home_file_state(Path::new(&home), &format!(".ssh/{name}"), uid, 1 << 20)
            else {
                continue;
            };
            for line in text.lines() {
                let t = line.trim();
                if !t.is_empty() && !t.starts_with('#') {
                    out.insert(format!("{home}/.ssh/{name} {t}"));
                }
            }
        }
    }
    out
}

/// "type comment" without the key body.
fn short_key(line: &str) -> String {
    let w: Vec<&str> = line.split_whitespace().collect();
    let ty = w
        .iter()
        .position(|x| x.starts_with("ssh-") || x.starts_with("ecdsa-") || x.starts_with("sk-"));
    match ty {
        Some(i) => format!(
            "{} {} {}",
            w[0],
            w[i],
            w.get(i + 2..).map(|c| c.join(" ")).unwrap_or_default()
        ),
        None => w.first().copied().unwrap_or("").to_string(),
    }
}

/// Setuid/setgid files on local filesystems not mounted nosuid, as path -> "mode uid gid size
/// sha256". Container layers and snaps are skipped. Returns false if the walk hit its limit.
fn setuid_files() -> (std::collections::BTreeMap<String, String>, bool) {
    use std::collections::BTreeMap;
    const LOCAL: [&str; 12] = [
        "ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "zfs", "jfs", "reiserfs", "bcachefs",
        "nilfs2", "tmpfs",
    ];
    // (major, minor) of the filesystems to walk
    let mut devs: BTreeSet<(u32, u32)> = BTreeSet::new();
    for l in sys::read("/proc/self/mountinfo")
        .unwrap_or_default()
        .lines()
    {
        let Some((left, right)) = l.split_once(" - ") else {
            continue;
        };
        let f: Vec<&str> = left.split(' ').collect();
        let fstype = right.split(' ').next().unwrap_or("");
        let (Some(dev), Some(point), Some(opts)) = (f.get(2), f.get(4), f.get(5)) else {
            continue;
        };
        // an overlay root belongs to a container or live system
        let local = LOCAL.contains(&fstype) || (fstype == "overlay" && *point == "/");
        if !local
            || opts.split(',').any(|o| o == "nosuid")
            || ["/var/lib/docker", "/var/lib/containers", "/snap"]
                .iter()
                .any(|x| point.starts_with(x))
        {
            continue;
        }
        if let Some((ma, mi)) = dev.split_once(':')
            && let (Ok(ma), Ok(mi)) = (ma.parse(), mi.parse())
        {
            devs.insert((ma, mi));
        }
    }
    let dev_of = |d: u64| (rustix::fs::major(d), rustix::fs::minor(d));
    let mut out = BTreeMap::new();
    // (dir, dev/inode when queued). Dirs are opened no-follow and must still be the same dir, and
    // none is walked twice, so swapping a dir for a symlink to / mid-walk gains nothing.
    let root = std::fs::symlink_metadata("/")
        .map(|m| (m.dev(), m.ino()))
        .unwrap_or((0, 0));
    let mut stack = vec![(std::path::PathBuf::from("/"), root)];
    let mut visited: std::collections::HashSet<(u64, u64)> = std::collections::HashSet::new();
    let mut seen = 0u64;
    while let Some((dir, id)) = stack.pop() {
        if !visited.insert(id) {
            continue;
        }
        use rustix::fs::{CWD, Mode, OFlags, openat};
        let Ok(fd) = openat(
            CWD,
            &dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            continue;
        };
        let same = rustix::fs::fstat(&fd).is_ok_and(|st| (st.st_dev, st.st_ino) == id);
        if !same {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(format!("/proc/self/fd/{}", {
            use std::os::fd::AsRawFd;
            fd.as_raw_fd()
        })) else {
            continue;
        };
        for e in rd.flatten() {
            seen += 1;
            if seen > 5_000_000 {
                return (out, false);
            }
            let p = dir.join(e.file_name());
            let Ok(m) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if m.is_dir() {
                // stay on the searched filesystems (no network/FUSE), skip container storage
                let ps = p.to_string_lossy();
                if devs.contains(&dev_of(m.dev()))
                    && !(ps == "/proc"
                        || ps == "/sys"
                        || ps == "/var/lib/docker"
                        || ps == "/var/lib/containers"
                        || ps == "/snap"
                        || ps.ends_with("/.local/share/containers"))
                {
                    stack.push((p, (m.dev(), m.ino())));
                }
            } else if m.is_file()
                && m.permissions().mode() & 0o6000 != 0
                && devs.contains(&dev_of(m.dev()))
            {
                let hash = sys::sha256_file(&p).unwrap_or_else(|| "?".into());
                out.insert(
                    p.display().to_string(),
                    format!(
                        "{:o} {} {} {} {}",
                        m.permissions().mode() & 0o7777,
                        m.uid(),
                        m.gid(),
                        m.len(),
                        hash.get(..16).unwrap_or(&hash)
                    ),
                );
            }
        }
    }
    (out, true)
}

/// Setuid bit added after install: dpkg doesn't track modes, so compare the inode's ctime (chmod
/// updates it) with the package install time. rpm checks modes itself.
fn setuid_added_later(f: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    if has("dpkg") {
        let o = run("dpkg", &["-S", f], secs(30));
        let Some(pkg) = o
            .stdout
            .lines()
            .find(|l| l.ends_with(&format!(": {f}")))
            .and_then(|l| l.split(": ").next())
            .and_then(|p| p.split(", ").next())
        else {
            return false;
        };
        let info = Path::new("/var/lib/dpkg/info");
        let list = [
            format!("{pkg}.list"),
            format!("{}.list", pkg.split(':').next().unwrap_or(pkg)),
        ]
        .into_iter()
        .map(|n| info.join(n))
        .find(|p| p.exists());
        let (Some(list), Ok(m)) = (list, std::fs::symlink_metadata(f)) else {
            return false;
        };
        let Ok(installed) = std::fs::metadata(list).and_then(|m| m.modified()) else {
            return false;
        };
        let installed = installed
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        m.ctime() > installed + 600
    } else if has("rpm") {
        package_changes_file(f)
    } else {
        false
    }
}

/// Package manager reports a mode or content mismatch.
fn package_changes_file(f: &str) -> bool {
    if has("rpm") {
        let o = run("rpm", &["-Vf", f], secs(60));
        o.stdout.lines().any(|l| {
            l.ends_with(f)
                && l.split_whitespace()
                    .next()
                    .is_some_and(|c| c.contains('M') || c.contains('5'))
        })
    } else if has("dpkg") {
        let o = run("dpkg", &["-S", f], secs(30));
        let Some(pkg) = o
            .stdout
            .lines()
            .find(|l| l.ends_with(&format!(": {f}")))
            .and_then(|l| l.split(": ").next())
            .and_then(|p| p.split(", ").next())
        else {
            return false;
        };
        run("dpkg", &["--verify", pkg], secs(120))
            .stdout
            .lines()
            .any(|l| l.ends_with(f))
    } else {
        false
    }
}

fn owned_by_package(f: &str) -> bool {
    if has("dpkg") {
        run("dpkg", &["-S", f], secs(30)).ok
    } else if has("rpm") {
        run("rpm", &["-qf", f], secs(30)).ok
    } else {
        false
    }
}

fn package_changes() -> BTreeSet<String> {
    let out = if has("dpkg") {
        run("dpkg", &["--verify"], secs(1800))
    } else if has("rpm") {
        run("rpm", &["-Va"], secs(1800))
    } else {
        return BTreeSet::new();
    };
    out.stdout
        .lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let flags = *w.first()?;
            let conf = w.len() >= 3 && w[1] == "c";
            let path = *w.last()?;
            (flags.chars().nth(2) == Some('5') && !conf).then_some(path)
        })
        .filter(|p| {
            [
                "/bin/",
                "/sbin/",
                "/lib",
                "/usr/bin/",
                "/usr/sbin/",
                "/usr/lib",
            ]
            .iter()
            .any(|d| p.starts_with(d))
        })
        .map(String::from)
        .collect()
}

/// "hash path" for the files and every regular file under the dirs.
fn hashes(files: &[&str], dirs: &[&str]) -> BTreeSet<String> {
    let mut paths: Vec<std::path::PathBuf> = files.iter().map(std::path::PathBuf::from).collect();
    for d in dirs {
        let mut stack = vec![std::path::PathBuf::from(d)];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for e in rd.flatten() {
                match e.file_type() {
                    Ok(t) if t.is_dir() => stack.push(e.path()),
                    Ok(t) if t.is_file() => paths.push(e.path()),
                    _ => {}
                }
            }
        }
    }
    paths
        .iter()
        .filter_map(|p| sys::sha256_file(p).map(|h| format!("{h} {}", p.display())))
        .collect()
}

/// (public listeners, Tailscale listeners) as "proto address process".
fn listening() -> (BTreeSet<String>, BTreeSet<String>) {
    let out = run("ss", &["-tulnpH"], secs(20)).stdout;
    let (mut public, mut ts) = (BTreeSet::new(), BTreeSet::new());
    for l in out.lines() {
        let w: Vec<&str> = l.split_whitespace().collect();
        if w.len() < 5 {
            continue;
        }
        let (proto, addr) = (w[0], w[4].replace("%tailscale0", ""));
        let prog = w.get(6).and_then(|u| u.split('"').nth(1)).unwrap_or("");
        let loopback = addr.starts_with("127.")
            || addr.starts_with("[::1]")
            || addr.starts_with("[::ffff:127.")
            || w[4].contains("%lo:");
        if loopback {
            continue;
        }
        let tailnet = addr.starts_with("100.") || addr.starts_with("[fd7a:");
        let entry = format!("{proto} {addr} {prog}").trim_end().to_string();
        if tailnet {
            if prog != "tailscaled" {
                ts.insert(entry);
            }
        } else if !(proto == "udp" && (prog == "tailscaled" || prog == "cloudflared")) {
            public.insert(entry);
        }
    }
    (public, ts)
}

fn tailnet_devices() -> BTreeSet<String> {
    let s = run("tailscale", &["status", "--json"], secs(20)).stdout;
    let v: serde_json::Value = serde_json::from_str(&s).unwrap_or_default();
    v.get("Peer")
        .and_then(|p| p.as_object())
        .map(|peers| {
            peers
                .values()
                .map(|p| {
                    let g = |k: &str| p.get(k).and_then(|x| x.as_str()).unwrap_or("?").to_string();
                    format!("{} {} ({})", g("ID"), g("HostName"), g("OS"))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn risky_containers() -> BTreeSet<String> {
    let ids = run("docker", &["ps", "-q"], secs(30)).stdout;
    let ids: Vec<&str> = ids.split_whitespace().collect();
    if ids.is_empty() {
        return BTreeSet::new();
    }
    let mut args = vec!["inspect"];
    args.extend(&ids);
    let v: serde_json::Value =
        serde_json::from_str(&run("docker", &args, secs(60)).stdout).unwrap_or_default();
    let mut out = BTreeSet::new();
    for c in v.as_array().into_iter().flatten() {
        let name = c["Name"].as_str().unwrap_or("?").trim_start_matches('/');
        let hc = &c["HostConfig"];
        let mut why = vec![];
        if hc["Privileged"].as_bool() == Some(true) {
            why.push("privileged".to_string());
        }
        for (k, label) in [("PidMode", "host pid"), ("NetworkMode", "host network")] {
            if hc[k].as_str() == Some("host") {
                why.push(label.into());
            }
        }
        for m in c["Mounts"].as_array().into_iter().flatten() {
            let src = m["Source"].as_str().unwrap_or("");
            if ["/", "/etc", "/root", "/proc", "/sys", "/boot"].contains(&src)
                || src.ends_with("docker.sock")
            {
                why.push(format!("mounts {src}"));
            }
        }
        if !why.is_empty() {
            out.insert(format!("{name}: {}", why.join(", ")));
        }
    }
    out
}

/// Homes of accounts with root power: root, uid 0 accounts, sudo/wheel/admin members.
fn privileged_homes() -> Vec<String> {
    let groups = sys::read("/etc/group").unwrap_or_default();
    let admins: Vec<&str> = groups
        .lines()
        .filter(|l| {
            ["sudo:", "wheel:", "admin:"]
                .iter()
                .any(|g| l.starts_with(g))
        })
        .filter_map(|l| l.split(':').nth(3))
        .flat_map(|m| m.split(','))
        .filter(|m| !m.is_empty())
        .collect();
    let mut homes = vec!["/root".to_string()];
    for (name, uid, home, _) in sys::login_users() {
        if uid == 0 || admins.contains(&name.as_str()) {
            homes.push(home);
        }
    }
    homes
}

/// Groups whose setgid bit matters: root, shadow, sudo, wheel, adm, disk, docker.
fn privileged_gid(gid: u32) -> bool {
    if gid == 0 {
        return true;
    }
    sys::read("/etc/group")
        .unwrap_or_default()
        .lines()
        .any(|l| {
            let f: Vec<&str> = l.split(':').collect();
            f.len() > 2
                && ["shadow", "sudo", "wheel", "adm", "disk", "docker"].contains(&f[0])
                && f[2].parse() == Ok(gid)
        })
}

/// (pid, uid, exe, comm) for every visible process.
fn processes() -> Vec<(u32, u32, String, String)> {
    let mut out = vec![];
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return out;
    };
    for e in rd.flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let exe = std::fs::read_link(e.path().join("exe"))
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let comm = sys::read_capped(&e.path().join("comm"), 64)
            .unwrap_or_default()
            .trim()
            .to_string();
        // real uid (first field): a setuid program run by a user has euid 0 but the user's uid
        let uid = sys::read_capped(&e.path().join("status"), 8192)
            .unwrap_or_default()
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|v| v.split_whitespace().next()?.parse().ok())
            .unwrap_or(u32::MAX);
        out.push((pid, uid, exe, comm));
    }
    out
}

/// Where log reading starts: the previous run (max 8 days back) or 24 h ago on the first run.
fn since_last_run(ctx: &Ctx) -> String {
    let now = jiff::Timestamp::now().as_second();
    let last = std::fs::metadata(ctx.state.join("last-run"))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);
    let secs = match last {
        Some(t) if t < now => (now - t + 300).min(8 * 86_400),
        _ => 86_400,
    };
    format!("-{secs}s")
}

/// Journal entries for these programs since `since`, with journald's trusted fields. Newest first,
/// so a flood of failures can't push a successful password login past the output limit.
pub(super) fn journal(idents: &[&str], since: &str) -> Vec<crate::watch::detect::Entry> {
    let mut args = vec![
        "--since",
        since,
        "-q",
        "-r",
        "-o",
        "json",
        "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_UID,_COMM",
    ];
    let matches: Vec<String> = idents
        .iter()
        .map(|i| format!("SYSLOG_IDENTIFIER={i}"))
        .collect();
    for (i, m) in matches.iter().enumerate() {
        if i > 0 {
            args.push("+");
        }
        args.push(m);
    }
    run("journalctl", &args, secs(120))
        .stdout
        .lines()
        .filter_map(crate::watch::detect::journal_entry)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_keys_hide_the_key_body() {
        let l = "/root/.ssh/authorized_keys ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDjx me@laptop";
        assert_eq!(
            short_key(l),
            "/root/.ssh/authorized_keys ssh-ed25519 me@laptop"
        );
        let l = "/home/a/.ssh/authorized_keys from=\"1.2.3.4\" ssh-rsa AAAAB3 deploy key";
        assert_eq!(
            short_key(l),
            "/home/a/.ssh/authorized_keys ssh-rsa deploy key"
        );
    }
}
