//! `pahara harden`: set up a new machine. Each step previews its change; nothing happens without
//! `--apply` and a confirmation per step (unless `--yes`). Changed files are backed up and `--undo
//! STEP` restores them. The firewall allows SSH first; SSH hardening needs a working key login, is
//! checked with `sshd -t`, and like the firewall step rolls back after 10 minutes unless confirmed.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::config::Config;
use crate::sys::{self, has, run, run_env, secs};

const BACKUP: &str = "/var/lib/pahara/harden";

pub struct Step {
    pub name: &'static str,
    pub what: &'static str,
}

pub const STEPS: [Step; 8] = [
    Step {
        name: "updates",
        what: "install security updates automatically (unattended-upgrades / dnf-automatic)",
    },
    Step {
        name: "firewall",
        what: "ufw: block incoming except SSH, Tailscale and the services you keep; log blocked packets",
    },
    Step {
        name: "ssh",
        what: "SSH: keys only, no passwords, root only with a key, no X11 or agent forwarding",
    },
    Step {
        name: "fail2ban",
        what: "fail2ban for SSH, longer bans for repeat offenders; never your own addresses or Tailscale",
    },
    Step {
        name: "kernel",
        what: "kernel settings from the hardening score (pointer and log hiding, redirects off, core dumps off...)",
    },
    Step {
        name: "auditd",
        what: "auditd, which pahara's decoys and command watch need",
    },
    Step {
        name: "time",
        what: "clock kept in sync (logs and evidence need the right time)",
    },
    Step {
        name: "io_uring",
        what: "switch io_uring off (its file reads pass by the audit rules); can break some databases: opt-in",
    },
];

/// Sysctls for the kernel step (io_uring is separate). rp_filter 2 (loose) keeps Tailscale and
/// multi-homed hosts working.
const SYSCTLS: [(&str, &str); 16] = [
    ("kernel.kptr_restrict", "1"),
    ("kernel.dmesg_restrict", "1"),
    ("kernel.unprivileged_bpf_disabled", "1"),
    ("kernel.yama.ptrace_scope", "1"),
    ("kernel.randomize_va_space", "2"),
    ("kernel.kexec_load_disabled", "1"),
    ("fs.protected_symlinks", "1"),
    ("fs.protected_hardlinks", "1"),
    ("fs.protected_regular", "2"),
    ("fs.protected_fifos", "2"),
    ("fs.suid_dumpable", "0"),
    ("net.ipv4.tcp_syncookies", "1"),
    ("net.ipv4.conf.all.rp_filter", "2"),
    ("net.ipv4.conf.all.accept_redirects", "0"),
    ("net.ipv4.conf.all.send_redirects", "0"),
    ("net.ipv4.conf.all.accept_source_route", "0"),
];

const SYSCTL_FILE: &str = "/etc/sysctl.d/90-pahara.conf";
const IO_URING_FILE: &str = "/etc/sysctl.d/91-pahara-io-uring.conf";
const SSH_FILE: &str = "/etc/ssh/sshd_config.d/10-pahara.conf";
const F2B_FILE: &str = "/etc/fail2ban/jail.d/pahara.conf";
const APT_AUTO: &str = "/etc/apt/apt.conf.d/20auto-upgrades";

fn sysctl_now(k: &str) -> Option<String> {
    sys::read(&format!("/proc/sys/{}", k.replace('.', "/"))).map(|v| v.trim().to_string())
}

fn installed(pkg_cmd: &str) -> bool {
    has(pkg_cmd)
}

fn apt() -> bool {
    has("apt-get")
}

fn install(pkgs: &[&str]) -> Result<()> {
    let o = if apt() {
        let mut a = vec!["install", "-y", "-q", "--no-install-recommends"];
        a.extend(pkgs);
        run_env(
            "apt-get",
            &a,
            &[("DEBIAN_FRONTEND", "noninteractive")],
            secs(900),
        )
    } else if has("dnf") {
        let mut a = vec!["install", "-y", "-q"];
        a.extend(pkgs);
        run("dnf", &a, secs(900))
    } else if has("pacman") {
        let mut a = vec!["-S", "--noconfirm", "--needed"];
        a.extend(pkgs);
        run("pacman", &a, secs(900))
    } else {
        bail!(
            "no apt-get, dnf or pacman here: install {} by hand",
            pkgs.join(" ")
        );
    };
    if !o.ok {
        bail!(
            "installing {} failed: {}",
            pkgs.join(" "),
            o.stderr.lines().last().unwrap_or("").trim()
        );
    }
    Ok(())
}

/// Backup dir for a step: the first copy of each changed file, plus "created" for new files.
fn backup_dir(step: &str) -> PathBuf {
    Path::new(BACKUP).join(step)
}

/// Write `path`, backing up the original the first time this step touches it.
fn write_backed_up(step: &str, path: &str, contents: &str, mode: u32) -> Result<()> {
    let dir = backup_dir(step);
    std::fs::create_dir_all(&dir)?;
    let name = path.trim_start_matches('/').replace('/', "%");
    let copy = dir.join(&name);
    let created = dir.join(format!("{name}.created"));
    if !copy.exists() && !created.exists() {
        match sys::read_capped(Path::new(path), 4 << 20) {
            Some(old) => crate::fsutil::write_atomic(&copy, old.as_bytes(), 0o600)?,
            None => crate::fsutil::write_atomic(&created, b"", 0o600)?,
        }
    }
    if let Some(parent) = Path::new(path).parent() {
        std::fs::create_dir_all(parent)?;
    }
    crate::fsutil::write_atomic(Path::new(path), contents.as_bytes(), mode)?;
    Ok(())
}

/// Restore every file a step changed.
fn restore(step: &str) -> Result<Vec<String>> {
    let dir = backup_dir(step);
    let mut done = vec![];
    for e in std::fs::read_dir(&dir).with_context(|| format!("nothing to undo for {step}"))? {
        let e = e?;
        let n = e.file_name().to_string_lossy().into_owned();
        if let Some(orig) = n.strip_suffix(".created") {
            let path = format!("/{}", orig.replace('%', "/"));
            let _ = std::fs::remove_file(&path);
            done.push(format!("removed {path}"));
        } else {
            let path = format!("/{}", n.replace('%', "/"));
            let text = sys::read_capped(&e.path(), 4 << 20).unwrap_or_default();
            crate::fsutil::write_atomic(Path::new(&path), text.as_bytes(), 0o644)?;
            done.push(format!("restored {path}"));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok(done)
}

/// Accounts that can still log in with a key once passwords are off: root and sudo/wheel/admin
/// members with an authorized key.
fn key_logins() -> Vec<String> {
    let groups = sys::read("/etc/group").unwrap_or_default();
    let admins: Vec<String> = groups
        .lines()
        .filter(|l| {
            ["sudo:", "wheel:", "admin:"]
                .iter()
                .any(|g| l.starts_with(g))
        })
        .filter_map(|l| l.rsplit(':').next())
        .flat_map(|m| m.split(',').map(str::trim).map(String::from))
        .filter(|m| !m.is_empty())
        .collect();
    sys::all_accounts()
        .into_iter()
        .filter(|(n, uid, _)| *uid == 0 || admins.contains(n))
        .filter(|(_, uid, home)| {
            ["authorized_keys", "authorized_keys2"].iter().any(|f| {
                sys::read_in_home(Path::new(home), &format!(".ssh/{f}"), *uid, 1 << 20).is_some_and(
                    |t| {
                        t.lines()
                            .any(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
                    },
                )
            })
        })
        .map(|(n, _, _)| n)
        .collect()
}

fn ssh_config(root_keys: bool) -> String {
    format!(
        "# pahara harden: SSH with keys only (undo: sudo pahara harden --undo ssh)\n\
         # First match wins in sshd: this file sorts before cloud images' 50-cloud-init.conf.\n\
         PasswordAuthentication no\n\
         KbdInteractiveAuthentication no\n\
         PermitEmptyPasswords no\n\
         PermitRootLogin {}\n\
\
         LoginGraceTime 30\n\
         X11Forwarding no\n\
         AllowAgentForwarding no\n",
        if root_keys { "prohibit-password" } else { "no" }
    )
}

fn fail2ban_config(cfg: &Config, ports: &[u16]) -> String {
    let mut ignore = vec![
        "127.0.0.1/8".to_string(),
        "::1".into(),
        "100.64.0.0/10".into(),
        "fd7a:115c:a1e0::/48".into(),
    ];
    // only parsed addresses get into the file, including current SSH peers so nobody gets banned
    // mid-session
    for a in crate::respond::logged_in_peers() {
        ignore.push(a.to_string());
    }
    for a in cfg
        .autoban
        .never
        .iter()
        .chain(&cfg.response.isolate_allow_ssh_from)
    {
        if a.parse::<std::net::IpAddr>().is_ok() || a.parse::<ipnet::IpNet>().is_ok() {
            ignore.push(a.clone());
        }
    }
    let ports = ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "# pahara harden (undo: sudo pahara harden --undo fail2ban)\n\
         # pahara's own SSH bans step aside while fail2ban runs; web and port-scan bans stay with pahara.\n\
         [DEFAULT]\n\
         ignoreip = {}\n\
         bantime = 1h\n\
         bantime.increment = true\n\
         bantime.maxtime = 1w\n\
         findtime = 10m\n\
         maxretry = 5\n\
         backend = systemd\n\
         {}\n\
         [sshd]\n\
         enabled = true\n\
         port = {ports}\n\
         \n\
         [recidive]\n\
         enabled = true\n\
         bantime = 1w\n\
         findtime = 1d\n",
        ignore.join(" "),
        if has("nft") {
            "banaction = nftables-multiport\nbanaction_allports = nftables-allports\n"
        } else {
            ""
        }
    )
}

/// One line per step: state and planned change.
pub fn plan(cfg: &Config) -> Vec<String> {
    let ports = crate::respond::ssh_ports();
    let mut out = vec![];
    for s in &STEPS {
        let state = match s.name {
            "updates" => {
                if apt() {
                    if sys::read(APT_AUTO).is_some_and(|t| t.contains("Unattended-Upgrade \"1\"")) {
                        "done".to_string()
                    } else {
                        "to do".into()
                    }
                } else if has("dnf") {
                    if run(
                        "systemctl",
                        &["is-enabled", "--quiet", "dnf-automatic.timer"],
                        secs(10),
                    )
                    .ok
                    {
                        "done".into()
                    } else {
                        "to do".into()
                    }
                } else {
                    "not supported here".into()
                }
            }
            "firewall" => {
                if installed("ufw")
                    && run("ufw", &["status"], secs(20))
                        .stdout
                        .contains("Status: active")
                {
                    "done (ufw is on)".into()
                } else if has("firewall-cmd") {
                    "firewalld here: left as it is".into()
                } else {
                    format!("to do (SSH stays open on port {})", join(&ports))
                }
            }
            "ssh" => {
                let t = run("sshd", &["-T"], secs(10)).stdout;
                if !has("sshd") {
                    "no SSH server".into()
                } else if t.contains("passwordauthentication no")
                    && !t.contains("permitrootlogin yes")
                {
                    "done".into()
                } else if key_logins().is_empty() {
                    "BLOCKED: no admin account has an SSH key yet (it would lock you out)".into()
                } else {
                    format!("to do (key logins found for: {})", key_logins().join(", "))
                }
            }
            "fail2ban" => {
                if run("systemctl", &["is-active", "--quiet", "fail2ban"], secs(10)).ok {
                    "done (running)".into()
                } else {
                    "to do".into()
                }
            }
            "kernel" => {
                let off: Vec<&str> = SYSCTLS
                    .iter()
                    .filter(|(k, v)| sysctl_now(k).is_some_and(|now| &now != v))
                    .map(|(k, _)| *k)
                    .collect();
                if off.is_empty() {
                    "done".into()
                } else {
                    format!("to do ({} settings)", off.len())
                }
            }
            "auditd" => {
                if has("auditctl") {
                    "done".into()
                } else {
                    "to do".into()
                }
            }
            "time" => {
                if run("timedatectl", &["show", "-p", "NTP", "--value"], secs(10))
                    .stdout
                    .trim()
                    == "yes"
                {
                    "done".into()
                } else {
                    "to do".into()
                }
            }
            "io_uring" => match sysctl_now("kernel.io_uring_disabled") {
                Some(v) if v == "2" => "done".into(),
                Some(_) => "optional".into(),
                None => "not in this kernel".into(),
            },
            _ => String::new(),
        };
        let _ = cfg;
        out.push(format!("{:<9} {:<55} {}", s.name, state, s.what));
    }
    out
}

fn join(p: &[u16]) -> String {
    p.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
}

/// The exact change a step makes, shown before asking.
fn preview(cfg: &Config, step: &str) -> String {
    let ports = crate::respond::ssh_ports();
    match step {
        "updates" if apt() => format!(
            "apt-get install unattended-upgrades\nwrite {APT_AUTO}:\n  APT::Periodic::Update-Package-Lists \"1\";\n  APT::Periodic::Unattended-Upgrade \"1\";"
        ),
        "updates" => {
            "dnf install dnf-automatic; systemctl enable --now dnf-automatic-install.timer".into()
        }
        "firewall" => {
            let services = public_listeners(&ports);
            format!(
                "install ufw if missing\nufw limit {}/tcp  (SSH, first){}\n{}ufw default deny incoming; ufw default allow outgoing; ufw logging low; ufw --force enable\n\
                 then: automatic undo after 10 minutes unless confirmed from a new login",
                join(&ports),
                if Path::new("/sys/class/net/tailscale0").exists() {
                    "\nufw allow in on tailscale0; ufw allow 41641/udp  (Tailscale)"
                } else {
                    ""
                },
                if services.is_empty() {
                    String::new()
                } else {
                    format!(
                        "listening publicly now (you'll be asked about each; kept open by default): {}\n",
                        services
                            .iter()
                            .map(|(p, n)| format!("{p}/tcp ({n})"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            )
        }
        "ssh" => format!(
            "write {SSH_FILE}:\n{}\nsshd -t (check), then reload (open sessions stay)",
            ssh_config(key_logins().iter().any(|n| n == "root"))
        ),
        "fail2ban" => format!(
            "install fail2ban\nwrite {F2B_FILE}:\n{}\nrestart fail2ban",
            fail2ban_config(cfg, &ports)
        ),
        "kernel" => format!(
            "write {SYSCTL_FILE}:\n{}\nsysctl --system",
            SYSCTLS
                .iter()
                .map(|(k, v)| format!("  {k} = {v}"))
                .collect::<Vec<_>>()
                .join("\n")
        ),
        "auditd" => {
            "install auditd (then run sudo pahara setup again to load pahara's rules)".into()
        }
        "time" => "timedatectl set-ntp true".into(),
        "io_uring" => {
            format!("write {IO_URING_FILE}: kernel.io_uring_disabled = 2; sysctl --system")
        }
        _ => String::new(),
    }
}

fn apply_step(cfg: &Config, step: &str, yes: bool) -> Result<Vec<String>> {
    let ports = crate::respond::ssh_ports();
    let mut done = vec![];
    match step {
        "updates" => {
            if apt() {
                install(&["unattended-upgrades"])?;
                write_backed_up(
                    step,
                    APT_AUTO,
                    "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n",
                    0o644,
                )?;
                done.push("security updates install automatically (unattended-upgrades)".into());
            } else if has("dnf") {
                install(&["dnf-automatic"])?;
                let o = run(
                    "systemctl",
                    &["enable", "--now", "dnf-automatic-install.timer"],
                    secs(60),
                );
                if !o.ok {
                    bail!(
                        "could not enable dnf-automatic-install.timer: {}",
                        o.stderr.trim()
                    );
                }
                done.push("updates install automatically (dnf-automatic)".into());
            } else {
                bail!("not supported on this system");
            }
        }
        "firewall" => {
            if has("firewall-cmd") {
                bail!(
                    "firewalld manages this machine's firewall: leaving it as it is (pahara won't run two firewalls)"
                );
            }
            if !has("ufw") {
                install(&["ufw"])?;
            }
            let fresh = !run("ufw", &["status"], secs(20))
                .stdout
                .contains("Status: active");
            // SSH first so enabling the firewall can't cut access
            let mut allow: Vec<(String, &str)> = ports
                .iter()
                .map(|p| (format!("{p}/tcp"), "limit"))
                .collect();
            // Tailscale interface and port
            if std::path::Path::new("/sys/class/net/tailscale0").exists() {
                allow.push(("in on tailscale0".into(), "allow"));
                allow.push(("41641/udp".into(), "allow"));
            }
            // keep currently listening public services unless told otherwise
            for (port, prog) in public_listeners(&ports) {
                let keep = yes || ask(&format!("keep {port}/tcp open ({prog} listens there now)?"));
                if keep {
                    allow.push((format!("{port}/tcp"), "allow"));
                } else {
                    println!("  {port}/tcp ({prog}) will be blocked from outside");
                }
            }
            for (rule, how) in &allow {
                let mut args: Vec<&str> = vec![how];
                args.extend(rule.split_whitespace());
                let o = run("ufw", &args, secs(30));
                if !o.ok {
                    bail!(
                        "ufw would not accept '{how} {rule}': {}. The firewall was left as it was",
                        o.stderr.trim()
                    );
                }
            }
            for args in [
                &["default", "deny", "incoming"][..],
                &["default", "allow", "outgoing"],
                &["logging", "low"],
                &["--force", "enable"],
            ] {
                let o = run("ufw", args, secs(30));
                if !o.ok {
                    bail!("ufw {}: {}", args.join(" "), o.stderr.trim());
                }
            }
            if fresh {
                // so --undo knows to disable it again
                let d = backup_dir(step);
                std::fs::create_dir_all(&d)?;
                crate::fsutil::write_atomic(&d.join("enabled-by-pahara"), b"", 0o600)?;
            }
            done.push(format!(
                "firewall on; open: {}",
                allow
                    .iter()
                    .map(|(r, _)| r.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            if has("docker") {
                done.push("note: ports Docker publishes are not filtered by ufw (Docker writes its own rules); publish them on 127.0.0.1 if they shouldn't be public".into());
            }
            safety_net(step, &mut done);
        }
        "ssh" => {
            let keys = key_logins();
            // the account you're using must keep a key login, not just any admin
            let me = std::env::var("SUDO_USER").unwrap_or_else(|_| "root".into());
            if !keys.contains(&me) {
                bail!(
                    "your account '{me}' has no SSH key here, so turning passwords off would lock you out.\n  \
                     From your own computer: ssh-copy-id {me}@<this machine>; log in with the key once, then run this again"
                );
            }
            if keys.is_empty() {
                bail!(
                    "no admin account has an SSH key: turning passwords off would lock you out. Add your key first"
                );
            }
            if !sys::read("/etc/ssh/sshd_config").is_some_and(|t| {
                t.lines().any(|l| {
                    l.trim_start()
                        .to_ascii_lowercase()
                        .starts_with("include /etc/ssh/sshd_config.d/")
                })
            }) {
                bail!(
                    "/etc/ssh/sshd_config does not include /etc/ssh/sshd_config.d: not changing it"
                );
            }
            write_backed_up(
                step,
                SSH_FILE,
                &ssh_config(keys.iter().any(|n| n == "root")),
                0o644,
            )?;
            let t = run("sshd", &["-t"], secs(20));
            if !t.ok {
                let _ = restore(step);
                bail!(
                    "sshd -t rejected the change, so it was undone: {}",
                    t.stderr.trim()
                );
            }
            // never leave a half-applied SSH change: reload now (sessions stay) or undo
            let running = run("pgrep", &["-x", "sshd"], secs(10)).ok;
            if running {
                let reload = ["ssh", "sshd"]
                    .iter()
                    .any(|u| run("systemctl", &["reload", u], secs(30)).ok)
                    || run("pkill", &["-HUP", "-x", "sshd"], secs(10)).ok;
                if !reload {
                    let _ = restore(step);
                    bail!(
                        "sshd could not be reloaded here, so the change was undone (nothing changed). \
                         Check: systemctl status ssh"
                    );
                }
                done.push(format!("SSH: keys only (key logins: {})", keys.join(", ")));
            } else {
                done.push(format!(
                    "SSH: keys only (key logins: {}); sshd is not running now, so this applies when it starts",
                    keys.join(", ")
                ));
            }
            safety_net(step, &mut done);
        }
        "fail2ban" => {
            // backend = systemd needs python3-systemd, which Debian only recommends
            if apt() {
                install(&["fail2ban", "python3-systemd"])?;
            } else {
                install(&["fail2ban"])?;
            }
            write_backed_up(step, F2B_FILE, &fail2ban_config(cfg, &ports), 0o644)?;
            let t = run("fail2ban-client", &["-t"], secs(60));
            if !t.ok {
                let _ = restore(step);
                bail!(
                    "fail2ban rejected the settings, so they were undone: {}",
                    t.stderr.trim()
                );
            }
            let _ = run("systemctl", &["enable", "fail2ban"], secs(60));
            let o = run("systemctl", &["restart", "fail2ban"], secs(120));
            if !o.ok {
                bail!(
                    "settings written and checked, but fail2ban did not start: {}",
                    o.stderr.trim()
                );
            }
            done.push("fail2ban on for SSH (pahara's own SSH bans step aside)".into());
        }
        "kernel" => {
            let body: String = SYSCTLS
                .iter()
                .map(|(k, v)| format!("{k} = {v}\n"))
                .collect();
            write_backed_up(
                step,
                SYSCTL_FILE,
                &format!("# pahara harden (undo: sudo pahara harden --undo kernel)\n{body}"),
                0o644,
            )?;
            let o = run("sysctl", &["--system"], secs(60));
            done.push(if o.ok {
                "kernel settings applied".into()
            } else {
                "kernel settings written; some could not be applied now (they apply at the next boot)".into()
            });
        }
        "auditd" => {
            // package is auditd on Debian/Ubuntu, audit on Fedora/RHEL/Arch
            install(&[if apt() { "auditd" } else { "audit" }])?;
            let _ = run("systemctl", &["enable", "--now", "auditd"], secs(60));
            done.push(
                "auditd installed: run sudo pahara setup again to load pahara's rules".into(),
            );
        }
        "time" => {
            let o = run("timedatectl", &["set-ntp", "true"], secs(30));
            if !o.ok {
                bail!("timedatectl set-ntp true failed: {}", o.stderr.trim());
            }
            done.push("clock sync on".into());
        }
        "io_uring" => {
            write_backed_up(
                step,
                IO_URING_FILE,
                "# pahara harden (undo: sudo pahara harden --undo io_uring)\nkernel.io_uring_disabled = 2\n",
                0o644,
            )?;
            let _ = run("sysctl", &["--system"], secs(60));
            done.push("io_uring off".into());
        }
        other => bail!(
            "no step {other} (steps: {})",
            STEPS.iter().map(|s| s.name).collect::<Vec<_>>().join(", ")
        ),
    }
    Ok(done)
}

/// Public TCP listeners other than SSH: (port, program).
fn public_listeners(ssh: &[u16]) -> Vec<(u16, String)> {
    let mut out: Vec<(u16, String)> = vec![];
    for l in run("ss", &["-tlnpH"], secs(20)).stdout.lines() {
        let w: Vec<&str> = l.split_whitespace().collect();
        let Some(addr) = w.get(3) else { continue };
        let Some((host, port)) = addr.rsplit_once(':') else {
            continue;
        };
        if host.starts_with("127.") || host.contains("::1") || host.contains("%lo") {
            continue;
        }
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        if ssh.contains(&port) || out.iter().any(|(p, _)| *p == port) {
            continue;
        }
        let prog = w
            .get(5)
            .and_then(|u| u.split('"').nth(1))
            .unwrap_or("?")
            .chars()
            .filter(|c| c.is_ascii_graphic())
            .take(40)
            .collect();
        out.push((port, prog));
    }
    out.sort();
    out
}

/// Changes that could cut access roll back after 10 minutes unless confirmed from a new login.
fn safety_net(step: &str, done: &mut Vec<String>) {
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "/usr/bin/pahara".into());
    let unit = format!("pahara-undo-{step}");
    let _ = run("systemctl", &["stop", &format!("{unit}.timer")], secs(20));
    let o = run(
        "systemd-run",
        &[
            &format!("--unit={unit}"),
            "--on-active=10min",
            "--timer-property=AccuracySec=1s",
            &exe,
            "harden",
            "--undo",
            step,
        ],
        secs(30),
    );
    if o.ok {
        done.push(format!(
            "SAFETY NET: open a NEW terminal and log in again now. If it works: sudo pahara harden --confirm {step}\n  \
             If you don't confirm within 10 minutes, this change is undone automatically (so a lockout fixes itself)"
        ));
    } else {
        done.push(format!(
            "no automatic undo here (systemd-run unavailable). Test a NEW login now, keeping this one open; if it fails, \
             run sudo pahara harden --undo {step} from this session"
        ));
    }
}

/// Keep a change: cancel its rollback timer.
pub fn confirm(step: &str) -> Result<()> {
    let unit = format!("pahara-undo-{step}.timer");
    let o = run("systemctl", &["stop", &unit], secs(20));
    if o.ok {
        println!("Kept: {step}. (The automatic undo was cancelled.)");
        Ok(())
    } else {
        bail!(
            "no pending automatic undo for {step} (already confirmed, already undone, or never applied)"
        )
    }
}

fn ask(q: &str) -> bool {
    print!("{q} [y/N] ");
    let _ = std::io::stdout().flush();
    let mut a = String::new();
    std::io::stdin().read_line(&mut a).is_ok() && matches!(a.trim(), "y" | "Y" | "yes")
}

/// Apply steps ("all" = every step except io_uring), each after a preview and confirmation.
pub fn apply(cfg: &Config, steps: &[String], yes: bool) -> Result<()> {
    if !crate::fsutil::running_as_root() {
        bail!("run as root (sudo pahara harden --apply ...)");
    }
    let names: Vec<&str> = if steps.iter().any(|s| s == "all") {
        STEPS
            .iter()
            .map(|s| s.name)
            .filter(|n| *n != "io_uring")
            .collect()
    } else {
        steps.iter().map(String::as_str).collect()
    };
    for n in names {
        if !STEPS.iter().any(|s| s.name == n) {
            bail!(
                "no step {n} (steps: {})",
                STEPS.iter().map(|s| s.name).collect::<Vec<_>>().join(", ")
            );
        }
        println!("\n== {n}\n{}", preview(cfg, n));
        if !yes && !ask("apply this?") {
            println!("skipped");
            continue;
        }
        match apply_step(cfg, n, yes) {
            Ok(done) => done.iter().for_each(|d| println!("done: {d}")),
            Err(e) => println!("not done: {e:#}"),
        }
    }
    println!("\nBackups of every changed file: {BACKUP} (sudo pahara harden --undo STEP)");
    Ok(())
}

pub fn undo(step: &str) -> Result<()> {
    if !crate::fsutil::running_as_root() {
        bail!("run as root");
    }
    let _ = run(
        "systemctl",
        &["stop", &format!("pahara-undo-{step}.timer")],
        secs(20),
    );
    if step == "firewall" {
        let marker = backup_dir(step).join("enabled-by-pahara");
        if marker.exists() {
            let o = run("ufw", &["--force", "disable"], secs(30));
            println!(
                "{}",
                if o.ok {
                    "firewall switched off again (it was off before)"
                } else {
                    "could not switch ufw off: run ufw disable"
                }
            );
            let _ = std::fs::remove_dir_all(backup_dir(step));
        } else {
            println!(
                "the firewall was already on before: its rules were left (see ufw status numbered)"
            );
        }
        return Ok(());
    }
    for d in restore(step)? {
        println!("{d}");
    }
    match step {
        "ssh" => {
            let _ = run("sshd", &["-t"], secs(20));
            let ok = ["ssh", "sshd"]
                .iter()
                .any(|u| run("systemctl", &["reload", u], secs(30)).ok)
                || run("pkill", &["-HUP", "-x", "sshd"], secs(10)).ok;
            println!(
                "{}",
                if ok {
                    "sshd reloaded with the old settings"
                } else {
                    "sshd not running or not reloaded: the old settings apply when it starts"
                }
            );
        }
        "fail2ban" => {
            let _ = run("systemctl", &["restart", "fail2ban"], secs(120));
        }
        "kernel" | "io_uring" => {
            let _ = run("sysctl", &["--system"], secs(60));
            println!("(settings return to their defaults fully at the next boot)");
        }
        _ => println!(
            "(packages that were installed stay installed; the firewall stays as it is: ufw disable turns it off)"
        ),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail2ban_never_bans_your_own_addresses_and_takes_only_addresses() {
        let mut cfg = Config::default();
        cfg.autoban.never = vec!["203.0.113.0/24".into(), "x\n[sshd]\nenabled=false".into()];
        cfg.response.isolate_allow_ssh_from = vec!["198.51.100.7".into()];
        let f = fail2ban_config(&cfg, &[22, 2222]);
        // current SSH peers are inserted in the middle, so only check what the test sets
        let line = f.lines().find(|l| l.starts_with("ignoreip = ")).unwrap();
        assert!(
            line.starts_with("ignoreip = 127.0.0.1/8 ::1 100.64.0.0/10 fd7a:115c:a1e0::/48 "),
            "{line}"
        );
        assert!(line.ends_with(" 203.0.113.0/24 198.51.100.7"), "{line}");
        assert!(f.contains("port = 22,2222") && !f.contains("enabled=false"));
    }

    #[test]
    fn ssh_settings_keep_a_way_in() {
        assert!(ssh_config(true).contains("PermitRootLogin prohibit-password"));
        assert!(ssh_config(false).contains("PermitRootLogin no"));
        assert!(ssh_config(true).contains("PasswordAuthentication no"));
    }
}
