//! Lockdown: stop the tunnels, services, containers and crontabs listed in the settings; SSH and
//! Tailscale stay up. Fixed programs and args from root-owned settings, no shell. Used by the audit
//! and the responder.

use std::path::Path;

use crate::config::{Config, valid_user};
use crate::sys::{has, run, secs};

/// Never stopped by a lockdown: ways back in, and pahara itself.
const KEEP_PROGRAMS: [&str; 6] = [
    "sshd",
    "sshd-session",
    "sshd-auth",
    "tailscaled",
    "tailscale",
    "pahara",
];

/// Units never stopped (with or without ".service").
const KEEP_UNITS: [&str; 6] = [
    "ssh",
    "sshd",
    "ssh.socket",
    "sshd.socket",
    "tailscaled",
    "systemd-logind",
];

pub fn kept_program(name: &str) -> bool {
    KEEP_PROGRAMS.contains(&name)
}

/// A running process that really is one of the kept programs: the name, run by root from a system
/// folder. A copy of any program can be named sshd.
pub fn really_kept(pid: u32, exe: &str) -> bool {
    let exe = exe.trim_end_matches(" (deleted)");
    let base = exe.rsplit('/').next().unwrap_or("");
    let root = crate::sys::read(&format!("/proc/{pid}/status")).is_some_and(|s| {
        s.lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|u| u.split_whitespace().next())
            == Some("0")
    });
    kept_program(base)
        && root
        && ["/usr/", "/lib/", "/bin/", "/sbin/"]
            .iter()
            .any(|d| exe.starts_with(d))
}

pub fn kept_unit(unit: &str) -> bool {
    let u = unit.strip_suffix(".service").unwrap_or(unit);
    KEEP_UNITS.contains(&u) || u.starts_with("pahara")
}

/// Kill what a `kill_patterns` entry matches, except SSH, Tailscale and pahara (`pkill -f alice`
/// would also hit "sshd: alice@pts/0"). Each process is pinned with a pidfd before its exe is
/// checked.
fn kill_matching(pattern: &str) -> (Vec<String>, Vec<String>) {
    let (mut killed, mut spared) = (vec![], vec![]);
    let me = std::process::id();
    for pid in run("pgrep", &["-f", "--", pattern], secs(20))
        .stdout
        .lines()
        .filter_map(|l| l.trim().parse::<u32>().ok())
        .filter(|p| *p != me && *p > 1)
    {
        let Some(p) = i32::try_from(pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        else {
            continue;
        };
        let Ok(fd) = rustix::process::pidfd_open(p, rustix::process::PidfdFlags::empty()) else {
            continue;
        };
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .map(|e| e.display().to_string())
            .unwrap_or_default();
        let base = exe
            .trim_end_matches(" (deleted)")
            .rsplit('/')
            .next()
            .unwrap_or("");
        if exe.is_empty() || really_kept(pid, &exe) {
            spared.push(format!(
                "{pid} ({})",
                if exe.is_empty() { "?" } else { base }
            ));
            continue;
        }
        if rustix::process::pidfd_send_signal(&fd, rustix::process::Signal::KILL).is_ok() {
            killed.push(format!("{pid} ({exe})"));
        }
    }
    (killed, spared)
}

/// Report what's actually up afterwards.
fn ways_in() -> String {
    let active = |u: &str| run("systemctl", &["is-active", "--quiet", u], secs(10)).ok;
    let ssh = ["ssh", "sshd", "ssh.socket", "sshd.socket"]
        .iter()
        .any(|u| active(u));
    let ts = active("tailscaled");
    match (ssh, ts) {
        (true, true) => "SSH and Tailscale are still up".into(),
        (true, false) => "SSH is still up (Tailscale is not running)".into(),
        (false, true) => "Tailscale is still up; SSH is NOT running".into(),
        (false, false) => "WARNING: neither SSH nor Tailscale is running: only the provider's console reaches this machine".into(),
    }
}

pub fn lock(cfg: &Config, state: &Path) -> Vec<String> {
    let l = &cfg.lockdown;
    let mut done = Vec::new();
    let when = jiff::Zoned::now().strftime("%F %T %Z").to_string();
    let _ = crate::fsutil::write_atomic(
        &state.join("LOCKDOWN"),
        format!("{when}\n").as_bytes(),
        0o600,
    );
    for p in l.kill_patterns.iter().filter(|p| !p.is_empty()) {
        let (killed, spared) = kill_matching(p);
        if !killed.is_empty() {
            done.push(format!(
                "killed {} matching {p}: {}",
                killed.len(),
                killed.join(", ")
            ));
        }
        if !spared.is_empty() {
            done.push(format!(
                "spared what {p} also matched (SSH, Tailscale, pahara or unreadable): {}",
                spared.join(", ")
            ));
        }
    }
    for u in l.crontab_users.iter().filter(|u| valid_user(u)) {
        let saved = run("crontab", &["-u", u, "-l"], secs(20));
        if saved.ok
            && crate::fsutil::write_atomic(
                &state.join(format!("crontab.{u}")),
                saved.stdout.as_bytes(),
                0o600,
            )
            .is_ok()
            && run("crontab", &["-u", u, "-r"], secs(20)).ok
        {
            done.push(format!("crontab of {u} saved and removed"));
        }
    }
    for n in l.kill_names.iter().filter(|n| !n.is_empty()) {
        if kept_program(n) {
            done.push(format!("did not stop {n}: it is a way in (or pahara)"));
            continue;
        }
        if run("pkill", &["-x", "--", n], secs(20)).ok {
            done.push(format!("stopped {n}"));
        }
    }
    for u in l
        .stop_units
        .iter()
        .filter(|u| !u.is_empty() && !u.starts_with('-'))
    {
        if kept_unit(u) {
            done.push(format!("did not stop {u}: it is a way in (or pahara)"));
            continue;
        }
        if run("systemctl", &["stop", "--", u], secs(120)).ok {
            done.push(format!("stopped service {u}"));
        }
    }
    let ssh_ports = crate::respond::ssh_ports();
    for p in &l.kill_ports {
        if ssh_ports.contains(p) {
            done.push(format!("did not stop port {p}: SSH listens there"));
            continue;
        }
        if run("fuser", &["-k", &format!("{p}/tcp")], secs(20)).ok {
            done.push(format!("stopped what listened on port {p}"));
        }
    }
    if l.stop_docker && has("docker") {
        // remember name and compose project so unlock can list what to restart
        let list = run(
            "docker",
            &[
                "ps",
                "--format",
                "{{.ID}} {{.Names}} {{.Label \"com.docker.compose.project\"}}",
            ],
            secs(30),
        )
        .stdout;
        let ids: Vec<&str> = list
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .collect();
        if !ids.is_empty() {
            let _ = crate::fsutil::write_atomic(
                &state.join("stopped-containers"),
                list.as_bytes(),
                0o600,
            );
            let mut args = vec!["stop", "-t", "20"];
            args.extend(&ids);
            if run("docker", &args, secs(300)).ok {
                done.push(format!("stopped all {} containers", ids.len()));
            }
        }
    }
    if done.is_empty() {
        done.push("nothing listed in the lockdown settings was running".into());
    }
    done.push(ways_in());
    done
}

/// Restore saved crontabs and clear the flag. Services are left for the admin to restart.
pub fn unlock(state: &Path) -> Vec<String> {
    let mut done = Vec::new();
    for e in std::fs::read_dir(state).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(user) = name.strip_prefix("crontab.") else {
            continue;
        };
        // shown line by line: saved at the time of the break-in, so it may contain the intruder's
        // entries
        let text = crate::sys::read_capped(&e.path(), 1 << 20).unwrap_or_default();
        if valid_user(user)
            && run(
                "crontab",
                &["-u", user, &e.path().display().to_string()],
                secs(20),
            )
            .ok
        {
            let _ = std::fs::remove_file(e.path());
            let lines: Vec<&str> = text
                .lines()
                .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
                .collect();
            done.push(format!(
                "crontab of {user} is back; check these entries are all yours (crontab -u {user} -e):\n    {}",
                if lines.is_empty() { "(none)".to_string() } else { lines.join("\n    ") }
            ));
        }
    }
    if let Some(list) = crate::sys::read_capped(&state.join("stopped-containers"), 1 << 20) {
        let names: Vec<String> = list
            .lines()
            .filter_map(|l| {
                let w: Vec<&str> = l.split_whitespace().collect();
                Some(match w.get(2) {
                    Some(p) => format!("{} (compose project {p})", w.get(1)?),
                    None => w.get(1)?.to_string(),
                })
            })
            .collect();
        if !names.is_empty() {
            done.push(format!(
                "containers stopped by the lockdown: {}",
                names.join(", ")
            ));
        }
        let _ = std::fs::remove_file(state.join("stopped-containers"));
    }
    let _ = std::fs::remove_file(state.join("LOCKDOWN"));
    done.push("lockdown flag cleared; start the stopped services yourself".into());
    done
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ways_in_are_never_on_the_lockdown_list() {
        for u in [
            "ssh",
            "ssh.service",
            "sshd.service",
            "ssh.socket",
            "tailscaled.service",
            "pahara-responder.service",
            "systemd-logind",
        ] {
            assert!(kept_unit(u), "{u}");
        }
        for u in [
            "nginx",
            "cloudflared.service",
            "docker.service",
            "sshguard.service",
        ] {
            assert!(!kept_unit(u), "{u}");
        }
        for n in ["sshd", "sshd-session", "tailscaled", "pahara"] {
            assert!(kept_program(n), "{n}");
        }
        assert!(!kept_program("cloudflared") && !kept_program("ngrok"));
    }

    #[test]
    fn a_pattern_spares_what_must_stay() {
        let (killed, _) = kill_matching("no-such-process-pahara-test-0b5e");
        assert!(killed.is_empty());
    }
}
