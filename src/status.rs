//! `pahara status`: services, protection state, what pahara would do, email health, last audit.

use std::path::Path;

use crate::config::{Config, Live, OnCritical};
use crate::sys::{self, run, secs};

fn line(out: &mut String, label: &str, value: impl AsRef<str>) {
    out.push_str(&format!("  {label:<20} {}\n", value.as_ref()));
}

fn read(state: &Path, f: &str) -> Option<String> {
    sys::read_capped(&state.join(f), 1 << 20).map(|s| s.trim().to_string())
}

/// What a lockdown stopped, from the files it left in the state dir.
fn stopped(state: &Path) -> Vec<String> {
    let mut v = vec![];
    if let Some(list) = read(state, "stopped-containers") {
        let names: Vec<&str> = list
            .lines()
            .filter_map(|l| l.split_whitespace().nth(1))
            .collect();
        if !names.is_empty() {
            v.push(format!("containers: {}", names.join(", ")));
        }
    }
    let users: Vec<String> = std::fs::read_dir(state)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            e.file_name()
                .to_string_lossy()
                .strip_prefix("crontab.")
                .map(String::from)
        })
        .collect();
    if !users.is_empty() {
        v.push(format!("crontabs of: {}", users.join(", ")));
    }
    v
}

/// (alerts waiting for email, oldest time) from the analyzer's queue.
fn mail_queue(state: &Path) -> (usize, Option<String>) {
    let q = read(&state.join("watch"), "queue.json").unwrap_or_default();
    let items: Vec<serde_json::Value> = serde_json::from_str(&q).unwrap_or_default();
    let oldest = items
        .iter()
        .filter_map(|i| i["at"].as_str())
        .min()
        .map(String::from);
    (items.len(), oldest)
}

pub fn report(cfg: Option<&Config>, state: &Path) -> String {
    let mut o = String::new();

    o.push_str("Services\n");
    for (name, unit) in [
        ("collector", "pahara-collector"),
        ("analyzer", "pahara-analyzer"),
        ("responder", "pahara-responder"),
        ("auditd", "auditd"),
    ] {
        let s = run("systemctl", &["is-active", unit], secs(10)).stdout;
        line(&mut o, name, s.trim());
    }
    let next = run(
        "systemctl",
        &["list-timers", "pahara-audit.timer", "--no-legend"],
        secs(10),
    )
    .stdout;
    let next: String = next
        .split_whitespace()
        .take(4)
        .collect::<Vec<_>>()
        .join(" ");
    line(
        &mut o,
        "next audit",
        if next.is_empty() {
            "not scheduled".into()
        } else {
            next
        },
    );

    o.push_str("\nProtection\n");
    if let Some(c) = cfg {
        line(
            &mut o,
            "profile",
            if c.workstation() {
                "workstation"
            } else {
                "server"
            },
        );
    }
    let isolated = read(state, "ISOLATED");
    let locked = read(state, "LOCKDOWN");
    match (&isolated, &locked) {
        (None, None) => line(&mut o, "state", "NORMAL"),
        _ => {
            if let Some(t) = &isolated {
                line(&mut o, "state", format!("ISOLATED since {t}"));
                line(&mut o, "", "undo: sudo pahara release");
            }
            if let Some(t) = &locked {
                line(&mut o, "state", format!("LOCKED DOWN since {t}"));
                for s in stopped(state) {
                    line(&mut o, "", format!("stopped {s}"));
                }
                line(
                    &mut o,
                    "",
                    "undo: sudo pahara unlock (gives crontabs back, lists what to restart)",
                );
            }
        }
    }
    line(
        &mut o,
        "banned by pahara",
        crate::respond::bans().lines().count().to_string(),
    );
    if let Some(c) = cfg {
        let live = match c.response.live {
            Live::Isolate => {
                let allow = if c.response.isolate_allow_ssh_from.is_empty() {
                    "Tailscale only".to_string()
                } else {
                    format!(
                        "Tailscale and {}",
                        c.response.isolate_allow_ssh_from.join(", ")
                    )
                };
                format!("isolate (SSH from {allow} stays open)")
            }
            Live::Lockdown => format!("lock down: {}", crate::setup::lockdown_summary(c)),
            Live::Email => "email only".into(),
        };
        let owners = if c.owners.is_empty() {
            "none set (logins are learned; sudo pahara owners add USER)".to_string()
        } else {
            c.owners
                .iter()
                .map(|w| format!("{} ({} keys)", w.user, w.keys.len()))
                .collect::<Vec<_>>()
                .join(", ")
        };
        line(&mut o, "owners", owners);
        line(&mut o, "on break-in sign", live);
        let crit = match c.response.on_critical {
            OnCritical::Lockdown => format!("lock down: {}", crate::setup::lockdown_summary(c)),
            OnCritical::Email => "email only".into(),
        };
        line(&mut o, "on critical finding", crit);
    }

    if let Some(c) = cfg
        && c.agents.enabled
    {
        let running = crate::watch::agents::running(&c.agents.spec());
        let frozen = crate::respond::frozen(state);
        let mut v: Vec<String> = running
            .iter()
            .map(|a| format!("{} in {}", a.tool, a.cwd))
            .collect();
        if v.is_empty() {
            v.push("none running".into());
        }
        if !frozen.is_empty() {
            v.push(format!("{} FROZEN (sudo pahara agents)", frozen.len()));
        }
        line(&mut o, "AI agents", v.join("; "));
    }
    o.push_str("\nAlerts\n");
    if let Some(c) = cfg {
        line(&mut o, "email to", c.mail.to.join(", "));
    }
    // alerts wait 15 s to be batched, up to 10 min in a flood: only an older one means trouble
    let fresh = |at: &Option<String>| {
        at.as_deref()
            .and_then(|a| a.parse::<jiff::Timestamp>().ok())
            .is_some_and(|t| jiff::Timestamp::now().as_second() - t.as_second() < 15 * 60)
    };
    match mail_queue(state) {
        (0, _) => line(&mut o, "email", "working (nothing waiting)"),
        (n, oldest) if fresh(&oldest) => line(
            &mut o,
            "email",
            format!("working ({n} alert(s) being sent)"),
        ),
        (n, oldest) => line(
            &mut o,
            "email",
            format!(
                "{n} alert(s) waiting since {}: sending may be failing (sudo pahara test-mail)",
                oldest.unwrap_or_else(|| "?".into())
            ),
        ),
    }
    if let Some(c) = cfg {
        let push: Vec<&str> = [("ntfy", &c.ntfy.url), ("webhook", &c.webhook.url)]
            .iter()
            .filter(|(_, u)| !u.is_empty())
            .map(|(n, _)| *n)
            .collect();
        line(
            &mut o,
            "push",
            if push.is_empty() {
                "none".into()
            } else {
                push.join(", ")
            },
        );
        line(
            &mut o,
            "silence alarm",
            if c.heartbeat.url.is_empty() {
                "not set (advised: heartbeat.url)"
            } else {
                "set"
            },
        );
    }

    o.push_str("\nAudit\n");
    line(
        &mut o,
        "last run",
        read(state, "last-run").unwrap_or_else(|| "never".into()),
    );
    line(
        &mut o,
        "hardening",
        format!(
            "{}/100",
            read(state, "hardening.score").unwrap_or_else(|| "?".into())
        ),
    );
    line(&mut o, "crypto", crate::tls::describe());

    let mut ev: Vec<String> = std::fs::read_dir(state.join("evidence"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path().display().to_string())
        .collect();
    ev.sort();
    if !ev.is_empty() {
        o.push_str("\nEvidence\n");
        for e in ev.iter().rev().take(3) {
            line(&mut o, "", e);
        }
    }
    o
}

/// `pahara agents`: running and frozen agents and their recent commands.
pub fn agents(cfg: &Config, state: &Path, n: usize) -> String {
    let mut o = String::new();
    if !cfg.agents.enabled {
        o += "Agents are not watched (agents.enabled = false).\n";
    }
    let homes: Vec<String> = sys::login_users().into_iter().map(|u| u.2).collect();
    let running = crate::watch::agents::running(&cfg.agents.spec());
    let frozen = crate::respond::frozen(state);
    o += "Running\n";
    if running.is_empty() {
        o += "  none\n";
    }
    for a in &running {
        let ws = crate::watch::agents::Workspace::new(&a.cwd, &homes);
        let stopped = frozen.iter().any(|f| f.agent_pid == a.pid);
        line(
            &mut o,
            &format!("{} (pid {})", a.tool, a.pid),
            format!(
                "{}{}{}",
                a.cwd,
                if ws.broad {
                    "  (a whole home or more: hidden folders and other homes are left out; start agents in a project folder)"
                } else {
                    ""
                },
                if stopped { "  FROZEN" } else { "" }
            ),
        );
    }
    if !frozen.is_empty() {
        o += "\nFrozen (sudo pahara agents resume PID, or kill PID)\n";
        for f in &frozen {
            line(
                &mut o,
                &format!("{} (pid {})", f.tool, f.agent_pid),
                format!("since {}, {} processes", f.at, f.pids.len()),
            );
        }
    }
    let log = sys::read_tail(&state.join("watch/agents.log"), 1 << 20).unwrap_or_default();
    let lines: Vec<&str> = log.lines().collect();
    if !lines.is_empty() {
        o += "\nRecent commands\n";
        for l in &lines[lines.len().saturating_sub(n)..] {
            o += &format!("  {l}\n");
        }
    }
    o
}

/// Resume or kill frozen agents (all, or the one with this pid).
pub fn release_agents(state: &Path, pid: Option<u32>, kill: bool) -> anyhow::Result<String> {
    use rustix::process::Signal;
    let mut list = crate::respond::frozen(state);
    let (hit, keep): (Vec<_>, Vec<_>) = list
        .drain(..)
        .partition(|f| pid.is_none_or(|p| p == f.agent_pid));
    if hit.is_empty() {
        anyhow::bail!(
            "no frozen agent{}",
            pid.map(|p| format!(" with pid {p}")).unwrap_or_default()
        );
    }
    let mut said = vec![];
    for f in &hit {
        let mut n = 0;
        for (i, p) in f.pids.iter().enumerate() {
            // only the process that was frozen, not one that got its pid later
            let start = f.starts.get(i).copied().filter(|t| *t > 0);
            let ok = if kill {
                crate::respond::signal_same(*p, start, Signal::KILL)
            } else {
                crate::respond::signal_same(*p, start, Signal::CONT)
            };
            n += usize::from(ok);
        }
        said.push(format!(
            "{} {} (pid {}): {n} of {} processes",
            if kill { "killed" } else { "resumed" },
            f.tool,
            f.agent_pid,
            f.pids.len()
        ));
    }
    crate::respond::save_frozen(state, &keep)?;
    Ok(said.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_says_normal_or_what_was_stopped() {
        let d = std::env::temp_dir().join(format!("pahara-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("watch")).unwrap();
        let cfg = Config::default();
        let flat = |s: String| s.split_whitespace().collect::<Vec<_>>().join(" ");
        let r = flat(report(Some(&cfg), &d));
        assert!(
            r.contains("NORMAL") && r.contains("on critical finding lock down: "),
            "{r}"
        );
        assert!(r.contains("email working (nothing waiting)"), "{r}");
        std::fs::write(d.join("LOCKDOWN"), "2026-12-18 01:01:35 +06\n").unwrap();
        std::fs::write(
            d.join("stopped-containers"),
            "abc kibo-game-1 kibo\ndef kibo-db-1 kibo\n",
        )
        .unwrap();
        std::fs::write(d.join("crontab.hash"), "* * * * * true\n").unwrap();
        std::fs::write(
            d.join("watch/queue.json"),
            r#"[{"at":"2026-12-18T01:02:00Z","cat":"x","text":"y"},{"at":"2026-12-18T01:01:40Z","cat":"x","text":"z"}]"#,
        )
        .unwrap();
        let r = flat(report(Some(&cfg), &d));
        assert!(r.contains("LOCKED DOWN since 2026-12-18 01:01:35"), "{r}");
        assert!(
            r.contains("stopped containers: kibo-game-1, kibo-db-1"),
            "{r}"
        );
        assert!(r.contains("stopped crontabs of: hash"), "{r}");
        assert!(
            r.contains("2 alert(s) waiting since 2026-12-18T01:01:40Z"),
            "{r}"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }
}
