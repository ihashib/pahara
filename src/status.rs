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

    o.push_str("\nAlerts\n");
    if let Some(c) = cfg {
        line(&mut o, "email to", c.mail.to.join(", "));
    }
    match mail_queue(state) {
        (0, _) => line(&mut o, "email", "working (nothing waiting)"),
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
