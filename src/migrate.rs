//! Import /etc/server-audit.conf (KEY="value" lines). Parsed as data, never executed: quotes and
//! escapes are handled, `$(...)` stays literal text.

use std::collections::BTreeMap;

use crate::config::{Config, Every, Live, OnCritical, Secrets};

pub struct Migrated {
    pub config: Config,
    pub secrets: Secrets,
    /// Things to review: dropped settings, unreadable values, guesses.
    pub notes: Vec<String>,
}

/// KEY=value pairs from a shell-style file: "double" (\" \\ \$ \` escapes), 'single' (incl. '\''),
/// bare words, comments, `export KEY=...`.
pub fn parse_shell_assignments(text: &str) -> (BTreeMap<String, String>, Vec<String>) {
    let mut out = BTreeMap::new();
    let mut bad = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((key, rest)) = line.split_once('=') else {
            bad.push(format!("line {}: not KEY=value, skipped", n + 1));
            continue;
        };
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            bad.push(format!(
                "line {}: '{key}' is not a setting name, skipped",
                n + 1
            ));
            continue;
        }
        match value(rest) {
            Some(v) => {
                out.insert(key.to_string(), v);
            }
            None => bad.push(format!(
                "line {}: {key} has an unclosed quote, skipped",
                n + 1
            )),
        }
    }
    (out, bad)
}

fn value(s: &str) -> Option<String> {
    let mut v = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => match chars.next()? {
                        e @ ('"' | '\\' | '$' | '`') => v.push(e),
                        '\n' => {}
                        e => {
                            v.push('\\');
                            v.push(e);
                        }
                    },
                    o => v.push(o),
                }
            },
            '\'' => loop {
                match chars.next()? {
                    '\'' => break,
                    o => v.push(o),
                }
            },
            '\\' => v.push(chars.next().unwrap_or('\\')),
            c if c.is_whitespace() => break, // end of the value; the rest is a comment or junk
            '#' if v.is_empty() => break,
            o => v.push(o),
        }
    }
    Some(v)
}

fn words(s: &str) -> Vec<String> {
    s.split(|c: char| c.is_whitespace() || c == ',')
        .filter(|w| !w.is_empty())
        .map(String::from)
        .collect()
}

fn yes(s: &str) -> Option<bool> {
    match s.to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" | "on" => Some(true),
        "no" | "false" | "0" | "off" | "" => Some(false),
        _ => None,
    }
}

/// hours were written as "01": base 10, not octal
fn num<T: std::str::FromStr>(s: &str) -> Option<T> {
    let t = s.trim_start_matches('0');
    if t.is_empty() {
        "0".parse().ok()
    } else {
        t.parse().ok()
    }
}

pub fn from_shell(text: &str) -> Migrated {
    let (kv, mut notes) = parse_shell_assignments(text);
    let mut c = Config::default();
    let mut secrets = Secrets::default();
    let mut used = std::collections::BTreeSet::new();
    let mut get = |k: &str| -> Option<String> {
        used.insert(k.to_string());
        kv.get(k).cloned()
    };
    macro_rules! set_num {
        ($key:literal, $field:expr) => {
            if let Some(v) = get($key).filter(|v| !v.is_empty()) {
                match num(&v) {
                    Some(n) => $field = n,
                    None => notes.push(format!(
                        "{}: '{}' is not a number; kept the default",
                        $key, v
                    )),
                }
            }
        };
    }
    macro_rules! set_bool {
        ($key:literal, $field:expr) => {
            if let Some(v) = get($key) {
                match yes(&v) {
                    Some(b) => $field = b,
                    None => {
                        notes.push(format!("{}: '{}' is not yes/no; kept the default", $key, v))
                    }
                }
            }
        };
    }
    macro_rules! set_list {
        ($key:literal, $field:expr) => {
            if let Some(v) = get($key) {
                $field = words(&v);
            }
        };
    }
    macro_rules! set_ports {
        ($key:literal, $field:expr) => {
            if let Some(v) = get($key) {
                let mut ports = vec![];
                for w in words(&v) {
                    match w.parse::<u16>() {
                        Ok(p) if p > 0 => ports.push(p),
                        _ => notes.push(format!("{}: '{}' is not a port; left out", $key, w)),
                    }
                }
                if !v.trim().is_empty() {
                    $field = ports;
                }
            }
        };
    }

    if let Some(v) = get("SMTP_URL") {
        c.mail.smtp_url = v;
    }
    if let Some(v) = get("SMTP_USER") {
        c.mail.username = v;
    }
    if let Some(v) = get("MAIL_FROM") {
        c.mail.from = v;
    }
    set_list!("MAIL_TO", c.mail.to);
    if let Some(v) = get("SMTP_PASS") {
        secrets.smtp_password = v;
    }

    if let Some(v) = get("AUDIT_SCHEDULE") {
        c.schedule.every = match v.as_str() {
            "weekly" => Every::Weekly,
            "monthly" => Every::Monthly,
            "daily" | "" => Every::Daily,
            o => {
                notes.push(format!("AUDIT_SCHEDULE: '{o}' unknown; using daily"));
                Every::Daily
            }
        };
    }
    if let Some(v) = get("AUDIT_DAY") {
        c.schedule.day = v;
    }
    set_num!("AUDIT_HOUR", c.schedule.hour);
    if let Some(v) = get("AUDIT_TZ") {
        c.schedule.timezone = v;
    }
    set_num!("SSH_FAIL_WARN", c.thresholds.ssh_fail_warn);
    set_list!("VULN_SCAN_PATHS", c.scan.vuln_paths);

    set_num!("ALERTS_PER_DAY", c.alerts.per_day);
    set_num!("DIGEST_HOUR", c.alerts.digest_hour);
    set_bool!("KNOWN_LOGIN_ALERT", c.alerts.known_login_alert);

    if let Some(v) = get("ON_CRITICAL") {
        c.response.on_critical = match v.as_str() {
            "poweroff" => {
                notes.push("ON_CRITICAL: power off was removed (it could reboot-loop the machine); using lockdown".into());
                OnCritical::Lockdown
            }
            "email" => OnCritical::Email,
            "lockdown" | "" => OnCritical::Lockdown,
            o => {
                notes.push(format!("ON_CRITICAL: '{o}' unknown; using lockdown"));
                OnCritical::Lockdown
            }
        };
    }
    set_bool!("LOCKDOWN_STOP_DOCKER", c.lockdown.stop_docker);
    set_list!("LOCKDOWN_KILL_NAMES", c.lockdown.kill_names);
    set_list!("LOCKDOWN_STOP_UNITS", c.lockdown.stop_units);
    set_ports!("LOCKDOWN_KILL_PORTS", c.lockdown.kill_ports);
    set_list!("LOCKDOWN_KILL_PATTERNS", c.lockdown.kill_patterns);
    set_list!("LOCKDOWN_CRONTAB_USERS", c.lockdown.crontab_users);

    if let Some(v) = get("HEARTBEAT_URL") {
        c.heartbeat.url = v;
    }
    set_num!("HEARTBEAT_MIN", c.heartbeat.every_minutes);
    if let Some(v) = get("HEARTBEAT_AUDIT_URL") {
        c.heartbeat.audit_url = v;
    }
    if let Some(v) = get("REMOTE_SYSLOG") {
        c.remote_syslog.target = v;
    }
    set_bool!("REMOTE_SYSLOG_TLS", c.remote_syslog.tls);

    set_bool!("DECOYS", c.decoys.enabled);
    set_num!("DECOY_COUNT", c.decoys.count);
    set_bool!("DECOY_IN_HOMES", c.decoys.in_homes);
    set_list!("DECOY_FILES", c.decoys.files);
    if let Some(v) = get("DECOY_IGNORE_EXE") {
        let all = words(&v);
        let (full, names): (Vec<_>, Vec<_>) = all.into_iter().partition(|w| w.starts_with('/'));
        if !names.is_empty() {
            notes.push(format!("DECOY_IGNORE_EXE: names without a path are no longer allowed (a renamed program could pass): dropped {}", names.join(" ")));
        }
        c.decoys.ignore_exe = full;
    }

    if let Some(v) = get("LIVE_RESPONSE") {
        c.response.live = match v.as_str() {
            "lockdown" => Live::Lockdown,
            "email" => Live::Email,
            "isolate" | "" => Live::Isolate,
            o => {
                notes.push(format!("LIVE_RESPONSE: '{o}' unknown; using isolate"));
                Live::Isolate
            }
        };
    }
    set_bool!("LIVE_END_SESSION", c.response.end_session);
    set_list!("ISOLATE_ALLOW_SSH_FROM", c.response.isolate_allow_ssh_from);
    set_list!("OUTSIDE_SCAN_TARGETS", c.scan.outside_targets);
    set_ports!("OUTSIDE_SCAN_PORTS", c.scan.outside_ports);

    set_bool!("AUTOBAN", c.autoban.enabled);
    set_num!("AUTOBAN_HOURS", c.autoban.hours);
    set_num!("AUTOBAN_SSH_FAILS", c.autoban.ssh_fails);
    set_num!("AUTOBAN_SCAN_PORTS", c.autoban.scan_ports);
    set_list!("AUTOBAN_WEB_LOGS", c.autoban.web_logs);
    set_num!("AUTOBAN_WEB_HITS", c.autoban.web_hits);
    set_list!("AUTOBAN_NEVER", c.autoban.never);
    set_bool!("OUTBOUND", c.outbound.enabled);
    set_num!("OUTBOUND_LEARN_DAYS", c.outbound.learn_days);
    set_bool!("USB_ALERTS", c.usb.alerts);

    set_list!("CERT_HOSTS", c.certs.hosts);
    set_list!("CERT_FILES", c.certs.files);
    set_num!("CERT_WARN_DAYS", c.certs.warn_days);
    set_list!("BACKUP_PATHS", c.backups.paths);
    set_num!("BACKUP_MAX_AGE_HOURS", c.backups.max_age_hours);
    if let Some(v) = get("BACKUP_CHECK_CMD").filter(|v| !v.is_empty()) {
        c.backups.check_command = v.split_whitespace().map(String::from).collect();
        notes.push("BACKUP_CHECK_CMD: now a program and its arguments, run without a shell; check backups.check_command".into());
    }

    set_num!("NET_TX_MB_HOUR", c.thresholds.net_tx_mb_hour);
    set_num!("NET_RX_MB_HOUR", c.thresholds.net_rx_mb_hour);
    set_num!("LOAD_MINUTES", c.thresholds.load_minutes);
    set_num!("DISK_PCT", c.thresholds.disk_pct);
    set_num!("DISK_GROW_GB_HOUR", c.thresholds.disk_grow_gb_hour);
    set_ports!("SUSPECT_PORTS", c.thresholds.suspect_ports);

    for k in kv.keys().filter(|k| !used.contains(*k)) {
        notes.push(format!("{k}: not used any more; dropped"));
    }
    Migrated {
        config: c,
        secrets,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quoting() {
        let (kv, bad) = parse_shell_assignments(
            "# comment\nA=\"x y\"\nB='it'\\''s'\nC=bare # trailing\nexport D=\"q\\\"uote \\$HOME\"\nE=\nbad line\nF=\"open\n",
        );
        assert_eq!(kv["A"], "x y");
        assert_eq!(kv["B"], "it's");
        assert_eq!(kv["C"], "bare");
        assert_eq!(kv["D"], "q\"uote $HOME");
        assert_eq!(kv["E"], "");
        assert!(!kv.contains_key("F"));
        assert_eq!(bad.len(), 2, "{bad:?}");
    }

    #[test]
    fn command_substitution_stays_text() {
        let (kv, _) = parse_shell_assignments("X=\"$(rm -rf /)\"\n");
        assert_eq!(kv["X"], "$(rm -rf /)");
    }

    #[test]
    fn a_real_shell_config_migrates() {
        let m = from_shell(
            r#"SMTP_URL="smtps://smtp.gmail.com:465"
SMTP_USER='me@example.com'
SMTP_PASS='p$ss'\''word'
MAIL_TO="me@example.com"
AUDIT_HOUR=01
AUDIT_TZ="Asia/Dhaka"
LOCKDOWN_KILL_PORTS="3000 3001"
LOCKDOWN_CRONTAB_USERS="hash"
DECOY_IGNORE_EXE="/usr/bin/rsync restic"
AUTOBAN_NEVER="203.0.113.7 198.51.100.0/24"
ISOLATE_ALLOW_SSH_FROM="203.0.113.5"
BACKUP_CHECK_CMD="restic -r /srv/r check"
MAX_MAILS_PER_DAY=150
"#,
        );
        let c = &m.config;
        assert_eq!(m.secrets.smtp_password, "p$ss'word");
        assert_eq!(c.schedule.hour, 1);
        assert_eq!(c.lockdown.kill_ports, vec![3000, 3001]);
        assert_eq!(c.decoys.ignore_exe, vec!["/usr/bin/rsync"]);
        assert_eq!(
            c.backups.check_command,
            vec!["restic", "-r", "/srv/r", "check"]
        );
        assert_eq!(c.autoban.never.len(), 2);
        // needs a way back in, otherwise a machine without Tailscale (CI) reports isolation as a
        // problem
        assert_eq!(c.response.isolate_allow_ssh_from, vec!["203.0.113.5"]);
        assert!(c.problems().is_empty(), "{:?}", c.problems());
        let notes = m.notes.join("\n");
        assert!(notes.contains("MAX_MAILS_PER_DAY"), "{notes}");
        assert!(notes.contains("restic"), "{notes}");
    }
}
