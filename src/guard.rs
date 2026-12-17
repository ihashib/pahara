//! Owner confirmation for removing or disabling pahara: a one-time code sent to the alert email, or
//! the recovery code from setup. The email is sent either way, so failed attempts are reported.
//!
//! Root can always kill processes or delete files. This covers pahara's own off-switches; other
//! stops trigger `stopped` via ExecStopPost, and the off-machine heartbeat catches the rest.

use std::io::{BufRead, Write};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::config::{CONFIG_PATH, Config, SECRETS_PATH, Secrets};
use crate::sys::{self, run, secs};

/// sha256 of the recovery code (root only).
pub const RECOVERY: &str = "/etc/pahara/recovery";
/// Unix time until which a stop/removal is approved.
pub const AUTHORIZED: &str = "/run/pahara-authorized";
const WINDOW: u64 = 600;

fn random(n: usize) -> Result<Vec<u8>> {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    let mut b = vec![0u8; n];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| anyhow::anyhow!("no random numbers from the system"))?;
    Ok(b)
}

/// 8 random digits (rejection sampling, no bias).
fn digits(n: usize) -> Result<String> {
    let mut out = String::new();
    while out.len() < n {
        for b in random(16)? {
            if b < 250 && out.len() < n {
                out.push(char::from(b'0' + b % 10));
            }
        }
    }
    Ok(out)
}

/// 20 chars without look-alikes (0/O, 1/I/L), groups of 5.
fn recovery_code() -> Result<String> {
    const SET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    let mut c = String::new();
    while c.chars().filter(|x| *x != '-').count() < 20 {
        for b in random(32)? {
            // 31 symbols: 248 = 8 * 31, so redraw 248..255
            if b < 248 && c.chars().filter(|x| *x != '-').count() < 20 {
                if c.len() % 6 == 5 {
                    c.push('-');
                }
                c.push(char::from(SET[usize::from(b) % SET.len()]));
            }
        }
    }
    Ok(c)
}

fn normalize(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn hash(s: &str) -> String {
    sys::sha256_hex(normalize(s).as_bytes())
}

/// Create a recovery code if none exists; store only its hash; return it to show once.
pub fn make_recovery() -> Result<Option<String>> {
    if Path::new(RECOVERY).exists() {
        return Ok(None);
    }
    let code = recovery_code()?;
    crate::fsutil::write_atomic(
        Path::new(RECOVERY),
        format!("{}\n", hash(&code)).as_bytes(),
        0o600,
    )?;
    Ok(Some(code))
}

fn now() -> u64 {
    jiff::Timestamp::now().as_second().max(0) as u64
}

/// Approved with a code in the last 10 minutes.
pub fn authorized() -> bool {
    sys::read_capped(Path::new(AUTHORIZED), 64)
        .and_then(|t| t.trim().parse::<u64>().ok())
        .is_some_and(|until| until > now())
}

/// Approve stops for 10 minutes (after a code, or when setup rolls back its own start).
pub fn approve() -> Result<()> {
    crate::fsutil::write_atomic(
        Path::new(AUTHORIZED),
        format!("{}\n", now() + WINDOW).as_bytes(),
        0o600,
    )
}

/// Who's asking: sudo user, tty, SSH client.
fn who() -> String {
    let user = std::env::var("SUDO_USER").unwrap_or_else(|_| "root".into());
    let from = std::env::var("SSH_CONNECTION")
        .ok()
        .and_then(|c| c.split_whitespace().next().map(String::from))
        .map(|ip| format!(" from {ip}"))
        .unwrap_or_default();
    let tty = run("tty", &[], secs(5)).stdout.trim().to_string();
    format!(
        "{user}{from}, terminal {}",
        if tty.is_empty() { "none" } else { &tty }
    )
}

fn mail_settings() -> Option<(Config, Secrets)> {
    let c = Config::load(Path::new(CONFIG_PATH)).ok()?;
    let s = Secrets::load(Path::new(SECRETS_PATH)).ok()?;
    (!c.mail.to.is_empty()).then_some((c, s))
}

fn send(cfg: &(Config, Secrets), subject: &str, body: &str) -> Result<()> {
    crate::mail::send(&cfg.0.mail, &cfg.1, subject, body)
}

/// Ask the owner before `what`: emailed code or recovery code, typed on this terminal. Ok means
/// approved for 10 minutes. Ok right away if pahara was never set up.
pub fn confirm(what: &str) -> Result<()> {
    if authorized() {
        return Ok(());
    }
    let mail = mail_settings();
    let recovery = sys::read_capped(Path::new(RECOVERY), 256).map(|t| t.trim().to_string());
    if mail.is_none() && recovery.is_none() {
        // never set up: nothing to guard
        return Ok(());
    }
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .context("this needs a person at a terminal (a code is sent to the alert email)")?;
    let host = sys::hostname();
    let asker = who();
    let code = digits(8)?;
    let sent = match &mail {
        Some(m) => send(
            m,
            &format!("[{host}] pahara: code to {what}"),
            &format!(
                "Someone asked to {what} on {host}: {asker}, at {}.\n\nThe code is: {code}\n\nIt works for 10 minutes, 3 tries.\n\nIF THIS WAS NOT YOU: someone with root on {host} is trying to {what}. Do not share the code. Treat the machine as broken into: log in from the provider's console, look at sudo pahara alerts, and plan to rebuild it.\n",
                jiff::Zoned::now().strftime("%F %T %Z")
            ),
        ),
        None => Err(anyhow::anyhow!("no mail settings")),
    };
    match &sent {
        Ok(()) => writeln!(
            tty,
            "A code was sent to {}.",
            mail.as_ref()
                .map(|m| m.0.mail.to.join(", "))
                .unwrap_or_default()
        )?,
        Err(e) => writeln!(
            tty,
            "The code could not be emailed ({e:#}). Use the recovery code from setup instead."
        )?,
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(WINDOW);
    let mut input = std::io::BufReader::new(tty.try_clone()?);
    for _ in 0..3 {
        write!(tty, "Code from the email (or the recovery code): ")?;
        tty.flush()?;
        let mut line = String::new();
        input.read_line(&mut line)?;
        if std::time::Instant::now() > deadline {
            bail!("the code ran out (10 minutes); ask again");
        }
        let typed = normalize(&line);
        let by_mail = sent.is_ok() && !typed.is_empty() && typed == code;
        let by_recovery = recovery
            .as_deref()
            .is_some_and(|h| !typed.is_empty() && hash(&typed) == h);
        if by_mail || by_recovery {
            approve()?;
            sys::syslog(
                "pahara",
                4,
                &format!(
                    "approved with {}: {what} ({asker})",
                    if by_mail {
                        "the emailed code"
                    } else {
                        "the recovery code"
                    }
                ),
            );
            return Ok(());
        }
        writeln!(tty, "Wrong code.")?;
    }
    sys::syslog(
        "pahara",
        2,
        &format!("3 wrong codes: {what} refused ({asker})"),
    );
    if let Some(m) = &mail {
        let _ = send(
            m,
            &format!("[{host}] pahara: 3 wrong codes, {what} refused"),
            &format!(
                "Someone tried to {what} on {host} and gave 3 wrong codes: {asker}.\nIf this was not you, treat the machine as broken into.\n"
            ),
        );
    }
    bail!("3 wrong codes: nothing was done")
}

/// `pahara stopped UNIT`, run by systemd as root (ExecStopPost=+). Emails the owner unless the stop
/// was approved, the system is shutting down, or it's a restart.
pub fn stopped(unit: &str) {
    if authorized() {
        return;
    }
    let state = run("systemctl", &["is-system-running"], secs(10)).stdout;
    if state.trim() == "stopping" {
        return;
    }
    // a restart queues a start job for the same unit
    let jobs = run("systemctl", &["list-jobs", "--no-legend"], secs(10)).stdout;
    if jobs
        .lines()
        .any(|l| l.contains(unit) && l.contains("start"))
    {
        return;
    }
    let result = std::env::var("SERVICE_RESULT").unwrap_or_default();
    let how = format!(
        "{} {}",
        std::env::var("EXIT_CODE").unwrap_or_default(),
        std::env::var("EXIT_STATUS").unwrap_or_default()
    );
    let host = sys::hostname();
    // clean stop = someone turned it off; anything else gets restarted by systemd
    let (title, what) = if result == "success" {
        (
            "PAHARA WAS STOPPED",
            "stopped, and nobody confirmed it with a code",
        )
    } else {
        (
            "PAHARA WAS KILLED OR CRASHED",
            "ended abnormally (systemd starts it again in 10 s)",
        )
    };
    sys::syslog("pahara", 2, &format!("{unit} {what} ({result}: {how})"));
    if let Some(m) = mail_settings() {
        let _ = send(
            &m,
            &format!("[{host}] {title}: {unit}"),
            &format!(
                "{unit} on {host} {what}, at {} ({result}: {}).\n\nIf this was not you, someone with root may be switching pahara off: treat the machine as broken into.\nIf it was you: sudo systemctl start {unit} (to switch pahara off on purpose: sudo pahara setup --remove, which asks for a code).\n",
                jiff::Zoned::now().strftime("%F %T %Z"),
                how.trim()
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_random_and_well_formed() {
        let a = digits(8).unwrap();
        assert!(a.len() == 8 && a.chars().all(|c| c.is_ascii_digit()), "{a}");
        let r = recovery_code().unwrap();
        assert_eq!(r.len(), 23, "{r}");
        assert_eq!(r.matches('-').count(), 3, "{r}");
        assert!(!r.contains(['0', 'O', '1', 'I', 'L']), "{r}");
        assert_ne!(recovery_code().unwrap(), r);
        // spaces, dashes and case don't matter
        assert_eq!(hash(&r.to_lowercase().replace('-', " ")), hash(&r));
    }
}
