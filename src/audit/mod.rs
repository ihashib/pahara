//! Scheduled audit: break-in signs, vulnerabilities, hardening score, Docker, below-OS checks,
//! certificates, backups, outside port scan. First run takes a baseline, later runs report changes.
//! Critical findings trigger the configured response.

mod base;
mod extra;
mod harden;
mod vulns;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::config::{Config, OnCritical, Secrets};
use crate::{lockdown, mail, sys};

pub const STATE_DIR: &str = "/var/lib/pahara";

/// Expiry of the first certificate in PEM text (used by the fuzzer and the cert check).
pub fn cert_not_after(pem: &str) -> Option<jiff::Timestamp> {
    extra::not_after(pem)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Run,
    DryRun,
    Accept,
}

/// Saved lists (one item per line) compared against the baseline. The baseline has a manifest of
/// hashes, so a list deleted or edited outside pahara is reported rather than treated as a fresh
/// start.
pub struct Lists {
    base: PathBuf,
    now: PathBuf,
    /// false in a dry run: the baseline isn't written.
    write_base: bool,
}

const MANIFEST: &str = ".manifest";

/// One item per line, with control characters escaped.
pub fn line_safe(s: &str) -> String {
    if !s.chars().any(char::is_control) {
        return s.to_string();
    }
    s.chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn sha256_hex(b: &[u8]) -> String {
    sys::sha256_hex(b)
}

impl Lists {
    fn new(state: &Path, write_base: bool) -> Result<Self> {
        let (base, now) = (state.join("base"), state.join("now"));
        for d in [&base, &now] {
            fs::create_dir_all(d)?;
        }
        Ok(Self {
            base,
            now,
            write_base,
        })
    }

    /// Store the current list; returns it as stored.
    pub fn put(&self, name: &str, items: &BTreeSet<String>) -> BTreeSet<String> {
        let items: BTreeSet<String> = items.iter().map(|i| line_safe(i)).collect();
        let mut text = items.iter().cloned().collect::<Vec<_>>().join("\n");
        text.push('\n');
        let _ = crate::fsutil::write_atomic(&self.now.join(name), text.as_bytes(), 0o600);
        items
    }

    pub fn base(&self, name: &str) -> Option<BTreeSet<String>> {
        sys::read_capped(&self.base.join(name), 64 << 20).map(|t| sys::lines(&t))
    }

    /// Items not in the baseline (everything counts as known if there's no baseline yet).
    pub fn added(&self, name: &str, now: &BTreeSet<String>) -> Vec<String> {
        match self.base(name) {
            Some(b) => now.difference(&b).cloned().collect(),
            None => vec![],
        }
    }

    pub fn gone(&self, name: &str, now: &BTreeSet<String>) -> Vec<String> {
        match self.base(name) {
            Some(b) => b.difference(now).cloned().collect(),
            None => vec![],
        }
    }

    /// Start a baseline for a list that has none (new checks after an upgrade).
    pub fn seed(&self, name: &str) {
        if self.write_base
            && !self.base.join(name).exists()
            && let Some(t) = sys::read_capped(&self.now.join(name), 64 << 20)
        {
            let _ = crate::fsutil::write_atomic(&self.base.join(name), t.as_bytes(), 0o600);
            // only this list's entry: an earlier hand-edited list must stay reported
            if let Some(mut m) = self.manifest() {
                m.insert(name.to_string(), sha256_hex(t.as_bytes()));
                let text: String = m.iter().map(|(n, h)| format!("{h} {n}\n")).collect();
                let _ =
                    crate::fsutil::write_atomic(&self.base.join(MANIFEST), text.as_bytes(), 0o600);
            }
        }
    }

    fn manifest(&self) -> Option<std::collections::BTreeMap<String, String>> {
        sys::read_capped(&self.base.join(MANIFEST), 1 << 20).map(|t| {
            t.lines()
                .filter_map(|l| l.split_once(' '))
                .map(|(h, n)| (n.to_string(), h.to_string()))
                .collect()
        })
    }

    fn write_manifest(&self) {
        let mut m = String::new();
        for e in fs::read_dir(&self.base).into_iter().flatten().flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with('.') {
                continue;
            }
            if let Some(t) = sys::read_capped(&e.path(), 64 << 20) {
                m += &format!("{} {n}\n", sha256_hex(t.as_bytes()));
            }
        }
        let _ = crate::fsutil::write_atomic(&self.base.join(MANIFEST), m.as_bytes(), 0o600);
    }

    /// Short fingerprint of the whole baseline, printed in every report so it's also kept off the
    /// machine.
    pub fn fingerprint(&self) -> String {
        let m = sys::read_capped(&self.base.join(MANIFEST), 1 << 20).unwrap_or_default();
        sha256_hex(m.as_bytes())[..16].to_string()
    }

    /// Lists missing or changed since pahara last wrote them.
    fn tampered(&self) -> Vec<String> {
        let Some(m) = self.manifest() else {
            return vec![];
        };
        let mut out = vec![];
        for (name, hash) in &m {
            match sys::read_capped(&self.base.join(name), 64 << 20) {
                None => out.push(format!("baseline list '{name}' was deleted")),
                Some(t) if &sha256_hex(t.as_bytes()) != hash => {
                    out.push(format!("baseline list '{name}' was changed outside pahara"))
                }
                _ => {}
            }
        }
        out
    }

    /// Make the current lists the baseline (atomic per list); returns the changes per list.
    fn accept_all(&self) -> Result<Vec<String>> {
        let mut changes = vec![];
        for e in fs::read_dir(&self.now)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            let now = sys::read_capped(&e.path(), 64 << 20).unwrap_or_default();
            let was = self.base(&name).unwrap_or_default();
            let cur = sys::lines(&now);
            let added: Vec<&String> = cur.difference(&was).collect();
            let gone: Vec<&String> = was.difference(&cur).collect();
            if self.base.join(&name).exists() && (!added.is_empty() || !gone.is_empty()) {
                changes.push(format!("{name}: {} new, {} gone", added.len(), gone.len()));
                for a in added.iter().take(20) {
                    changes.push(format!("  + {a}"));
                }
                for g in gone.iter().take(20) {
                    changes.push(format!("  - {g}"));
                }
            }
            crate::fsutil::write_atomic(&self.base.join(&name), now.as_bytes(), 0o600)?;
        }
        self.write_manifest();
        Ok(changes)
    }

    fn has_baseline(&self) -> bool {
        self.base.join("keys").exists() || self.base.join(MANIFEST).exists()
    }
}

#[derive(Default)]
pub struct Report {
    /// Root-only intrusion signs; the configured response acts on these.
    pub crit: Vec<String>,
    /// Root-only changes that may be the owner's: emailed, never acted on.
    pub review: Vec<String>,
    pub warn: Vec<String>,
    pub info: Vec<String>,
    /// (id, text): stable id, so new findings can be told from known ones.
    pub vulns: Vec<(String, String)>,
    pub fixes: Vec<String>,
    pub hardening: Option<harden::Score>,
    pub first_run: bool,
    /// Baseline fingerprint for the report.
    pub fingerprint: String,
    pub action: Vec<String>,
}

impl Report {
    pub fn review(&mut self, s: impl Into<String>) {
        self.review.push(s.into());
    }

    pub fn crit(&mut self, s: impl Into<String>) {
        self.crit.push(s.into());
    }

    pub fn warn(&mut self, s: impl Into<String>) {
        self.warn.push(s.into());
    }

    pub fn info(&mut self, s: impl Into<String>) {
        self.info.push(s.into());
    }

    pub fn fix(&mut self, s: impl Into<String>) {
        let s = s.into();
        if !self.fixes.contains(&s) {
            self.fixes.push(s);
        }
    }

    pub fn vuln(&mut self, id: impl Into<String>, text: impl Into<String>) {
        self.vulns.push((id.into(), text.into()));
    }

    pub fn text(&self, host: &str, when: &str, state: &Path) -> String {
        let mut o = format!("Security audit, {host}, {when}\n\n");
        // plain summary first, details below
        let short = if !self.crit.is_empty() {
            "In short: proven signs of a break-in were found (listed under CRITICAL). Treat the machine as broken \
             into: see \"If it wasn't you\" in the manual."
                .to_string()
        } else if !self.review.is_empty() {
            format!(
                "In short: no break-in signs, but {} only root can make happened since the last audit (listed under \
                 NEEDS YOUR CHECK). If they were yours: sudo pahara audit --accept. If not, look into them.",
                if self.review.len() == 1 {
                    "1 change".to_string()
                } else {
                    format!("{} changes", self.review.len())
                }
            )
        } else if !self.warn.is_empty() {
            format!(
                "In short: no break-in signs and nothing to check. {} could be safer; each is listed below with how \
                 to fix it.",
                if self.warn.len() == 1 {
                    "1 thing".to_string()
                } else {
                    format!("{} things", self.warn.len())
                }
            )
        } else {
            "In short: all clear. No break-in signs, nothing to check, no warnings.".to_string()
        };
        o += &crate::watch::explain::wrap(&short, 76, "");
        o += "\n\n";
        if let Some(since) = sys::read_capped(&state.join("LOCKDOWN"), 200) {
            o += &format!(
                "!! The machine is still in lockdown since {}.\n\n",
                since.trim()
            );
        }
        let list = |o: &mut String, title: String, items: &[String]| {
            *o += &title;
            *o += "\n";
            for i in items {
                *o += &format!(" - {i}\n");
            }
            *o += "\n";
        };
        list(
            &mut o,
            format!("CRITICAL: proven break-in signs ({})", self.crit.len()),
            &self.crit,
        );
        list(
            &mut o,
            format!(
                "NEEDS YOUR CHECK: changes only root can make ({}). If they were yours: sudo pahara audit --accept",
                self.review.len()
            ),
            &self.review,
        );
        list(
            &mut o,
            format!("WARNINGS ({})", self.warn.len()),
            &self.warn,
        );
        let shown: Vec<String> = self.vulns.iter().take(60).map(|(_, t)| t.clone()).collect();
        list(
            &mut o,
            format!(
                "OPEN VULNERABILITIES ({}, each has a fix)",
                self.vulns.len()
            ),
            &shown,
        );
        if let Some(h) = &self.hardening {
            let fails: Vec<String> = h
                .fails
                .iter()
                .map(|(n, how)| format!("{n}: {how}"))
                .chain(h.unchecked.iter().map(|u| format!("NOT CHECKED: {u}")))
                .collect();
            let prev = h
                .previous
                .map(|p| format!(" (last time {p})"))
                .unwrap_or_default();
            list(
                &mut o,
                format!("HARDENING: {}/100{prev}, {} to fix", h.score, h.fails.len()),
                &fails,
            );
        }
        let fixes = if self.fixes.is_empty() {
            vec!["nothing to do".to_string()]
        } else {
            self.fixes.clone()
        };
        list(&mut o, "SUGGESTED FIXES".into(), &fixes);
        list(&mut o, "INFO".into(), &self.info);
        if !self.action.is_empty() {
            list(&mut o, "ACTION TAKEN".into(), &self.action);
        }
        if !self.fingerprint.is_empty() {
            o += &format!(
                "\nBaseline fingerprint: {} (it changes only when you accept; a change you did not make means the baseline was touched)\n",
                self.fingerprint
            );
        }
        o
    }
}

pub struct Ctx<'a> {
    pub cfg: &'a Config,
    pub state: PathBuf,
    pub lists: Lists,
    pub mode: Mode,
}

/// Run the audit and return the report. Emails and acts only in `Mode::Run`.
pub fn run(cfg: &Config, secrets: Option<&Secrets>, state: &Path, mode: Mode) -> Result<String> {
    fs::create_dir_all(state)?;
    let lists = Lists::new(state, mode != Mode::DryRun)?;
    let ctx = Ctx {
        cfg,
        state: state.to_path_buf(),
        lists,
        mode,
    };
    let mut r = Report::default();

    // a deleted or hand-edited baseline list would silently make its changes "normal"
    for t in ctx.lists.tampered() {
        r.review(format!(
            "{t} (root's doing: check it, then sudo pahara audit --accept)"
        ));
    }
    if ctx.lists.has_baseline() && ctx.lists.manifest().is_none() {
        // old baselines without a manifest: create one now
        if mode != Mode::DryRun {
            ctx.lists.write_manifest();
        }
    }
    // keys and startup files come and go: keep their watches current
    if mode == Mode::Run
        && sys::has("auditctl")
        && Path::new("/etc/audit/rules.d").is_dir()
        && let Err(e) = crate::homes::refresh()
    {
        r.info(format!("home folder watches not refreshed: {e:#}"));
    }
    // the command and kernel-module rules must stay loaded: put back any that are missing
    if mode == Mode::Run && sys::has("auditctl") {
        let back = crate::homes::reload_base();
        if !back.is_empty() {
            r.warn(format!(
                "pahara's audit rules were not loaded (command recording was off) and were loaded again: {}",
                back.join("; ")
            ));
        }
    }
    base::snapshot_and_compare(&ctx, &mut r);
    if mode == Mode::Accept {
        let changes = ctx.lists.accept_all()?;
        let mut out = String::from("Baseline taken: the current state is the new normal.\n");
        if !changes.is_empty() {
            out += "\nAccepted as normal:\n";
            for c in changes {
                out += &format!("{c}\n");
            }
        }
        return Ok(out);
    }
    if !ctx.lists.has_baseline() {
        r.first_run = true;
        if mode == Mode::DryRun {
            r.info("no baseline yet (a dry run saves nothing): the first real run takes it");
        } else {
            ctx.lists.accept_all()?;
            r.info("first run: baseline taken; later runs report changes against it");
        }
    }
    vulns::check(&ctx, &mut r);
    harden::check(&ctx, &mut r);
    extra::docker(&ctx, &mut r);
    extra::certificates(&ctx, &mut r);
    extra::backups(&ctx, &mut r);
    extra::outside_scan(&ctx, &mut r);
    base::info(&ctx, &mut r);

    use crate::watch::explain::marker;
    let host = sys::hostname();
    let when = jiff::Zoned::now().strftime("%F %T %Z").to_string();
    if mode == Mode::Run && !r.crit.is_empty() && !state.join("LOCKDOWN").exists() {
        match cfg.response.on_critical {
            OnCritical::Lockdown => {
                // warn first: a local file hand-over, so it can't hold up the lockdown; the
                // analyzer sends it while the lockdown runs
                let warn = (
                    format!("{} [{host}] Audit: CRITICAL, locking down", marker(0)),
                    format!(
                        "The nightly audit found:\n{}\n\nLocking down now. It stops: {}\nThe full report follows.\n",
                        r.crit
                            .iter()
                            .map(|c| format!("  - {c}"))
                            .collect::<Vec<_>>()
                            .join("\n"),
                        crate::setup::lockdown_summary(cfg)
                    ),
                );
                let _ = crate::watch::spool::hand_over(Some(&warn));
                r.action = lockdown::lock(cfg, state)
            }
            OnCritical::Email => r.action = vec!["none (response.on_critical = email)".into()],
        }
        r.action.push("to look: log in, then pahara audit --dry-run; when safe: pahara audit --accept, pahara unlock".into());
    }
    r.fingerprint = ctx.lists.fingerprint();
    let text = r.text(&host, &when, state);

    sys::syslog(
        "pahara-audit",
        5,
        &format!(
            "audit: {} critical, {} to check, {} warnings, {} open vulnerabilities",
            r.crit.len(),
            r.review.len(),
            r.warn.len(),
            r.vulns.len()
        ),
    );
    for c in &r.crit {
        sys::syslog("pahara-audit", 2, &format!("CRITICAL: {c}"));
    }
    for w in &r.warn {
        sys::syslog("pahara-audit", 4, &format!("warning: {w}"));
    }
    if mode == Mode::Run {
        let _ = crate::fsutil::write_atomic(
            &state.join("last-run"),
            format!(
                "{when}: {} critical, {} warnings\n",
                r.crit.len(),
                r.warn.len()
            )
            .as_bytes(),
            0o600,
        );
        // warnings are only re-sent when they change or weekly, so a standing warning doesn't
        // become daily noise
        let warn_key = sys::sha256_hex(r.warn.join("\n").as_bytes())[..32].to_string();
        let today = jiff::Timestamp::now().as_second() / 86_400;
        let last = sys::read_capped(&state.join("last-warnings"), 256).unwrap_or_default();
        let (last_key, last_day) = last.split_once(' ').unwrap_or(("", "0"));
        let warn_due = !r.warn.is_empty()
            && (last_key != warn_key || today - last_day.trim().parse::<i64>().unwrap_or(0) >= 7);
        // every audit emails its result, including all clear
        use crate::watch::explain::ALL_CLEAR;
        let n = |k: usize, one: &str, many: &str| {
            if k == 1 {
                format!("1 {one}")
            } else {
                format!("{k} {many}")
            }
        };
        let subject = if !r.crit.is_empty() {
            format!(
                "{} [{host}] Audit: CRITICAL ({})",
                marker(0),
                n(r.crit.len(), "finding", "findings")
            )
        } else if !r.review.is_empty() {
            format!(
                "{} [{host}] Audit: {} to check",
                marker(2),
                n(r.review.len(), "change", "changes")
            )
        } else if !r.warn.is_empty() {
            format!(
                "{} [{host}] Audit: {}{}",
                marker(3),
                n(r.warn.len(), "warning", "warnings"),
                if warn_due { "" } else { " (unchanged)" }
            )
        } else {
            format!("{ALL_CLEAR} [{host}] Audit: all clear")
        };
        // kept for `pahara report`
        let _ = crate::fsutil::write_atomic(
            &state.join("last-report.txt"),
            format!("{subject}\n\n{text}").as_bytes(),
            0o600,
        );
        let mail = Some((subject, text.clone()));
        // The analyzer normally sends the report and pings the heartbeat, so root never reads a
        // server reply. Reports it never picked up (down for two hours) are sent here.
        for h in crate::watch::spool::stale(
            Path::new(crate::watch::spool::DIR),
            std::time::Duration::from_secs(2 * 3600),
        ) {
            if let (Some(s), Some((subj, body))) = (secrets, &h.mail) {
                let _ = mail::send(&cfg.mail, s, &format!("{subj} (delayed)"), body);
            }
        }
        let handed = crate::watch::spool::hand_over(mail.as_ref()).is_ok();
        // include a report that failed to send earlier
        let unsent = state.join("unsent-report.txt");
        if handed && let Some(old) = sys::read_capped(&unsent, 4 << 20) {
            let (subj, body) = old.split_once('\n').unwrap_or(("security report", &old));
            if crate::watch::spool::hand_over(Some(&(
                format!("{subj} (delayed)"),
                body.to_string(),
            )))
            .is_ok()
            {
                let _ = std::fs::remove_file(&unsent);
            }
        }
        if handed {
            if warn_due {
                let _ = crate::fsutil::write_atomic(
                    &state.join("last-warnings"),
                    format!("{warn_key} {today}\n").as_bytes(),
                    0o600,
                );
            }
        } else {
            let mut mailed_ok = true;
            // send a previously failed report first
            let unsent = state.join("unsent-report.txt");
            if let (Some(s), Some(old)) = (secrets, sys::read_capped(&unsent, 4 << 20)) {
                let (subj, body) = old.split_once('\n').unwrap_or(("security report", &old));
                if mail::send(&cfg.mail, s, &format!("{subj} (delayed)"), body).is_ok() {
                    let _ = std::fs::remove_file(&unsent);
                }
            }
            if let Some((subject, body)) = &mail {
                let sent = match secrets {
                    Some(s) => mail::send(&cfg.mail, s, subject, body)
                        .inspect_err(|e| eprintln!("pahara: the audit email failed: {e:#}"))
                        .is_ok(),
                    None => {
                        eprintln!("pahara: no secrets; the audit email was not sent");
                        false
                    }
                };
                if sent {
                    if warn_due {
                        let _ = crate::fsutil::write_atomic(
                            &state.join("last-warnings"),
                            format!("{warn_key} {today}\n").as_bytes(),
                            0o600,
                        );
                    }
                } else {
                    mailed_ok = false;
                    let _ = crate::fsutil::write_atomic(
                        &unsent,
                        format!("{subject}\n{body}").as_bytes(),
                        0o600,
                    );
                }
            }
            // the heartbeat is pinged only once the report is out, so a failed email lets it alert
            if mailed_ok && !cfg.heartbeat.audit_url.is_empty() {
                let _ = sys::ping(&cfg.heartbeat.audit_url);
            }
        }
    }
    Ok(text)
}
