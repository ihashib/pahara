//! Alert tiers: alerts are emailed in batches (every 15 s, or 10 min while more than 6 emails went
//! out in the last hour); everything else goes into a daily digest.
//!
//! Break-in signs, logins, account and file changes, kernel events, serious commands and pahara's
//! health are never moved to the digest. Noisy kinds are capped per day.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::config::{Config, Secrets};
use crate::{mail, sys};

#[derive(Serialize, Deserialize)]
struct Line {
    at: String,
    cat: String,
    text: String,
}

/// An alert waiting to be emailed. `subject` set: a separate urgent email.
#[derive(Serialize, Deserialize, Clone, Debug)]
struct Item {
    at: String,
    cat: String,
    text: String,
    #[serde(default)]
    subject: Option<String>,
    /// Already pushed to the other channels (don't push again on email retry).
    #[serde(default)]
    pushed: bool,
}

pub struct Tiers {
    dir: PathBuf,
    cfg: Config,
    secrets: Option<Secrets>,
    /// Write emails to files instead of sending (tests).
    outbox: Option<PathBuf>,
    queue: Vec<Item>,
    first: Option<Instant>,
    seen: HashMap<u64, Instant>,
    /// Emails sent in the last hour (for flood throttling).
    sent: VecDeque<Instant>,
    failures: u32,
    retry_at: Option<Instant>,
    host: String,
    pub wait: Duration,
    /// First retry delay after a failure; doubles up to 16x.
    pub retry: Duration,
    /// ntfy and webhook.
    pub notify: super::notify::Channels,
    /// Alert ids acknowledged with `pahara ack`: exact repeats go to the digest for 24 h.
    acks: HashMap<String, Instant>,
    channel_warned: Option<Instant>,
}

/// Short stable id for an alert (emails, `pahara alerts`, `pahara ack`).
fn shown_in(at: &str, tz: &jiff::tz::TimeZone) -> String {
    at.parse::<jiff::Timestamp>()
        .map(|t| t.to_zoned(tz.clone()).strftime("%F %T").to_string())
        .unwrap_or_else(|_| at.to_string())
}

/// Build one alert email: same-kind alerts grouped, most important first, each with plain-language
/// explanation; raw alert lines at the end.
fn render_alerts(
    host: &str,
    zone: &str,
    items: &[(String, String, String)],
    waited: bool,
) -> (String, String) {
    use super::explain::{explain, marker, wrap};
    // (plain words, [(time, category, text)])
    type Group<'a> = (super::explain::Plain, Vec<&'a (String, String, String)>);
    let mut groups: Vec<Group> = vec![];
    for it in items {
        let e = explain(&it.1, &it.2);
        match groups.iter_mut().find(|(g, _)| g.key == e.key) {
            Some(g) => g.1.push(it),
            None => groups.push((e, vec![it])),
        }
    }
    groups.sort_by_key(|(g, _)| g.rank);
    let (top, top_items) = &groups[0];
    let count = |n: usize| {
        if n == 1 {
            String::new()
        } else {
            format!(" ({n} alerts)")
        }
    };
    let subject = if groups.len() == 1 {
        format!(
            "{} [{host}] {}{}",
            marker(top.rank),
            top.title,
            count(top_items.len())
        )
    } else {
        format!(
            "{} [{host}] {} (and {} more)",
            marker(top.rank),
            top.title,
            items.len() - top_items.len()
        )
    };
    let time = |t: &str| t.get(11..19).unwrap_or(t).to_string();
    let mut body = format!(
        "{} on {host}. Times are machine time ({zone}).\n",
        if items.len() == 1 {
            "1 alert".to_string()
        } else {
            format!("{} alerts", items.len())
        }
    );
    let numbered = groups.len() > 1;
    for (n, (g, list)) in groups.iter().enumerate() {
        let when = {
            let (a, b) = (time(&list[0].0), time(&list[list.len() - 1].0));
            if a == b { a } else { format!("{a} to {b}") }
        };
        body += &format!(
            "\n{}{}  ({}{})\n",
            if numbered {
                format!("{}. ", n + 1)
            } else {
                String::new()
            },
            g.title.to_uppercase(),
            when,
            if list.len() > 1 {
                format!(", {} times", list.len())
            } else {
                String::new()
            }
        );
        let ind = "   ";
        let what = {
            let mut c = g.what.chars();
            c.next()
                .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
                .unwrap_or_default()
        };
        body += &format!(
            "{ind}{}\n",
            wrap(&format!("What happened: {what}"), 74, ind)
        );
        body += &format!(
            "{ind}{}\n",
            wrap(&format!("Is it a problem? {}", g.problem), 74, ind)
        );
        body += &format!(
            "{ind}{}\n",
            wrap(&format!("What to do: {}", g.todo), 74, ind)
        );
    }
    body += "\nDETAILS\n";
    for (n, (g, list)) in groups.iter().enumerate() {
        body += &format!(
            "{}{}\n",
            if numbered {
                format!("{}. ", n + 1)
            } else {
                String::new()
            },
            g.title
        );
        for it in list.iter().take(5) {
            body += &format!(
                "   {}  {}\n",
                time(&it.0),
                it.2.replace('\n', "\n            ")
            );
        }
        if list.len() > 5 {
            body += &format!("   ... and {} more like these\n", list.len() - 5);
        }
        body += &format!(
            "   Hold back repeats of this one for a day: sudo pahara ack {}\n",
            alert_id(&list[0].1, &list[0].2)
        );
    }
    if waited {
        body += "\nSome of these waited because sending email failed earlier.\n";
    }
    body += "\nSmaller events go into the daily digest. All events: sudo pahara alerts\n";
    (subject, body)
}

pub fn alert_id(cat: &str, text: &str) -> String {
    sys::sha256_hex(format!("{cat}\0{text}").as_bytes())[..8].to_string()
}

pub const CATEGORIES: [&str; 18] = [
    "agent",
    "login",
    "sudo",
    "account",
    "change",
    "network",
    "kernel",
    "autoban",
    "container",
    "package",
    "usb",
    "resource",
    "process",
    "system",
    "decoy",
    "command",
    "attack",
    "forgery",
];

/// Never moved to the digest regardless of count.
const ALWAYS: [&str; 8] = [
    "agent", "decoy", "login", "account", "change", "kernel", "system", "attack",
];
/// Max alerts queued for email; older ones overflow to the digest.
const MAX_QUEUE: usize = 1000;
/// Digest file size cap (the events log keeps everything).
const MAX_DIGEST: u64 = 16 << 20;

/// Escape every control character except pahara's own newlines and tabs before anything goes into
/// email or logs.
fn safe_text(t: &str) -> String {
    if !t.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return t.to_string();
    }
    t.chars()
        .flat_map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

impl Tiers {
    pub fn new(dir: &Path, cfg: Config, secrets: Option<Secrets>, outbox: Option<PathBuf>) -> Self {
        // an unreadable queue is set aside and reported, never silently dropped
        let qpath = dir.join("queue.json");
        let mut set_aside = None;
        let queue: Vec<Item> = match sys::read_capped(&qpath, 32 << 20)
            .map(|t| serde_json::from_str(&t))
        {
            None => vec![],
            Some(Ok(q)) => q,
            Some(Err(e)) => {
                let aside = dir.join(format!(
                    "queue.json.unreadable-{}",
                    jiff::Timestamp::now().as_second()
                ));
                let _ = std::fs::rename(&qpath, &aside);
                set_aside = Some(format!(
                    "alerts waiting for email could not be read back ({e}); they were set aside as {}",
                    aside.display()
                ));
                vec![]
            }
        };
        let notify = super::notify::Channels::new(
            &cfg,
            secrets.as_ref(),
            dir,
            outbox.as_ref().map(|o| o.join("push")),
        );
        let mut t = Self {
            notify,
            acks: HashMap::new(),
            channel_warned: None,
            dir: dir.into(),
            cfg,
            secrets,
            outbox,
            first: (!queue.is_empty()).then(Instant::now),
            queue,
            seen: HashMap::new(),
            sent: VecDeque::new(),
            failures: 0,
            retry_at: None,
            host: sys::hostname(),
            wait: Duration::from_secs(15),
            retry: Duration::from_secs(60),
        };
        if let Some(w) = set_aside {
            t.alert("system", &w);
        }
        t
    }

    fn tz(&self) -> jiff::tz::TimeZone {
        let name = &self.cfg.schedule.timezone;
        if name.is_empty() {
            jiff::tz::TimeZone::system()
        } else {
            jiff::tz::TimeZone::get(name).unwrap_or_else(|_| jiff::tz::TimeZone::system())
        }
    }

    fn now(&self) -> jiff::Zoned {
        jiff::Timestamp::now().to_zoned(self.tz())
    }

    /// Events log timestamp: local time with UTC offset in one token ("2026-12-17 16:32:56+06:00")
    /// so `pahara alerts` parsing still works.
    fn stamp(&self) -> String {
        self.now().strftime("%F %T%:z").to_string()
    }

    /// Alert time as a UTC instant, rendered in one zone when the email is built.
    fn instant() -> String {
        jiff::Timestamp::from_second(jiff::Timestamp::now().as_second())
            .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
            .to_string()
    }

    /// Alert time in the email's zone; legacy text is shown as is.
    fn shown(&self, at: &str) -> String {
        shown_in(at, &self.tz())
    }

    fn log(&self, tag: &str, text: &str) {
        let line = format!("{}  {tag:<9} {}\n", self.stamp(), text.replace('\n', " | "));
        let p = self.dir.join("events.log");
        if std::fs::metadata(&p).is_ok_and(|m| m.len() > 20 << 20) {
            let _ = std::fs::rename(&p, self.dir.join("events.log.1"));
        }
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&p)
        {
            let _ = f.write_all(line.as_bytes());
        }
        sys::syslog(
            "pahara",
            if tag == "ALERT" { 2 } else { 5 },
            &format!("{tag}: {text}"),
        );
    }

    pub fn note(&mut self, cat: &str, text: &str) {
        let text = &safe_text(text);
        self.log(cat, text);
        let p = self.dir.join("digest.jsonl");
        if std::fs::metadata(&p).is_ok_and(|m| m.len() > MAX_DIGEST) {
            return;
        }
        let l = Line {
            at: Self::instant(),
            cat: cat.into(),
            text: text.into(),
        };
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
        {
            let _ = writeln!(f, "{}", serde_json::to_string(&l).unwrap_or_default());
        }
    }

    /// Alerts per category today: (file, counts).
    fn counts(&self) -> (PathBuf, BTreeMap<String, u32>) {
        let p = self
            .dir
            .join(format!("alerts.{}.json", self.now().strftime("%F")));
        let c = sys::read_capped(&p, 1 << 16)
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        (p, c)
    }

    fn save_queue(&self) {
        if let Ok(t) = serde_json::to_string(&self.queue) {
            let _ = crate::fsutil::write_atomic(&self.dir.join("queue.json"), t.as_bytes(), 0o600);
        }
    }

    fn push(&mut self, item: Item) {
        self.queue.push(item);
        // over the limit, evict noisy kinds first (oldest first); urgent and always-emailed alerts
        // stay
        while self.queue.len() > MAX_QUEUE {
            let victim = self
                .queue
                .iter()
                .position(|i| i.subject.is_none() && !ALWAYS.contains(&i.cat.as_str()))
                .or_else(|| {
                    // all important: past 4x the limit, drop the oldest non-urgent one (the events
                    // log has it)
                    (self.queue.len() > 4 * MAX_QUEUE)
                        .then(|| self.queue.iter().position(|i| i.subject.is_none()))
                        .flatten()
                });
            let Some(v) = victim else { break };
            let i = self.queue.remove(v);
            self.note(
                &i.cat,
                &format!("(not emailed: too many waiting) {}", i.text),
            );
        }
        self.save_queue();
        self.first.get_or_insert_with(Instant::now);
    }

    pub fn alert(&mut self, cat: &str, text: &str) {
        let text = &safe_text(text);
        // only exact repeats are merged
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (cat, text).hash(&mut h);
        let key = h.finish();
        if self
            .seen
            .get(&key)
            .is_some_and(|t| t.elapsed() < Duration::from_secs(3600))
        {
            return self.note(cat, &format!("(again) {text}"));
        }
        self.seen.insert(key, Instant::now());
        let id = alert_id(cat, text);
        if self
            .acks
            .get(&id)
            .is_some_and(|t| t.elapsed() < Duration::from_secs(86_400))
        {
            return self.note(cat, &format!("(acknowledged, id {id}) {text}"));
        }
        if !ALWAYS.contains(&cat) {
            let (p, mut counts) = self.counts();
            let n = counts.entry(cat.to_string()).or_default();
            *n += 1;
            let n = *n;
            let _ = crate::fsutil::write_atomic(
                &p,
                serde_json::to_string(&counts)
                    .unwrap_or_default()
                    .as_bytes(),
                0o600,
            );
            let limit = self.cfg.alerts.per_day.max(1);
            if n > limit {
                if n == limit + 1 {
                    self.push(Item {
                        at: Self::instant(),
                        cat: cat.into(),
                        text: format!(
                            "{limit} '{cat}' alerts today: more of them go to the daily digest until tomorrow (alerts.per_day)"
                        ),
                        subject: None,
                        pushed: false,
                    });
                }
                return self.note(cat, &format!("(over the alert limit) {text}"));
            }
        }
        self.log("ALERT", &format!("{cat}: {text} [id {id}]"));
        self.push(Item {
            at: Self::instant(),
            cat: cat.into(),
            text: text.into(),
            subject: None,
            pushed: false,
        });
    }

    /// Root acknowledged this alert via the spool: repeats go to the digest for 24 h. Break-in
    /// signs are never held back.
    pub fn ack(&mut self, id: &str) {
        if id.len() == 8 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
            self.acks
                .retain(|_, t| t.elapsed() < Duration::from_secs(86_400));
            if self.acks.len() < 1000 {
                self.acks.insert(id.to_ascii_lowercase(), Instant::now());
            }
            self.log(
                "ack",
                &format!("alert {id} acknowledged by root for 24 hours"),
            );
        }
    }

    fn summary_tail(&self) -> &'static str {
        "Details in the email, or on the machine: sudo pahara alerts"
    }

    /// Email immediately, ignoring limits (break-in signs). Retried on failure.
    pub fn urgent(&mut self, subject: &str, body: &str) {
        let body = &safe_text(body);
        self.log("ALERT", subject);
        let m = super::notify::Message {
            level: super::notify::Level::Urgent,
            title: super::explain::unmarked(subject).to_string(),
            summary: self.summary_tail().to_string(),
            full: body.clone(),
            time: jiff::Timestamp::now().to_string(),
        };
        self.notify.push(&m);
        if self.send(subject, body) {
            self.sent.push_back(Instant::now());
        } else {
            self.log("mail", "urgent email failed; it will be sent again");
            self.failed();
            self.push(Item {
                at: Self::instant(),
                cat: "urgent".into(),
                text: body.into(),
                subject: Some(subject.into()),
                pushed: true,
            });
        }
    }

    /// No failed email waiting. The heartbeat is only pinged while this holds.
    pub fn healthy(&self) -> bool {
        self.failures == 0
            && (self.secrets.is_some() || self.outbox.is_some())
            && self.notify.healthy()
    }

    fn failed(&mut self) {
        self.failures += 1;
        let k = 1u32 << (self.failures - 1).min(4);
        self.retry_at = Some(Instant::now() + self.retry * k);
    }

    pub fn tick(&mut self) {
        self.notify.flush(false);
        let failing: Vec<String> = self
            .notify
            .failing()
            .into_iter()
            .filter(|(_, n)| *n >= 3)
            .map(|(c, n)| format!("{c} ({n} times in a row)"))
            .collect();
        if !failing.is_empty()
            && self
                .channel_warned
                .is_none_or(|t| t.elapsed() > Duration::from_secs(6 * 3600))
        {
            self.channel_warned = Some(Instant::now());
            self.alert(
                "system",
                &format!(
                    "alert channel failing: {}; its messages wait and are sent again (sudo pahara test-notify)",
                    failing.join(", ")
                ),
            );
        }
        while self
            .sent
            .front()
            .is_some_and(|t| t.elapsed() > Duration::from_secs(3600))
        {
            self.sent.pop_front();
        }
        // flood: one email per 10 minutes
        let wait = if self.sent.len() >= 6 {
            self.wait.max(Duration::from_secs(600))
        } else {
            self.wait
        };
        let due = self.first.is_some_and(|t| t.elapsed() >= wait)
            && self.retry_at.is_none_or(|t| Instant::now() >= t);
        if due {
            self.flush();
        }
        self.seen
            .retain(|_, t| t.elapsed() < Duration::from_secs(7200));
        // first tick at or after the digest hour (also after sleep or a clock change)
        let now = self.now();
        if now.hour() >= i8::try_from(self.cfg.alerts.digest_hour).unwrap_or(9) {
            let day = now.strftime("%F").to_string();
            let marker = self.dir.join("digest.sent");
            if sys::read_capped(&marker, 32).map(|s| s.trim().to_string()) != Some(day.clone())
                && self.send_digest()
            {
                let _ = crate::fsutil::write_atomic(&marker, day.as_bytes(), 0o600);
            }
        }
    }

    fn alert_email(&self, batch: &[Item]) -> (String, String) {
        let items: Vec<(String, String, String)> = batch
            .iter()
            .map(|i| (self.shown(&i.at), i.cat.clone(), i.text.clone()))
            .collect();
        render_alerts(
            &self.host,
            &self.now().strftime("%Z").to_string(),
            &items,
            self.failures > 0,
        )
    }

    fn flush(&mut self) {
        let q = std::mem::take(&mut self.queue);
        self.first = None;
        if q.is_empty() {
            self.save_queue();
            return;
        }
        let (urgent, batch): (Vec<Item>, Vec<Item>) =
            q.into_iter().partition(|i| i.subject.is_some());
        let mut left = vec![];
        for u in urgent {
            if !self.send(u.subject.as_deref().unwrap_or("urgent"), &u.text) {
                left.push(u);
            }
        }
        // push channels get one summary per batch (kinds and counts, no text)
        let fresh: Vec<&Item> = batch.iter().filter(|i| !i.pushed).collect();
        if !fresh.is_empty() && !self.notify.is_empty() {
            let mut kinds: Vec<(String, usize)> = vec![];
            for i in &fresh {
                match kinds.iter_mut().find(|(k, _)| *k == i.cat) {
                    Some(k) => k.1 += 1,
                    None => kinds.push((i.cat.clone(), 1)),
                }
            }
            let list = kinds
                .iter()
                .map(|(k, n)| format!("{k} {n}"))
                .collect::<Vec<_>>()
                .join(", ");
            let full: String = fresh
                .iter()
                .map(|i| format!("{}  {}: {}\n", self.shown(&i.at), i.cat, i.text))
                .collect();
            let m = super::notify::Message {
                level: super::notify::Level::Alert,
                title: format!("[{}] {} alert(s): {list}", self.host, fresh.len()),
                summary: format!("Kinds: {list}. {}", self.summary_tail()),
                full,
                time: jiff::Timestamp::now().to_string(),
            };
            self.notify.push(&m);
        }
        let mut batch = batch;
        for i in &mut batch {
            i.pushed = true;
        }
        if !batch.is_empty() {
            let (subject, body) = self.alert_email(&batch);
            if !self.send(&subject, &body) {
                left.extend(batch);
            }
        }
        if left.is_empty() {
            self.failures = 0;
            self.retry_at = None;
            self.sent.push_back(Instant::now());
        } else {
            self.log(
                "mail",
                "alert email failed; kept and sent again later (also in the events log)",
            );
            self.failed();
            self.queue = left;
            self.first = Some(Instant::now());
        }
        self.save_queue();
    }

    /// Send the digest. true if sent or nothing to send.
    pub fn send_digest(&mut self) -> bool {
        let p = self.dir.join("digest.jsonl");
        let full = std::fs::metadata(&p).is_ok_and(|m| m.len() > MAX_DIGEST);
        let Some(text) = sys::read_capped(&p, MAX_DIGEST + (1 << 20)) else {
            return true;
        };
        let lines: Vec<Line> = text
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        if lines.is_empty() {
            let _ = std::fs::remove_file(&p);
            return true;
        }
        // known categories in order, then any others
        let mut cats: Vec<String> = CATEGORIES.iter().map(|c| c.to_string()).collect();
        let mut others: Vec<String> = lines
            .iter()
            .map(|l| l.cat.clone())
            .filter(|c| !CATEGORIES.contains(&c.as_str()))
            .collect();
        others.sort();
        others.dedup();
        cats.extend(others);
        let counts: Vec<(String, usize)> = cats
            .into_iter()
            .map(|c| {
                let n = lines.iter().filter(|l| l.cat == c).count();
                (c, n)
            })
            .filter(|(_, n)| *n > 0)
            .collect();
        let summary = counts
            .iter()
            .map(|(c, n)| format!("{c} {n}"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut body = format!(
            "Daily digest for {}: what happened since the last one.\n{summary}\n\n",
            self.host
        );
        if full {
            body += "The digest grew too large; later events are only in the events log (/var/lib/pahara/watch/events.log).\n\n";
        }
        for (c, n) in &counts {
            body += &format!("== {c} ({n})\n");
            for l in lines.iter().filter(|l| &l.cat == c).take(40) {
                let mut parts = l.text.lines();
                body += &format!(
                    " {}  {}\n",
                    {
                        let t = self.shown(&l.at);
                        t.get(5..16).unwrap_or(&t).to_string()
                    },
                    parts.next().unwrap_or("")
                );
                for more in parts {
                    body += &format!("              {more}\n");
                }
            }
            if *n > 40 {
                body += &format!(" ... and {} more (events log)\n", n - 40);
            }
            body += "\n";
        }
        let day = self.now().strftime("%F").to_string();
        let pushed = self.dir.join("digest.pushed");
        if sys::read_capped(&pushed, 32).map(|s| s.trim().to_string()) != Some(day.clone()) {
            let m = super::notify::Message {
                level: super::notify::Level::Digest,
                title: format!("[{}] Daily digest: {summary}", self.host),
                summary: format!("{summary}. {}", self.summary_tail()),
                full: body.clone(),
                time: jiff::Timestamp::now().to_string(),
            };
            self.notify.push(&m);
            let _ = crate::fsutil::write_atomic(&pushed, day.as_bytes(), 0o600);
        }
        if self.send(
            &format!(
                "{} [{}] Daily digest: {summary}",
                super::explain::marker(9),
                self.host
            ),
            &body,
        ) {
            let _ = std::fs::remove_file(&p);
            true
        } else {
            false
        }
    }

    fn send(&self, subject: &str, body: &str) -> bool {
        if let Some(dir) = &self.outbox {
            let _ = std::fs::create_dir_all(dir);
            let n = std::fs::read_dir(dir).map(|d| d.count()).unwrap_or(0);
            return std::fs::write(
                dir.join(format!("{n:04}.txt")),
                format!("Subject: {}\n\n{body}", mail::clean_subject(subject)),
            )
            .is_ok();
        }
        match &self.secrets {
            Some(s) => mail::send(&self.cfg.mail, s, subject, body)
                .inspect_err(|e| eprintln!("pahara: email failed: {e:#}"))
                .is_ok(),
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_alert_email_groups_and_explains() {
        let mut items = vec![(
            "2026-12-18 01:06:35".to_string(),
            "attack".to_string(),
            "SUSPICIOUS COMMAND: a service or timer (as root) in /: ufw --force disable   [turning off a defence]".to_string(),
        )];
        for c in [
            "ufw-before-input",
            "ufw-user-input",
            "ufw-after-input",
            "ufw-track-output",
            "ufw-not-local",
            "ufw-reject-input",
        ] {
            items.push((
                "2026-12-18 01:06:35".into(),
                "attack".into(),
                format!("SUSPICIOUS COMMAND: a service or timer (as root) in /: iptables -F {c}   [turning off a defence]"),
            ));
        }
        items.push((
            "2026-12-18 01:07:02".into(),
            "login".into(),
            "NEW LOGIN (new address, password): hash from 45.1.2.9 with password".into(),
        ));
        let (subject, body) = render_alerts("laptop", "+06", &items, false);
        println!("Subject: {subject}\n\n{body}");
        assert!(
            subject.starts_with("\u{1F7E0} [laptop] Firewall switched off (and 1 more)"),
            "{subject}"
        );
        assert!(
            body.contains("1. FIREWALL SWITCHED OFF  (01:06:35, 7 times)"),
            "{body}"
        );
        assert!(body.contains("2. NEW LOGIN"), "{body}");
        assert!(body.contains("... and 2 more like these"), "{body}");
        assert!(
            body.contains("What to do:") && body.contains("Is it a problem?"),
            "{body}"
        );
        assert!(
            body.lines()
                .all(|l| l.chars().count() <= 120 || l.starts_with("   01:")),
            "{body}"
        );
        // single alert: no numbering, no count
        let (s1, b1) = render_alerts("h", "GMT", &items[7..], false);
        assert!(
            s1.ends_with("[h] New login") && !b1.contains("1. "),
            "{s1}\n{b1}"
        );
    }

    #[test]
    fn alert_times_are_instants_shown_in_one_zone() {
        let dhaka = jiff::tz::TimeZone::get("Asia/Dhaka").unwrap();
        let london = jiff::tz::TimeZone::get("Europe/London").unwrap();
        assert_eq!(
            shown_in("2026-12-17T07:57:16Z", &dhaka),
            "2026-12-17 13:57:16"
        );
        assert_eq!(
            shown_in("2026-12-17T07:57:16Z", &london),
            "2026-12-17 07:57:16"
        );
        // legacy text: shown as is
        assert_eq!(
            shown_in("2026-12-17 08:00:14", &dhaka),
            "2026-12-17 08:00:14"
        );
        assert!(Tiers::instant().ends_with('Z'));
    }

    fn tiers(name: &str) -> (Tiers, PathBuf) {
        let d = std::env::temp_dir().join(format!("pahara-tiers-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        (make(&d), d)
    }

    fn make(d: &Path) -> Tiers {
        // mark today's digest as sent so tick() never sends one in these tests
        std::fs::write(
            d.join("digest.sent"),
            jiff::Timestamp::now()
                .to_zoned(jiff::tz::TimeZone::system())
                .strftime("%F")
                .to_string(),
        )
        .unwrap();
        let mut cfg = Config::default();
        cfg.alerts.per_day = 2;
        let mut t = Tiers::new(d, cfg, None, Some(d.join("out")));
        t.wait = Duration::ZERO;
        t.retry = Duration::ZERO;
        t
    }

    fn outbox(d: &Path) -> Vec<String> {
        let mut v: Vec<_> = std::fs::read_dir(d.join("out"))
            .map(|r| {
                r.flatten()
                    .map(|e| std::fs::read_to_string(e.path()).unwrap())
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }

    #[test]
    fn alerts_are_batched_merged_and_capped() {
        let (mut t, d) = tiers("cap");
        t.alert("login", "NEW LOGIN: a from 1.2.3.4");
        t.alert("login", "NEW LOGIN: a from 1.2.3.4"); // exact repeat -> digest
        t.alert("login", "NEW LOGIN: a from 1.2.3.5"); // differs only in digits: still its own alert
        t.alert("decoy", "DECOY FILE OPENED");
        t.tick();
        let out = outbox(&d);
        assert_eq!(out.len(), 1);
        assert!(
            out[0].contains("3 alerts on")
                && out[0].contains("1.2.3.5")
                && out[0].contains("Decoy file opened"),
            "{}",
            out[0]
        );
        // noisy category: 2 a day, one notice, then the digest
        for i in ["one", "two", "three", "four"] {
            t.alert("process", &format!("busy {i}"));
        }
        // never capped: still emailed after any number of noisy ones
        t.alert("change", "changed: /etc/sudoers");
        t.tick();
        let out = outbox(&d);
        assert_eq!(out.len(), 2);
        let m = &out[1];
        assert!(
            m.contains("busy one") && m.contains("busy two") && !m.contains("busy three"),
            "{m}"
        );
        assert!(
            m.contains("more of them go to the daily digest") && m.contains("/etc/sudoers"),
            "{m}"
        );
        let digest = std::fs::read_to_string(d.join("digest.jsonl")).unwrap();
        assert!(
            digest.contains("(again) NEW LOGIN")
                && digest.contains("(over the alert limit) busy three")
                && digest.contains("(over the alert limit) busy four"),
            "{digest}"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn failed_email_is_kept_across_a_restart_and_sent_later() {
        let (mut t, d) = tiers("retry");
        std::fs::write(
            d.join("out"),
            "a file where the outbox folder should be: sending fails",
        )
        .unwrap();
        t.alert("decoy", "DECOY FILE OPENED");
        t.urgent("BREAK-IN SIGN", "isolated");
        t.tick();
        assert!(!t.healthy());
        drop(t);
        // restart: queued alerts are reloaded from disk
        let mut t = make(&d);
        std::fs::remove_file(d.join("out")).unwrap();
        t.tick();
        let out = outbox(&d);
        assert_eq!(out.len(), 2, "{out:?}");
        assert!(
            out.iter()
                .any(|m| m.contains("Subject: BREAK-IN SIGN") && m.contains("isolated"))
        );
        assert!(out.iter().any(|m| m.contains("DECOY FILE OPENED")));
        assert!(t.healthy());
        t.tick();
        assert_eq!(outbox(&d).len(), 2, "sent once only");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_digest_groups_by_category() {
        let (mut t, d) = tiers("digest");
        t.note("package", "upgrade curl");
        t.note("login", "hash from 1.2.3.4");
        t.note("change", "changed: /etc/crontab\n      +* * * * * root x");
        t.note("rootkit", "a category not in the list");
        std::fs::OpenOptions::new()
            .append(true)
            .open(d.join("digest.jsonl"))
            .unwrap()
            .write_all(b"{\"at\":\"x\",\"cat\":\"usb\",\"text\":\"short time\"}\n")
            .unwrap();
        assert!(t.send_digest());
        let out = outbox(&d);
        assert_eq!(out.len(), 1);
        let m = &out[0];
        assert!(
            m.contains("login 1, change 1, package 1, usb 1, rootkit 1"),
            "{m}"
        );
        assert!(m.find("== login").unwrap() < m.find("== package").unwrap());
        assert!(m.contains("+* * * * * root x") && m.contains("a category not in the list"));
        assert!(!d.join("digest.jsonl").exists(), "sent digest is cleared");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
