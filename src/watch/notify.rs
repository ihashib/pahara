//! Push channels besides email: ntfy and webhooks (own endpoint, Slack, Discord). Outbound only,
//! nothing is read back.
//!
//! By default a channel gets a summary (machine, level, alert kinds and counts) and none of the
//! attacker-influenced text; details stay in email and on the machine.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::config::{Config, Detail, Secrets, WebhookFormat};
use crate::sys;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Urgent,
    Alert,
    Digest,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Level::Urgent => "urgent",
            Level::Alert => "alert",
            Level::Digest => "digest",
        }
    }
}

/// One message for all channels: short title and summary, plus the full text.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Message {
    pub level: Level,
    pub title: String,
    pub summary: String,
    pub full: String,
    pub time: String,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Ntfy,
    Webhook(WebhookFormat),
}

struct Channel {
    name: &'static str,
    kind: Kind,
    url: String,
    levels: Vec<String>,
    detail: Detail,
    token: String,
    queue: Vec<Message>,
    failures: u32,
    retry_at: Option<Instant>,
    file: PathBuf,
}

pub struct Channels {
    list: Vec<Channel>,
    /// Tests: write messages to files here instead of sending.
    outbox: Option<PathBuf>,
    pub retry: Duration,
}

/// Per-channel queue limit (oldest dropped; email and the events log keep everything).
const MAX_WAITING: usize = 200;
/// ntfy text limit.
const MAX_TEXT: usize = 3800;

impl Channels {
    pub fn new(
        cfg: &Config,
        secrets: Option<&Secrets>,
        dir: &Path,
        outbox: Option<PathBuf>,
    ) -> Self {
        let mut list = vec![];
        let secret = |f: fn(&Secrets) -> &String| secrets.map(|s| f(s).clone()).unwrap_or_default();
        if !cfg.ntfy.url.is_empty() {
            list.push(Channel {
                name: "ntfy",
                kind: Kind::Ntfy,
                url: cfg.ntfy.url.clone(),
                levels: cfg.ntfy.levels.clone(),
                detail: cfg.ntfy.detail,
                token: secret(|s| &s.ntfy_token),
                queue: vec![],
                failures: 0,
                retry_at: None,
                file: dir.join("push-ntfy.json"),
            });
        }
        if !cfg.webhook.url.is_empty() {
            list.push(Channel {
                name: "webhook",
                kind: Kind::Webhook(cfg.webhook.format),
                url: cfg.webhook.url.clone(),
                levels: cfg.webhook.levels.clone(),
                detail: cfg.webhook.detail,
                token: secret(|s| &s.webhook_secret),
                queue: vec![],
                failures: 0,
                retry_at: None,
                file: dir.join("push-webhook.json"),
            });
        }
        for c in &mut list {
            c.queue = sys::read_capped(&c.file, 8 << 20)
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or_default();
        }
        Self {
            list,
            outbox,
            retry: Duration::from_secs(60),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// Queue on every channel that takes this level and try to send.
    pub fn push(&mut self, m: &Message) {
        for c in &mut self.list {
            if c.levels.iter().any(|l| l == m.level.name()) {
                c.queue.push(m.clone());
                if c.queue.len() > MAX_WAITING {
                    let over = c.queue.len() - MAX_WAITING;
                    c.queue.drain(..over);
                }
                save(c);
            }
        }
        self.flush(true);
    }

    /// Send queued messages on channels due for retry (or all if `now`).
    pub fn flush(&mut self, now: bool) {
        let retry = self.retry;
        for c in &mut self.list {
            if c.queue.is_empty() || (!now && c.retry_at.is_some_and(|t| Instant::now() < t)) {
                continue;
            }
            while let Some(m) = c.queue.first().cloned() {
                match deliver(c, &m, self.outbox.as_deref()) {
                    Ok(()) => {
                        c.queue.remove(0);
                        c.failures = 0;
                        c.retry_at = None;
                    }
                    Err(e) => {
                        c.failures += 1;
                        let k = 1u32 << (c.failures - 1).min(4);
                        c.retry_at = Some(Instant::now() + retry * k);
                        eprintln!("pahara: {} failed: {e}", c.name);
                        break;
                    }
                }
            }
            save(c);
        }
    }

    /// No channel has failed three times in a row.
    pub fn healthy(&self) -> bool {
        self.list.iter().all(|c| c.failures < 3)
    }

    /// (channel, consecutive failures) for failing channels.
    pub fn failing(&self) -> Vec<(&'static str, u32)> {
        self.list
            .iter()
            .filter(|c| c.failures > 0)
            .map(|c| (c.name, c.failures))
            .collect()
    }

    /// Send a test to every channel now.
    pub fn test(&mut self, host: &str) -> Vec<(&'static str, Result<(), String>)> {
        let m = Message {
            level: Level::Alert,
            title: format!("[{host}] pahara test"),
            summary: "This channel works: pahara can reach you here.".into(),
            full: "This channel works: pahara can reach you here.".into(),
            time: jiff::Timestamp::now().to_string(),
        };
        let outbox = self.outbox.clone();
        self.list
            .iter()
            .map(|c| (c.name, deliver(c, &m, outbox.as_deref())))
            .collect()
    }
}

fn save(c: &Channel) {
    if let Ok(t) = serde_json::to_string(&c.queue) {
        let _ = crate::fsutil::write_atomic(&c.file, t.as_bytes(), 0o600);
    }
}

fn text_for(c: &Channel, m: &Message) -> String {
    let t = match c.detail {
        Detail::Summary => m.summary.clone(),
        Detail::Full => m.full.clone(),
    };
    if t.len() > MAX_TEXT {
        let mut cut = MAX_TEXT;
        while !t.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}\n(cut short: the rest is in the email)", &t[..cut])
    } else {
        t
    }
}

/// Header value: printable ASCII only, max 200 chars.
fn header_safe(s: &str) -> String {
    s.chars()
        .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
        .take(200)
        .collect()
}

fn hmac_hex(key: &str, data: &[u8]) -> String {
    let k = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key.as_bytes());
    aws_lc_rs::hmac::sign(&k, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// (headers, body) for one message on one channel.
fn request(c: &Channel, m: &Message, now: i64) -> (Vec<(&'static str, String)>, Vec<u8>) {
    let text = text_for(c, m);
    match c.kind {
        Kind::Ntfy => {
            let mut h = vec![
                ("Title", header_safe(&m.title)),
                (
                    "Priority",
                    match m.level {
                        Level::Urgent => "5",
                        Level::Alert => "4",
                        Level::Digest => "3",
                    }
                    .into(),
                ),
                (
                    "Tags",
                    match m.level {
                        Level::Urgent => "rotating_light",
                        Level::Alert => "warning",
                        Level::Digest => "memo",
                    }
                    .into(),
                ),
                // plain text: no markdown, no links
                ("Markdown", "no".into()),
            ];
            if !c.token.is_empty() {
                h.push(("Authorization", format!("Bearer {}", header_safe(&c.token))));
            }
            (h, text.into_bytes())
        }
        Kind::Webhook(format) => {
            let body = match format {
                WebhookFormat::Json => serde_json::json!({
                    "source": "pahara",
                    "version": 1,
                    "level": m.level.name(),
                    "title": m.title,
                    "text": text,
                    "time": m.time,
                }),
                // Slack treats &, < and > as control characters
                WebhookFormat::Slack => serde_json::json!({
                    "text": format!("{}\n{}", m.title, text)
                        .replace('&', "&amp;")
                        .replace('<', "&lt;")
                        .replace('>', "&gt;"),
                }),
                // Discord: no @everyone/@here or user pings from the text
                WebhookFormat::Discord => serde_json::json!({
                    "content": format!("{}\n{}", m.title, text),
                    "allowed_mentions": {"parse": []},
                }),
            }
            .to_string()
            .into_bytes();
            let mut h = vec![("Content-Type", "application/json".to_string())];
            if !c.token.is_empty() {
                let mut signed = format!("{now}.").into_bytes();
                signed.extend_from_slice(&body);
                h.push(("X-Pahara-Timestamp", now.to_string()));
                h.push((
                    "X-Pahara-Signature",
                    format!("sha256={}", hmac_hex(&c.token, &signed)),
                ));
            }
            (h, body)
        }
    }
}

fn deliver(c: &Channel, m: &Message, outbox: Option<&Path>) -> Result<(), String> {
    let (headers, body) = request(c, m, jiff::Timestamp::now().as_second());
    if let Some(dir) = outbox {
        let _ = std::fs::create_dir_all(dir);
        let n = std::fs::read_dir(dir).map(|d| d.count()).unwrap_or(0);
        let head: String = headers
            .iter()
            .filter(|(k, _)| *k != "Authorization")
            .map(|(k, v)| format!("{k}: {v}\n"))
            .collect();
        return std::fs::write(
            dir.join(format!("{n:04}-push-{}.txt", c.name)),
            format!("{head}\n{}", String::from_utf8_lossy(&body)),
        )
        .map_err(|e| e.to_string());
    }
    sys::post(&c.url, &headers, &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chan(kind: Kind, detail: Detail, token: &str) -> Channel {
        Channel {
            name: "t",
            kind,
            url: "https://example.org/x".into(),
            levels: vec!["urgent".into()],
            detail,
            token: token.into(),
            queue: vec![],
            failures: 0,
            retry_at: None,
            file: PathBuf::from("/nonexistent"),
        }
    }

    fn msg() -> Message {
        Message {
            level: Level::Urgent,
            title: "[web1] BREAK-IN SIGN: decoy - ISOLATED".into(),
            summary: "Response: ISOLATED. Details in the email, or: sudo pahara alerts".into(),
            full: "DECOY FILE OPENED: /root/.aws/credentials.bak by /usr/bin/cat, user bob @everyone <x>".into(),
            time: "2026-12-15T10:00:00Z".into(),
        }
    }

    #[test]
    fn summaries_leave_the_details_behind() {
        let (_, body) = request(&chan(Kind::Ntfy, Detail::Summary, ""), &msg(), 1);
        let b = String::from_utf8(body).unwrap();
        assert!(
            b.contains("ISOLATED") && !b.contains("credentials") && !b.contains("bob"),
            "{b}"
        );
        let (_, body) = request(&chan(Kind::Ntfy, Detail::Full, ""), &msg(), 1);
        assert!(String::from_utf8(body).unwrap().contains("credentials"));
    }

    #[test]
    fn webhooks_are_signed_and_cannot_ping_or_inject() {
        let c = chan(Kind::Webhook(WebhookFormat::Json), Detail::Summary, "k3y");
        let (h, body) = request(&c, &msg(), 1700000000);
        let sig = h
            .iter()
            .find(|(k, _)| *k == "X-Pahara-Signature")
            .unwrap()
            .1
            .clone();
        let mut signed = b"1700000000.".to_vec();
        signed.extend_from_slice(&body);
        assert_eq!(sig, format!("sha256={}", hmac_hex("k3y", &signed)));
        // HMAC-SHA256 known answer (RFC 4231 test case 2)
        assert_eq!(
            hmac_hex("Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        let d = chan(Kind::Webhook(WebhookFormat::Discord), Detail::Full, "");
        let (_, body) = request(&d, &msg(), 1);
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["allowed_mentions"]["parse"], serde_json::json!([]));
        let s = chan(Kind::Webhook(WebhookFormat::Slack), Detail::Full, "");
        let (_, body) = request(&s, &msg(), 1);
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(v["text"].as_str().unwrap().contains("&lt;x&gt;"));
        // no header splitting
        assert_eq!(header_safe("a\r\nInjected: 1"), "a??Injected: 1");
    }

    #[test]
    fn a_failed_channel_keeps_its_messages_and_retries() {
        let d = std::env::temp_dir().join(format!("pahara-notify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut cfg = Config::default();
        cfg.ntfy.url = "https://ntfy.example.org/t".into();
        // the outbox is a file, so writes fail, simulating a server that's down
        std::fs::write(d.join("out"), "not a folder").unwrap();
        let mut ch = Channels::new(&cfg, None, &d, Some(d.join("out")));
        ch.retry = Duration::ZERO;
        ch.push(&msg());
        ch.flush(false);
        ch.flush(false);
        assert!(!ch.healthy());
        drop(ch);
        std::fs::remove_file(d.join("out")).unwrap();
        let mut ch = Channels::new(&cfg, None, &d, Some(d.join("out")));
        ch.flush(false);
        assert!(ch.healthy());
        assert_eq!(
            std::fs::read_dir(d.join("out")).unwrap().count(),
            1,
            "sent once, after the restart"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }
}
