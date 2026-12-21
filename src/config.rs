//! Settings: `/etc/pahara/config.toml` (root, readable by group pahara) and
//! `/etc/pahara/secrets.toml` (root only, passed to the analyzer via `LoadCredential=`). Unknown
//! keys are errors.

use std::net::IpAddr;
use std::path::Path;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

pub const CONFIG_PATH: &str = "/etc/pahara/config.toml";
pub const SECRETS_PATH: &str = "/etc/pahara/secrets.toml";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// What the machine is for: sets the defaults and how strict the watch is with owners' own work.
    pub profile: Profile,
    pub mail: Mail,
    pub schedule: Schedule,
    pub alerts: Alerts,
    pub response: Response,
    pub lockdown: Lockdown,
    pub heartbeat: Heartbeat,
    pub remote_syslog: RemoteSyslog,
    pub decoys: Decoys,
    pub autoban: Autoban,
    pub outbound: Outbound,
    pub usb: Usb,
    pub certs: Certs,
    pub backups: Backups,
    pub thresholds: Thresholds,
    pub scan: Scan,
    /// ntfy push (self-hosted, or ntfy.sh with a token and reserved topic).
    pub ntfy: Ntfy,
    /// HTTPS endpoint (own, Slack or Discord); signed when a secret is set.
    pub webhook: Webhook,
    /// AI agents: no owner trust; reaching for credentials, startup files, root or pahara stops them.
    pub agents: Agents,
    /// The people who work on this machine (`[[owner]]`). Empty: logins are learned as they come.
    #[serde(rename = "owner")]
    pub owners: Vec<Owner>,
}

/// A public IPv4 address (not private, loopback, link-local, Tailscale/CGNAT or reserved): one that
/// can stand for many people.
fn shared_maybe(a: std::net::Ipv4Addr) -> bool {
    let o = a.octets();
    !(a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || a.is_unspecified()
        || a.is_broadcast()
        || a.is_documentation()
        || (o[0] == 100 && (64..128).contains(&o[1]))
        || o[0] >= 224)
}

/// `server`: a quiet production machine; anything unusual matters. `workstation`: people work on
/// it (a laptop, a dev machine); owners' own work is quieter, break-in signs are not.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    #[default]
    Server,
    Workstation,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Agents {
    pub enabled: bool,
    /// Freeze (SIGSTOP) an agent that reaches for credentials, startup files, root or pahara.
    /// Nothing is killed; `pahara agents resume` or `kill`.
    pub freeze: bool,
    /// Extra agent program names (Claude Code, Codex, Gemini CLI, Aider and others are built in).
    pub programs: Vec<String>,
    /// Extra environment markers (NAME or NAME=VALUE) agents set for their commands.
    pub markers: Vec<String>,
    /// Accounts that only run agents: everything they run is an agent's, their home its workspace.
    pub users: Vec<String>,
    /// Programs (full paths) allowed to read credential files in home folders besides each file's
    /// own tools, e.g. a backup program. Anything else reading them alerts (an agent is frozen).
    pub credential_readers: Vec<String>,
}

impl Default for Agents {
    fn default() -> Self {
        Self {
            enabled: true,
            freeze: true,
            programs: vec![],
            markers: vec![],
            users: vec![],
            credential_readers: vec![],
        }
    }
}

impl Agents {
    pub fn spec(&self) -> crate::watch::agents::Spec {
        crate::watch::agents::Spec {
            programs: self.programs.clone(),
            markers: self.markers.clone(),
        }
    }
}

/// A person who works on this machine. Trusted by identity (key, Tailscale login), never by address:
/// many people can share one IPv4 address.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Owner {
    /// Login account.
    pub user: String,
    /// Their SSH key fingerprints (`SHA256:...`, as `ssh-keygen -lf` prints them).
    pub keys: Vec<String>,
    /// Their Tailscale login (`name@example.com`); empty: none.
    pub tailscale: String,
}

impl Config {
    /// Settings with the defaults for a profile. A workstation is where you sit: stopping its
    /// containers or cutting its network hurts you more than an intruder, so it only emails.
    pub fn for_profile(profile: Profile) -> Self {
        let mut c = Config {
            profile,
            ..Default::default()
        };
        if profile == Profile::Workstation {
            c.response.on_critical = OnCritical::Email;
            c.response.live = Live::Email;
            c.decoys.in_homes = true;
        }
        c
    }

    pub fn workstation(&self) -> bool {
        self.profile == Profile::Workstation
    }

    /// The owner whose key this is.
    pub fn owner_of_key(&self, fingerprint: &str) -> Option<&Owner> {
        if fingerprint.is_empty() {
            return None;
        }
        self.owners
            .iter()
            .find(|o| o.keys.iter().any(|k| k == fingerprint))
    }

    pub fn is_owner_account(&self, user: &str) -> bool {
        self.owners.iter().any(|o| o.user == user)
    }
}

/// How much a push channel gets. `summary`: machine, kind and count only. `full`: the whole email
/// text.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Detail {
    #[default]
    Summary,
    Full,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Ntfy {
    /// `https://ntfy.example.org/topic`; empty = off. Token in secrets (`ntfy_token`).
    pub url: String,
    /// "urgent" (break-in signs), "alert", "digest".
    pub levels: Vec<String>,
    pub detail: Detail,
}

impl Default for Ntfy {
    fn default() -> Self {
        Self {
            url: String::new(),
            levels: vec!["urgent".into(), "alert".into()],
            detail: Detail::Summary,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum WebhookFormat {
    /// {"source":"pahara","host":..,"level":..,"title":..,"text":..,"time":..}
    #[default]
    Json,
    /// Slack/Mattermost: {"text": ...}
    Slack,
    /// Discord: {"content": ...}, mentions disabled
    Discord,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Webhook {
    /// `https://...`; empty = off. With `webhook_secret`, requests carry X-Pahara-Timestamp and
    /// X-Pahara-Signature: sha256=HMAC-SHA256(secret, timestamp + "." + body).
    pub url: String,
    pub levels: Vec<String>,
    pub detail: Detail,
    pub format: WebhookFormat,
}

impl Default for Webhook {
    fn default() -> Self {
        Self {
            url: String::new(),
            levels: vec!["urgent".into(), "alert".into()],
            detail: Detail::Summary,
            format: WebhookFormat::Json,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Mail {
    /// `smtps://host:465` (implicit TLS) or `smtp://host:587` (STARTTLS required).
    pub smtp_url: String,
    pub username: String,
    /// Empty: the username.
    pub from: String,
    pub to: Vec<String>,
}

impl Default for Mail {
    fn default() -> Self {
        Self {
            smtp_url: "smtps://smtp.gmail.com:465".into(),
            username: String::new(),
            from: String::new(),
            to: vec![],
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Every {
    Daily,
    Weekly,
    Monthly,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Schedule {
    pub every: Every,
    /// weekly: mon..sun; monthly: 1..28; daily: empty.
    pub day: String,
    pub hour: u8,
    /// IANA name, e.g. "Asia/Dhaka". Empty: system zone.
    pub timezone: String,
}

impl Default for Schedule {
    fn default() -> Self {
        Self {
            every: Every::Daily,
            day: String::new(),
            hour: 1,
            timezone: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Alerts {
    /// Daily cap per noisy kind; the rest go to the digest. Always-emailed kinds aren't capped.
    pub per_day: u32,
    pub digest_hour: u8,
    /// Alert on every login, not just new addresses or keys.
    pub known_login_alert: bool,
    /// Web and database service accounts: a shell they start outside any login session is how a
    /// web shell or a database command exploit runs.
    pub service_users: Vec<String>,
}

impl Default for Alerts {
    fn default() -> Self {
        Self {
            per_day: 10,
            digest_hour: 9,
            known_login_alert: false,
            service_users: [
                "www-data",
                "apache",
                "nginx",
                "http",
                "lighttpd",
                "caddy",
                "tomcat",
                "tomcat9",
                "tomcat10",
                "postgres",
                "mysql",
                "redis",
                "mongodb",
                "elasticsearch",
            ]
            .map(String::from)
            .to_vec(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OnCritical {
    Lockdown,
    Email,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Live {
    Isolate,
    Lockdown,
    Email,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Response {
    /// Audit response to a critical finding.
    pub on_critical: OnCritical,
    /// Watch response to a break-in sign (evidence is always saved first).
    pub live: Live,
    /// Also kill the process and end the session. A false alarm would log you out.
    pub end_session: bool,
    /// Extra addresses/ranges allowed to SSH in during isolation.
    pub isolate_allow_ssh_from: Vec<String>,
    /// 0: isolation lasts until released. Otherwise it ends after this many hours (also for an
    /// intruder).
    pub isolate_max_hours: u32,
}

impl Default for Response {
    fn default() -> Self {
        Self {
            on_critical: OnCritical::Lockdown,
            live: Live::Isolate,
            end_session: false,
            isolate_allow_ssh_from: vec![],
            isolate_max_hours: 0,
        }
    }
}

/// What a lockdown stops. SSH, Tailscale and pahara are never stopped.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Lockdown {
    pub stop_docker: bool,
    pub kill_names: Vec<String>,
    pub stop_units: Vec<String>,
    pub kill_ports: Vec<u16>,
    pub kill_patterns: Vec<String>,
    pub crontab_users: Vec<String>,
}

impl Default for Lockdown {
    fn default() -> Self {
        Self {
            stop_docker: true,
            kill_names: vec!["cloudflared".into(), "ngrok".into()],
            stop_units: vec![],
            kill_ports: vec![],
            kill_patterns: vec![],
            crontab_users: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Heartbeat {
    pub url: String,
    pub every_minutes: u32,
    pub audit_url: String,
}

impl Default for Heartbeat {
    fn default() -> Self {
        Self {
            url: String::new(),
            every_minutes: 5,
            audit_url: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct RemoteSyslog {
    /// host:port; empty = off.
    pub target: String,
    pub tls: bool,
}

impl Default for RemoteSyslog {
    fn default() -> Self {
        Self {
            target: String::new(),
            tls: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Decoys {
    pub enabled: bool,
    pub count: u32,
    pub in_homes: bool,
    /// Empty: random per machine.
    pub files: Vec<String>,
    /// Programs allowed to read decoys (full paths).
    pub ignore_exe: Vec<String>,
}

impl Default for Decoys {
    fn default() -> Self {
        Self {
            enabled: true,
            count: 4,
            in_homes: false,
            files: vec![],
            // desktop indexers only by default; backup tools are also exfiltration tools, so add
            // yours only if it reads the decoy dirs
            ignore_exe: [
                "/usr/libexec/tracker-miner-fs-3",
                "/usr/libexec/tracker-extract-3",
            ]
            .map(String::from)
            .to_vec(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Autoban {
    pub enabled: bool,
    pub hours: u32,
    /// Web-probe bans are shorter: the address may be shared by many visitors (carrier-grade NAT).
    pub web_hours: u32,
    pub ssh_fails: u32,
    pub scan_ports: u32,
    pub web_logs: Vec<String>,
    pub web_hits: u32,
    /// Never banned.
    pub never: Vec<String>,
}

impl Default for Autoban {
    fn default() -> Self {
        Self {
            enabled: true,
            hours: 24,
            web_hours: 1,
            ssh_fails: 5,
            scan_ports: 10,
            web_logs: vec![],
            web_hits: 3,
            never: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Outbound {
    pub enabled: bool,
    pub learn_days: u32,
}

impl Default for Outbound {
    fn default() -> Self {
        Self {
            enabled: true,
            learn_days: 3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Usb {
    pub alerts: bool,
}

impl Default for Usb {
    fn default() -> Self {
        Self { alerts: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Certs {
    pub hosts: Vec<String>,
    pub files: Vec<String>,
    pub warn_days: u32,
}

impl Default for Certs {
    fn default() -> Self {
        Self {
            hosts: vec![],
            files: vec![],
            warn_days: 21,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Backups {
    pub paths: Vec<String>,
    pub max_age_hours: u32,
    /// Program and args, no shell, e.g. ["restic", "-r", "/srv/restic", "check"].
    pub check_command: Vec<String>,
}

impl Default for Backups {
    fn default() -> Self {
        Self {
            paths: vec![],
            max_age_hours: 26,
            check_command: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Thresholds {
    pub net_tx_mb_hour: u64,
    pub net_rx_mb_hour: u64,
    pub load_minutes: u32,
    pub disk_pct: u8,
    pub disk_grow_gb_hour: u64,
    pub ssh_fail_warn: u32,
    pub suspect_ports: Vec<u16>,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            net_tx_mb_hour: 3000,
            net_rx_mb_hour: 10000,
            load_minutes: 15,
            disk_pct: 95,
            disk_grow_gb_hour: 3,
            ssh_fail_warn: 3000,
            suspect_ports: vec![
                1337, 3333, 4444, 5555, 6666, 7777, 9999, 14433, 14444, 31337, 45700,
            ],
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Scan {
    /// Project dirs whose libraries trivy checks.
    pub vuln_paths: Vec<String>,
    /// Other machines (public address) to port-scan from here.
    pub outside_targets: Vec<String>,
    /// Empty: about 60 common ports.
    pub outside_ports: Vec<u16>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Secrets {
    pub smtp_password: String,
    /// ntfy bearer token; empty = none.
    pub ntfy_token: String,
    /// Webhook signing key; empty = unsigned.
    pub webhook_secret: String,
}

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },

    #[error("{path}: {source}")]
    Parse {
        path: String,
        source: toml::de::Error,
    },

    #[error("{path} is not safe: {why}")]
    Unsafe { path: String, why: String },
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, LoadError> {
        let text = std::fs::read_to_string(path).map_err(|source| LoadError::Read {
            path: path.display().to_string(),
            source,
        })?;
        Self::parse(&text).map_err(|source| LoadError::Parse {
            path: path.display().to_string(),
            source,
        })
    }

    /// Load the settings. If they fail to load, fall back to the last good copy in `state` and say
    /// why.
    pub fn load_or_last_good(
        path: &Path,
        state: &Path,
    ) -> Result<(Self, Option<String>), LoadError> {
        let good = state.join("config.last-good.toml");
        match Self::load(path) {
            Ok(c) => {
                let text = c.to_toml();
                if crate::sys::read_capped(&good, 1 << 20).as_deref() != Some(text.as_str()) {
                    let _ = std::fs::create_dir_all(state);
                    let _ = crate::fsutil::write_atomic(&good, text.as_bytes(), 0o600);
                }
                Ok((c, None))
            }
            Err(e) => {
                match crate::sys::read_capped(&good, 1 << 20).and_then(|t| Self::parse(&t).ok()) {
                    Some(c) => Ok((c, Some(e.to_string()))),
                    None => Err(e),
                }
            }
        }
    }

    pub fn parse(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }

    pub fn to_toml(&self) -> String {
        toml::to_string(self).expect("config always serializes")
    }

    /// Warnings that aren't errors.
    pub fn notes(&self) -> Vec<String> {
        let mut n = vec![];
        // a public IPv4 address is often a whole ISP's (carrier-grade NAT, mobile data, an office)
        for a in &self.response.isolate_allow_ssh_from {
            let net = a
                .parse::<IpNet>()
                .ok()
                .or_else(|| a.parse::<IpAddr>().ok().map(IpNet::from));
            if let Some(IpNet::V4(v4)) = net
                && shared_maybe(v4.addr())
            {
                n.push(format!("response.isolate_allow_ssh_from: {a} is a public IPv4 address; mobile and home ISPs often put many customers behind one, and all of them could reach SSH during isolation. Tailscale identifies you instead of your address."));
            }
        }
        for (name, url, detail) in [
            ("ntfy", &self.ntfy.url, self.ntfy.detail),
            ("webhook", &self.webhook.url, self.webhook.detail),
        ] {
            if !url.is_empty() && detail == Detail::Full {
                n.push(format!("{name}.detail = \"full\": addresses, user names, paths and commands go to that service as well; \"summary\" keeps them in email and on the machine"));
            }
        }
        if self.ntfy.url.starts_with("https://ntfy.sh/") {
            n.push("ntfy.url is on the public ntfy.sh: anyone who knows or guesses the topic reads it, unless it is a reserved topic with an access token (ntfy_token in the secrets file)".into());
        }
        if self.ntfy.url.is_empty() && self.webhook.url.is_empty() {
            n.push("only email carries alerts: a second channel (ntfy or a webhook) means one failing account can't silence them".into());
        }
        if self.lockdown.stop_docker
            && crate::sys::has("docker")
            && !crate::sys::run("docker", &["ps", "-q"], crate::sys::secs(20))
                .stdout
                .trim()
                .is_empty()
        {
            n.push("lockdown.stop_docker: a lockdown stops every running container; if you reach this machine through one (a web terminal, a VPN), set it to false or make sure SSH or Tailscale works without it".into());
        }
        let ssh_ports = crate::respond::ssh_ports();
        for port in self
            .lockdown
            .kill_ports
            .iter()
            .filter(|p| **p != 22 && ssh_ports.contains(p))
        {
            n.push(format!("lockdown.kill_ports: SSH listens on {port}; a lockdown skips it, take it off the list"));
        }
        for pat in self.lockdown.kill_patterns.iter().filter(|p| !p.is_empty()) {
            let hits =
                crate::sys::run("pgrep", &["-a", "-f", "--", pat], crate::sys::secs(10)).stdout;
            if hits.lines().any(|l| {
                ["sshd", "tailscaled", "pahara"]
                    .iter()
                    .any(|w| l.contains(w))
            }) {
                n.push(format!("lockdown.kill_patterns: '{pat}' also matches SSH, Tailscale or pahara processes right now; a lockdown spares those, but a narrower pattern is safer"));
            }
        }
        if self.response.live == Live::Isolate
            && self.response.isolate_allow_ssh_from.is_empty()
            && crate::sys::has("tailscale")
            && !crate::respond::tailscale_connected(
                &crate::sys::run("tailscale", &["status", "--json"], crate::sys::secs(10)).stdout,
            )
        {
            n.push("Tailscale is installed but not connected (logged out, key expired or stopped), and response.isolate_allow_ssh_from is empty: an isolation now would lock down instead; run tailscale up, or list your addresses".into());
        }
        // a lockdown stops these; if one is how you reach the machine, you'd be cut off
        for name in &self.lockdown.kill_names {
            if !name.is_empty()
                && crate::sys::run("pgrep", &["-x", "--", name], crate::sys::secs(10)).ok
            {
                n.push(format!("lockdown.kill_names: {name} is running now and a lockdown stops it; if you reach this machine through it, take it off the list or make sure SSH or Tailscale works without it"));
            }
        }
        if self.heartbeat.url.is_empty() {
            n.push("heartbeat.url is empty: if this machine or the agent stops, nothing will tell you (a free silence alarm such as healthchecks.io fixes that)".into());
        }
        if !crate::sys::run(
            "systemctl",
            &["is-active", "--quiet", "auditd"],
            crate::sys::secs(10),
        )
        .ok
        {
            n.push("auditd is not running: decoys and command watching see nothing until it is (sudo pahara harden --apply auditd, then sudo pahara setup)".into());
        }
        for w in &self.autoban.web_logs {
            if !std::fs::symlink_metadata(w).is_ok_and(|m| m.is_file()) {
                n.push(format!("autoban.web_logs: {w} is not a regular file (links are not followed): no web bans from it"));
            }
        }
        if !self.scan.outside_targets.is_empty() {
            n.push("scan.outside_targets: the outside scan looks like a port scan to those machines; if they run pahara, put this machine's public address in their autoban.never, or they will ban it and the scan will see nothing".into());
        }
        n
    }

    /// What the machine lacks for these settings (programs, a way back in). Separate from
    /// `problems` so settings are judged the same on every machine.
    pub fn environment(&self) -> Vec<String> {
        let mut p = vec![];
        if self.response.live == Live::Isolate
            && self.response.isolate_allow_ssh_from.is_empty()
            && !crate::sys::has("tailscale")
        {
            p.push("response.live = \"isolate\" but there is no way back in (no Tailscale, empty response.isolate_allow_ssh_from): it would lock down instead; list your addresses or choose \"lockdown\"".into());
        }
        if (self.autoban.enabled || self.response.live == Live::Isolate) && !crate::sys::has("nft")
        {
            p.push("nftables (nft) is not installed: bans and isolation cannot work (apt install nftables)".into());
        }
        if std::path::Path::new(crate::setup::OLD_CRON).exists() {
            p.push(format!("the older shell tool still runs from {} with its own lockdown: sudo mv {0} {0}.disabled", crate::setup::OLD_CRON));
        }
        p
    }

    /// Every settings error, each naming its key. Empty: fine.
    pub fn problems(&self) -> Vec<String> {
        let mut p = Vec::new();
        for (name, url, levels) in [
            ("ntfy", &self.ntfy.url, &self.ntfy.levels),
            ("webhook", &self.webhook.url, &self.webhook.levels),
        ] {
            if url.is_empty() {
                continue;
            }
            match url.strip_prefix("https://") {
                None => p.push(format!("{name}.url: use an https:// address")),
                Some(rest) => {
                    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
                    if authority.contains('@') {
                        p.push(format!("{name}.url: no user or password in the address; put the token in the secrets file"));
                    }
                    if authority.is_empty() {
                        p.push(format!("{name}.url: no host"));
                    }
                }
            }
            for l in levels {
                if !["urgent", "alert", "digest"].contains(&l.as_str()) {
                    p.push(format!(
                        "{name}.levels: '{l}' is not urgent, alert or digest"
                    ));
                }
            }
        }
        let m = &self.mail;
        if let Err(e) = crate::mail::Endpoint::parse(&m.smtp_url) {
            p.push(format!("mail.smtp_url: {e}"));
        }
        if m.to.is_empty() {
            p.push("mail.to: no address to send alerts to".into());
        }
        for a in
            m.to.iter()
                .chain(std::iter::once(&m.from).filter(|f| !f.is_empty()))
        {
            if !looks_like_email(a) {
                p.push(format!("mail: '{a}' is not an email address"));
            }
        }
        if m.username.is_empty() {
            p.push("mail.username: empty (the SMTP login)".into());
        }
        let s = &self.schedule;
        if s.hour > 23 {
            p.push(format!("schedule.hour: {} is not 0..23", s.hour));
        }
        match s.every {
            Every::Daily if !s.day.is_empty() => {
                p.push("schedule.day: leave empty for a daily audit".into())
            }
            Every::Weekly if weekday(&s.day).is_none() => {
                p.push(format!("schedule.day: '{}' is not mon..sun", s.day))
            }
            Every::Monthly if !matches!(s.day.parse::<u8>(), Ok(1..=28)) => {
                p.push(format!("schedule.day: '{}' is not 1..28", s.day))
            }
            _ => {}
        }
        if !s.timezone.is_empty() && jiff::tz::TimeZone::get(&s.timezone).is_err() {
            p.push(format!(
                "schedule.timezone: unknown time zone '{}'",
                s.timezone
            ));
        }
        if self.alerts.digest_hour > 23 {
            p.push(format!(
                "alerts.digest_hour: {} is not 0..23",
                self.alerts.digest_hour
            ));
        }
        if self.alerts.per_day == 0 {
            p.push("alerts.per_day: 0 would hide every alert in the digest".into());
        }
        for (field, list) in [
            (
                "response.isolate_allow_ssh_from",
                &self.response.isolate_allow_ssh_from,
            ),
            ("autoban.never", &self.autoban.never),
        ] {
            for a in list {
                if a.parse::<IpAddr>().is_err() && a.parse::<IpNet>().is_err() {
                    p.push(format!("{field}: '{a}' is not an address or range"));
                }
            }
        }
        if !self.remote_syslog.target.is_empty() && host_port(&self.remote_syslog.target).is_none()
        {
            p.push(format!(
                "remote_syslog.target: '{}' is not host:port",
                self.remote_syslog.target
            ));
        }
        for (field, url) in [
            ("heartbeat.url", &self.heartbeat.url),
            ("heartbeat.audit_url", &self.heartbeat.audit_url),
        ] {
            if !url.is_empty() && !url.starts_with("https://") {
                p.push(format!("{field}: use an https:// address"));
            }
        }
        if self.heartbeat.every_minutes == 0 {
            p.push("heartbeat.every_minutes: must be at least 1".into());
        }
        for f in self.decoys.ignore_exe.iter().chain(&self.decoys.files) {
            if !(f.starts_with('/') || f.starts_with("~/")) {
                p.push(format!("decoys: '{f}' must be a full path"));
            }
        }
        if self.thresholds.disk_pct == 0 || self.thresholds.disk_pct > 100 {
            p.push("thresholds.disk_pct: 1..100".into());
        }
        for n in &self.lockdown.crontab_users {
            if !valid_user(n) {
                p.push(format!("lockdown.crontab_users: '{n}' is not a user name"));
            }
        }
        for u in &self.lockdown.stop_units {
            if u.is_empty() || u.contains('/') || u.starts_with('-') {
                p.push(format!("lockdown.stop_units: '{u}' is not a unit name"));
            } else if crate::lockdown::kept_unit(u) {
                p.push(format!("lockdown.stop_units: '{u}' is a way back in (or pahara itself); a lockdown never stops it, take it off the list"));
            }
        }
        for n in &self.lockdown.kill_names {
            if crate::lockdown::kept_program(n) {
                p.push(format!("lockdown.kill_names: '{n}' is a way back in (or pahara itself); a lockdown never stops it, take it off the list"));
            }
        }
        if self.lockdown.kill_ports.contains(&22) {
            p.push(
                "lockdown.kill_ports: 22 is SSH; a lockdown never stops it, take it off the list"
                    .into(),
            );
        }
        if self
            .backups
            .check_command
            .first()
            .is_some_and(|c| c.is_empty())
        {
            p.push("backups.check_command: the first item is the program".into());
        }
        for u in &self.agents.users {
            if u.is_empty()
                || u == "root"
                || !u
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            {
                p.push(format!(
                    "agents.users: '{u}' is not an account name for agents"
                ));
            }
            if self.is_owner_account(u) {
                p.push(format!(
                    "agents.users: '{u}' is also an owner; an agent account must be its own"
                ));
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for o in &self.owners {
            let name_ok = !o.user.is_empty()
                && o.user.len() <= 32
                && o.user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
            if !name_ok {
                p.push(format!("owner.user: '{}' is not an account name", o.user));
            }
            if !seen.insert(o.user.as_str()) {
                p.push(format!("owner.user: '{}' is listed twice", o.user));
            }
            for k in &o.keys {
                let body = k.strip_prefix("SHA256:").unwrap_or("");
                if body.len() != 43
                    || !body
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
                {
                    p.push(format!("owner.keys ({}): '{k}' is not a key fingerprint (SHA256:..., from ssh-keygen -lf)", o.user));
                }
            }
            if !o.tailscale.is_empty() && !o.tailscale.contains('@') {
                p.push(format!(
                    "owner.tailscale ({}): use the Tailscale login, like name@example.com",
                    o.user
                ));
            }
        }
        p
    }
}

impl Secrets {
    /// From systemd's credential dir if present, else the secrets file, which must be root-owned
    /// and mode 600 when running as root.
    pub fn load(path: &Path) -> Result<Self, LoadError> {
        if let Some(dir) = std::env::var_os("CREDENTIALS_DIRECTORY") {
            let dir = Path::new(&dir);
            // LoadCredential=secrets:/etc/pahara/secrets.toml: whole file as TOML
            if let Ok(text) = std::fs::read_to_string(dir.join("secrets")) {
                return toml::from_str(&text).map_err(|source| LoadError::Parse {
                    path: "credential 'secrets'".into(),
                    source,
                });
            }
            // or just the password
            if let Ok(pw) = std::fs::read_to_string(dir.join("smtp_password")) {
                return Ok(Self {
                    smtp_password: pw.trim_end_matches('\n').to_string(),
                    ..Default::default()
                });
            }
        }
        let shown = path.display().to_string();
        let meta = std::fs::metadata(path).map_err(|source| LoadError::Read {
            path: shown.clone(),
            source,
        })?;
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 {
            return Err(LoadError::Unsafe {
                path: shown,
                why: format!("mode {:o}; must be 600", meta.mode() & 0o777),
            });
        }
        if crate::fsutil::running_as_root() && meta.uid() != 0 {
            return Err(LoadError::Unsafe {
                path: shown,
                why: "not owned by root".into(),
            });
        }
        let text = std::fs::read_to_string(path).map_err(|source| LoadError::Read {
            path: shown.clone(),
            source,
        })?;
        toml::from_str(&text).map_err(|source| LoadError::Parse {
            path: shown,
            source,
        })
    }
}

pub fn looks_like_email(a: &str) -> bool {
    let Some((user, host)) = a.rsplit_once('@') else {
        return false;
    };
    !user.is_empty()
        && host.contains('.')
        && !a
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || "<>,;\"".contains(c))
}

pub fn weekday(d: &str) -> Option<u8> {
    let d = d.to_ascii_lowercase();
    ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
        .iter()
        .position(|w| d.starts_with(w))
        .map(|i| i as u8)
}

pub fn host_port(s: &str) -> Option<(&str, u16)> {
    let (h, p) = s.rsplit_once(':')?;
    let port = p.parse::<u16>().ok().filter(|p| *p > 0)?;
    let h = h.trim_start_matches('[').trim_end_matches(']');
    (!h.is_empty() && !h.chars().any(|c| c.is_whitespace() || c.is_control())).then_some((h, port))
}

pub fn valid_user(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 32
        && !n.starts_with('-')
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_workstation_only_emails_and_old_settings_are_a_server() {
        let w = Config::for_profile(Profile::Workstation);
        assert_eq!(w.response.on_critical, OnCritical::Email);
        assert_eq!(w.response.live, Live::Email);
        assert!(w.decoys.in_homes);
        let t = w.to_toml();
        assert!(t.starts_with("profile = \"workstation\""), "{t}");
        assert_eq!(Config::parse(&t).unwrap(), w);
        // settings written before profiles existed
        assert_eq!(Config::parse("").unwrap().profile, Profile::Server);
        assert_eq!(Config::for_profile(Profile::Server), Config::default());
    }

    #[test]
    fn a_public_ipv4_in_the_isolation_list_is_flagged() {
        let mut c = Config::default();
        c.response.isolate_allow_ssh_from = vec![
            "45.1.2.9".into(),
            "198.51.100.7".into(),
            "100.64.0.7".into(),
            "10.0.0.0/8".into(),
            "2001:db8::1".into(),
        ];
        let n = c.notes();
        let flagged: Vec<&String> = n.iter().filter(|x| x.contains("isolate_allow")).collect();
        assert_eq!(flagged.len(), 1, "{n:?}");
        assert!(flagged[0].contains("45.1.2.9"));
    }

    fn ok() -> Config {
        let mut c = Config::default();
        c.mail.username = "me@example.com".into();
        c.mail.to = vec!["me@example.com".into()];
        c.schedule.timezone = "Asia/Dhaka".into();
        c.response.isolate_allow_ssh_from = vec!["203.0.113.5".into()];
        c
    }

    #[test]
    fn a_broken_settings_file_falls_back_to_the_last_good_one() {
        let d = std::env::temp_dir().join(format!("pahara-lastgood-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("config.toml");
        std::fs::write(&f, "[alerts]\nper_day = 7\n").unwrap();
        let (c, warn) = Config::load_or_last_good(&f, &d).unwrap();
        assert_eq!((c.alerts.per_day, warn), (7, None));
        std::fs::write(&f, "[alerts]\nper_dya = 3\n").unwrap(); // a typo
        let (c, warn) = Config::load_or_last_good(&f, &d).unwrap();
        assert_eq!(c.alerts.per_day, 7);
        assert!(warn.is_some_and(|w| w.contains("per_dya")));
        std::fs::remove_file(d.join("config.last-good.toml")).unwrap();
        assert!(Config::load_or_last_good(&f, &d).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn defaults_round_trip_through_toml() {
        let c = ok();
        assert_eq!(Config::parse(&c.to_toml()).unwrap(), c);
    }

    #[test]
    fn a_good_config_has_no_problems() {
        assert_eq!(ok().problems(), Vec::<String>::new());
    }

    #[test]
    fn unknown_keys_are_refused() {
        let e = Config::parse("[mail]\nsmtp_ulr = \"x\"\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("smtp_ulr"), "{e}");
    }

    #[test]
    fn each_problem_names_its_setting() {
        let mut c = ok();
        c.schedule.hour = 24;
        c.schedule.every = Every::Weekly;
        c.schedule.day = "funday".into();
        c.schedule.timezone = "Mars/Olympus".into();
        c.autoban.never = vec!["10.0.0.0/8".into(), "not-an-ip".into()];
        c.mail.to = vec!["a@b.c\r\nBcc: x@y.z".into()];
        c.heartbeat.url = "http://plain".into();
        c.lockdown.crontab_users = vec!["-r".into()];
        c.lockdown.stop_units = vec!["ssh.service".into(), "nginx".into()];
        c.lockdown.kill_names = vec!["tailscaled".into(), "ngrok".into()];
        c.lockdown.kill_ports = vec![22, 8080];
        let p = c.problems().join("\n");
        assert!(!p.contains("'nginx'") && !p.contains("'ngrok'"), "{p}");
        for want in [
            "schedule.hour",
            "schedule.day",
            "schedule.timezone",
            "autoban.never: 'not-an-ip'",
            "is not an email",
            "heartbeat.url",
            "crontab_users",
            "stop_units: 'ssh.service' is a way back in",
            "kill_names: 'tailscaled' is a way back in",
            "kill_ports: 22 is SSH",
        ] {
            assert!(p.contains(want), "missing {want} in:\n{p}");
        }
    }

    #[test]
    fn monthly_days_stop_at_28() {
        let mut c = ok();
        c.schedule.every = Every::Monthly;
        c.schedule.day = "31".into();
        assert!(c.problems().iter().any(|p| p.contains("1..28")));
        c.schedule.day = "28".into();
        assert!(c.problems().is_empty());
    }

    #[test]
    fn host_port_parsing() {
        assert_eq!(
            host_port("logs.example.com:6514"),
            Some(("logs.example.com", 6514))
        );
        assert_eq!(host_port("[2001:db8::1]:514"), Some(("2001:db8::1", 514)));
        assert_eq!(host_port("nohost"), None);
        assert_eq!(host_port("h:0"), None);
    }
}
