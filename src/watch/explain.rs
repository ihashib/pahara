//! Plain-language alert text: what happened, is it a problem, what to do. Emails lead with this and
//! keep the raw alert as details. Alerts with the same `key` are grouped.

pub struct Plain {
    /// Grouping key.
    pub key: String,
    /// Subject and heading text.
    pub title: String,
    pub what: String,
    pub problem: String,
    pub todo: String,
    /// Lower is more important; the top group names the subject.
    pub rank: u8,
}

/// Severity mark for subjects: red break-in/critical, orange important, yellow worth a look, blue
/// info.
pub fn marker(rank: u8) -> &'static str {
    match rank {
        0 => "\u{1F534}",
        1 | 2 => "\u{1F7E0}",
        3 | 4 => "\u{1F7E1}",
        _ => "\u{1F535}",
    }
}

/// Subject without the mark, for push titles (HTTP headers stay ASCII; ntfy has its own priority).
pub fn unmarked(subject: &str) -> &str {
    match subject.split_once(' ') {
        Some((m, rest)) if !m.is_empty() && !m.is_ascii() => rest,
        _ => subject,
    }
}

/// All clear.
pub const ALL_CLEAR: &str = "\u{1F7E2}";

/// Wrap to `width`, indenting continuation lines with `indent`.
pub fn wrap(text: &str, width: usize, indent: &str) -> String {
    let mut out = String::new();
    let mut line = String::new();
    for w in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + 1 + w.chars().count() > width {
            out += &line;
            out += "\n";
            out += indent;
            line.clear();
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line += w;
    }
    out + &line
}

fn p(key: &str, rank: u8, title: &str, what: String, problem: &str, todo: &str) -> Plain {
    Plain {
        key: key.into(),
        title: title.into(),
        what,
        problem: problem.into(),
        todo: todo.into(),
        rank,
    }
}

const IF_NOT_YOU: &str = "If it wasn't you: sudo pahara alerts for what else happened, then see \"If it wasn't you\" in the manual.";

/// Split a command alert into who, command and [reasons].
fn command_parts(text: &str) -> (String, String, Vec<String>) {
    let body = text.split_once("COMMAND: ").map_or(text, |(_, b)| b);
    let (rest, reasons) = match body.rsplit_once("   [") {
        Some((r, w)) => (
            r,
            w.trim_end_matches(']')
                .split(", ")
                .map(String::from)
                .collect(),
        ),
        None => (body, vec![]),
    };
    let (who, cmd) = match rest.split_once(": ") {
        Some((w, c)) => (
            w.split(" in ").next().unwrap_or(w).to_string(),
            c.to_string(),
        ),
        None => (String::new(), rest.to_string()),
    };
    (who, cmd, reasons)
}

/// "a service or timer (as root)" -> "a background service or timer"; other names unchanged.
fn actor(who: &str) -> String {
    if who.starts_with("a service or timer") || who.starts_with('?') {
        "a background service or timer (not a person who logged in)".into()
    } else if who.is_empty() {
        "someone".into()
    } else {
        who.to_string()
    }
}

fn short(s: &str, n: usize) -> String {
    let one = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() > n {
        format!("{}...", one.chars().take(n).collect::<String>())
    } else {
        one
    }
}

/// First absolute path in the text.
fn path_in(text: &str) -> String {
    text.split_whitespace()
        .find(|w| w.starts_with('/'))
        .map(|w| w.trim_end_matches([',', ';', ':', ')']).to_string())
        .unwrap_or_default()
}

pub fn explain(cat: &str, text: &str) -> Plain {
    let mut e = explain_host(cat, text);
    // inside a container: say so and group separately from the host's alerts
    if let Some(name) = text.split_once(" inside container ").map(|(_, r)| {
        r.split([':', ' ', ',', ')'])
            .next()
            .unwrap_or("")
            .to_string()
    }) {
        e.key = format!("{}@{name}", e.key);
        e.title = format!("{} (container {name})", e.title);
        e.problem = format!(
            "This happened inside the container {name}: it concerns that container's own files and accounts, \
             not this machine's, unless the container was given full access to the host. {}",
            e.problem
        );
    }
    e
}

fn explain_host(cat: &str, text: &str) -> Plain {
    let t = text;
    match cat {
        "attack" if t.starts_with("CREDENTIAL FILE READ") => p(
            "cred-read",
            1,
            "Credential file read by an unexpected program",
            short(t.split_once(": ").map_or(t, |x| x.1), 200),
            "SSH keys, cloud and GitHub tokens and browser logins are only read by their own tools. Another program reading one is how stolen credentials leave a machine.",
            "Yours (a backup, a script): add its full path to agents.credential_readers. Not yours: treat the credential as stolen: replace the key or token, then look for how the program got here.",
        ),
        "attack" if t.starts_with("STARTUP FILE NOW RUNS") => p(
            "start-risky",
            0,
            "Startup file now runs something risky",
            short(t.split_once(": ").map_or(t, |x| x.1), 200),
            "A line added to a login file downloads and runs code, decodes hidden code, opens a connection or forces a library into programs: the usual way to get back in at every login.",
            "Not yours: remove the line, then find what wrote it (sudo pahara alerts --raw).",
        ),
        "attack" if t.starts_with("STARTUP FILE CHANGED") => p(
            "start-script",
            1,
            "Startup file changed by a program",
            short(t.split_once(": ").map_or(t, |x| x.1), 200),
            "A login or startup file was written by a script, job or service rather than by someone at a terminal. Installers do this sometimes; so does malware that wants to come back.",
            "Check the change (sudo pahara alerts --raw) is from something you installed.",
        ),
        "attack" if t.starts_with("PROGRAM RUNNING WITHOUT A FILE") => p(
            "fileless",
            0,
            "Program running without a file",
            short(t, 200),
            "A program loaded straight into memory, or whose file was deleted after it started, leaves nothing on disk to find: a common way for malware to hide. Few normal programs do it.",
            "Not something you know: treat it as a break-in. Save what it is (sudo ls -l /proc/PID/exe; sudo cat /proc/PID/maps), then stop it and run sudo pahara audit --dry-run.",
        ),
        "attack" if t.starts_with("REVERSE SHELL") || t.starts_with("SHELL ON A NETWORK") => p(
            "socket-shell",
            0,
            "Shell on a network connection",
            short(t, 200),
            "A command shell whose keyboard and screen are a network connection: someone on the other end is typing commands here. Inside a container it concerns that container.",
            "Not you: treat it as a break-in. Note the address, stop the shell (sudo kill PID) and run sudo pahara audit --dry-run.",
        ),
        "attack" | "command" => command(t),
        "decoy" => decoy(t),
        "agent" if t.starts_with("AGENT STOPPED") => p(
            "agent-stopped",
            0,
            "AI agent stopped",
            format!("An AI agent reached for something agents never get (credentials, startup files, root, pahara or a decoy) and was frozen: {}.", short(t.split_once("): ").map_or(t, |x| x.1), 200)),
            "Agents are never trusted with these. A prompt injection (text in a web page, issue or file that tells the agent what to do) or a mistake can cause it; so can a tool you asked for.",
            "Look at what it was doing: sudo pahara agents. Yours and fine: sudo pahara agents resume. Not: sudo pahara agents kill, and check what else it touched (sudo pahara alerts).",
        ),
        "agent" if t.starts_with("AGENT") => p(
            "agent-alert",
            2,
            "AI agent did something risky",
            format!("An AI agent did this: {}.", short(t.trim_start_matches("AGENT "), 200)),
            "It kept working. Agents are not trusted outside their workspace.",
            "Check it was what you asked for: sudo pahara agents.",
        ),
        "agent" => p(
            "agent-activity",
            6,
            "AI agent activity",
            short(t, 160),
            "Recorded, not acted on: an agent's ordinary work matched a pattern that would alert for anyone else.",
            "Nothing, unless it wasn't asked for.",
        ),
        "login" if t.starts_with("UNKNOWN KEY") => p(
            "login-unknown-key",
            1,
            "Login with a key that isn't an owner's",
            format!("Someone logged in to an owner's account with an SSH key that is not in the owners list: {}.", short(t.split_once(": ").map_or(t, |x| x.1), 160)),
            "Either a new key of yours that isn't registered yet, or someone else's key in that account's authorized_keys.",
            "Yours: sudo pahara owners add USER (registers the account's current keys). Not yours: remove the key from ~/.ssh/authorized_keys and change passwords.",
        ),
        "login" if t.starts_with("NEW LOGIN") => p(
            "login-new",
            2,
            "New login",
            format!("Someone logged in from an address or with a key not seen before: {}.", short(t.split_once(": ").map_or(t, |x| x.1), 120)),
            "Expected if it was you from a new place or device. A login you don't recognise means someone has a way in.",
            "Not you: change that account's password and keys now, and check sudo pahara alerts.",
        ),
        "login" if t.starts_with("failed login") => p(
            "login-failed-local",
            4,
            "Failed login at the machine",
            format!("A login at the machine itself failed: {}.", short(t, 120)),
            "Usually a typo. Repeated failures you didn't make mean someone is trying passwords.",
            "Nothing if it was you.",
        ),
        "login" => p(
            "login",
            6,
            "Login",
            format!("A login: {}.", short(t.trim_start_matches("login: "), 120)),
            "Expected if it was you (you asked for every login to be reported).",
            "Nothing if it was you.",
        ),
        "sudo" => p(
            "sudo-failed",
            4,
            "Failed sudo",
            format!("Someone gave a wrong password to sudo: {}.", short(t.trim_start_matches("failed sudo: "), 120)),
            "Usually a typo. Several in a row you didn't make mean someone is trying to become root.",
            "Nothing if it was you.",
        ),
        "account" if t.contains("second root account") && t.contains("appeared") => p(
            "account-root-new",
            0,
            "New root account",
            format!("An account with root's powers (uid 0) appeared: {}.", short(t, 120)),
            "A classic way to keep root access after a break-in. Almost never done on purpose.",
            "Not you: treat the machine as broken into. sudo pahara audit --dry-run, and see the manual.",
        ),
        "account" if t.contains("second root account") => p(
            "account-root-old",
            5,
            "This machine has a second root account",
            short(t, 160),
            "It was already there when pahara started, so it is only reported. Most machines have just one (root).",
            "If you don't know why it exists: sudo userdel -f NAME (after checking nothing uses it).",
        ),
        "account" if t.contains("new user") && (t.contains("UID=0,") || t.contains("uid=0,")) => p(
            "account-root-new",
            0,
            "New root account",
            format!("An account with root's powers (uid 0) was created: {}.", short(t, 120)),
            "A classic way to keep root access after a break-in. Almost never done on purpose.",
            "Not you: treat the machine as broken into. sudo pahara audit --dry-run, and see the manual.",
        ),
        "account" if t.contains("new user") || t.contains("new group") => p(
            "account-new",
            3,
            "New user account",
            format!("A user account was created: {}.", short(t, 120)),
            "Expected if you or a package installer added it. An account nobody added can be a way back in for an intruder.",
            "Not you: sudo userdel NAME, then check sudo pahara alerts.",
        ),
        "account" if t.contains("delete user") || t.contains("delete group") => p(
            "account-removed",
            5,
            "User account removed",
            format!("A user account was removed: {}.", short(t, 120)),
            "Expected if you removed it.",
            "Nothing if it was you.",
        ),
        "account" if t.starts_with("failed su") => p(
            "su-failed",
            4,
            "Failed su",
            format!("A wrong password was given to su: {}.", short(t, 120)),
            "Usually a typo. Several you didn't make mean someone is trying to become another user.",
            "Nothing if it was you.",
        ),
        "account" => p(
            "account",
            4,
            "Account changed",
            format!("An account or password changed: {}.", short(t, 120)),
            "Expected if you changed it.",
            IF_NOT_YOU,
        ),
        "change" => change(t),
        "network" if t.contains("listening ports") => p(
            "net-ports",
            5,
            "Network services changed",
            "Programs listening for connections from the network started or stopped (details below).".into(),
            "Expected after starting, stopping or updating a service, or a restart. A new listener you don't know can be a backdoor.",
            "Check the new ones below are yours.",
        ),
        "network" if t.contains("firewall rules changed") => p(
            "net-firewall",
            3,
            "Firewall rules changed",
            "The firewall's rules changed (details below).".into(),
            "Expected if you or a tool you ran (ufw, docker, pahara harden) changed them.",
            IF_NOT_YOU,
        ),
        "network" => p(
            "net",
            5,
            "Network change",
            short(t, 140),
            "Usually expected (a new connection or Tailscale change).",
            "Check it is yours.",
        ),
        "kernel" => p(
            "kernel",
            3,
            "Kernel module loaded",
            format!("A kernel module (code that runs inside the kernel) was loaded or removed: {}.", short(t, 120)),
            "Expected for drivers and tools (VPN, Docker, VirtualBox). An unknown or unsigned module can be a rootkit.",
            "Check the module name is one you know.",
        ),
        "forgery" => p(
            "forgery",
            1,
            "Forged log line",
            format!("A program wrote a log line pretending to be another (e.g. sshd): {}.", short(t, 120)),
            "Someone is trying to mislead the logs or pahara. Programs don't do this by accident.",
            IF_NOT_YOU,
        ),
        "usb" => p(
            "usb",
            4,
            "USB storage plugged in",
            format!("A USB disk was plugged in: {}.", short(t, 120)),
            "Expected if you plugged it in. On a server nobody should.",
            "Nothing if it was you.",
        ),
        "system" if t.contains("collector has sent nothing") => p(
            "sys-silent",
            1,
            "pahara's watch stopped reporting",
            "The part of pahara that watches the machine has been silent for 3 minutes.".into(),
            "It may have crashed, or someone stopped it. While silent, nothing is watched.",
            "sudo systemctl status pahara-collector; sudo systemctl start pahara-collector.",
        ),
        "system" if t.contains("settings file has an error") => p(
            "sys-settings",
            2,
            "pahara's settings have an error",
            "The settings file has a mistake, so pahara keeps using the last good settings.".into(),
            "Your latest change is not in force until fixed.",
            "sudo pahara check-config shows the mistake.",
        ),
        "system" if t.contains("channel failing") => p(
            "sys-channel",
            3,
            "An alert channel is failing",
            short(t, 140),
            "Alerts on that channel wait and are sent again later.",
            "sudo pahara test-notify",
        ),
        "system" if t.contains("running from temp folders") => p(
            "sys-temp-many",
            2,
            "Many programs running from temp folders",
            short(t, 140),
            "Programs rarely run from /tmp or /dev/shm; this many at once is unusual (a test run, a build tool, or malware).",
            "Check what they are: sudo pahara alerts --raw lists them.",
        ),
        "system" if t.contains("was cut down in place") => p(
            "sys-log-cut",
            1,
            "A log was emptied",
            short(t, 140),
            "Logs are rotated, not cut down. Emptying one in place is how records of logins or actions get wiped.",
            "Not you: treat it as a break-in sign. sudo pahara audit --dry-run.",
        ),
        "system" if t.contains("has FAILED") => p(
            "sys-failed",
            3,
            "A service failed",
            short(t, 140),
            "A part of the system or of pahara stopped working.",
            "See its log (the command is below) and restart it.",
        ),
        "system" => p(
            "sys",
            4,
            "pahara itself",
            short(t, 140),
            "About pahara's own health.",
            "sudo pahara status",
        ),
        "process" | "resource" => p(
            "resource",
            6,
            "Unusual load",
            short(t, 140),
            "Usually a busy program. A program you don't know using a lot of CPU for long can be a crypto miner.",
            "Check the program named is yours.",
        ),
        "container" => p(
            "container",
            5,
            "Containers changed",
            short(t, 140),
            "Expected when you start, stop or update containers.",
            "Check it is yours.",
        ),
        "package" => p(
            "package",
            6,
            "Software installed or removed",
            short(t, 140),
            "Expected during updates or installs you made.",
            "Nothing if it was you.",
        ),
        "autoban" => p(
            "autoban",
            7,
            "Address banned",
            short(t, 140),
            "pahara blocked an address that was guessing passwords or probing. Normal on a public machine.",
            "Nothing. If it was you: sudo pahara unban ADDRESS from another address.",
        ),
        _ => p(
            cat,
            6,
            "Other",
            short(t, 140),
            "See the details.",
            "sudo pahara alerts",
        ),
    }
}

fn command(t: &str) -> Plain {
    let (who, cmd, reasons) = command_parts(t);
    let by = actor(&who);
    let has = |r: &str| reasons.iter().any(|x| x == r || x.starts_with(r));
    let c = short(&cmd, 100);
    if has("turning off a defence") {
        let title = if cmd.contains("ufw") && cmd.contains("disable")
            || cmd.contains("iptables")
            || cmd.contains("nft")
        {
            "Firewall switched off"
        } else if cmd.contains("auditctl") || cmd.contains("auditd") {
            "Auditing switched off"
        } else if cmd.contains("pahara") {
            "A pahara service was stopped"
        } else {
            "A protection was switched off"
        };
        return p(
            "defence-off",
            1,
            title,
            format!("{by} ran a command that switches off a protection: {c}"),
            "Expected if you (or a tool you ran, such as pahara harden's 10-minute safety net) changed it. Otherwise someone with root may be switching off your defences.",
            &format!(
                "Expected: switch it back on if you want it (e.g. sudo pahara harden --apply firewall). {IF_NOT_YOU}"
            ),
        );
    }
    let (key, rank, title, why) = if has("new admin account") {
        (
            "cmd-admin",
            0,
            "New admin account created",
            "Someone created or changed an account to have root or admin rights.",
        )
    } else if has("reverse shell") || has("scripted reverse shell") {
        (
            "cmd-revshell",
            0,
            "Remote control shell",
            "A shell connected out to another machine and handed it control. This is how attackers control a machine.",
        )
    } else if has("crypto miner") || has("attack tool") {
        (
            "cmd-tool",
            0,
            "Attack or mining tool run",
            "A known attack tool or crypto miner was run.",
        )
    } else if has("erasing login records") || has("wiping logs") || has("hiding shell history") {
        (
            "cmd-traces",
            1,
            "Traces being erased",
            "Logs, login records or shell history were wiped. Intruders do this to hide.",
        )
    } else if has("writing a login or root file by hand") {
        (
            "cmd-rootfile",
            1,
            "Login or root file edited by hand",
            "A file that controls logins or root (SSH keys, sudoers, passwd, ld.so.preload) was written to directly.",
        )
    } else if has("library injection") {
        (
            "cmd-inject",
            1,
            "Code injection",
            "A library was forced into other programs.",
        )
    } else if has("malicious cron") {
        (
            "cmd-cron",
            1,
            "Suspicious scheduled task",
            "A scheduled task that downloads or runs hidden code was added.",
        )
    } else if has("breaking out to the host") || has("container with access to the host") {
        (
            "cmd-container",
            1,
            "Container with full access",
            "A container was given full access to this machine, or used to get out of a container.",
        )
    } else if has("reading password hashes") {
        (
            "cmd-hashes",
            1,
            "Password hashes read",
            "The file with password hashes was read, which is how passwords are cracked offline.",
        )
    } else if has("setuid bit") {
        (
            "cmd-setuid",
            2,
            "Program given root powers",
            "A program was made setuid, so anyone running it gets its owner's rights.",
        )
    } else if has("download piped into a shell") {
        (
            "cmd-pipe",
            3,
            "Downloaded script run directly",
            "A script was downloaded and run straight away, without being saved or read first.",
        )
    } else if has("hidden encoded command") {
        (
            "cmd-encoded",
            2,
            "Hidden (encoded) command",
            "A command was run from encoded text, a common way to hide what it does.",
        )
    } else if has("network socket from a shell") || has("interactive shell redirect") {
        (
            "cmd-netshell",
            2,
            "Shell using a raw network connection",
            "A shell opened a network connection itself, a building block of remote-control shells.",
        )
    } else {
        (
            "cmd-other",
            3,
            "Suspicious command",
            "A command matched a pattern used in attacks.",
        )
    };
    p(
        key,
        rank,
        title,
        format!("{why} By {by}: {c}"),
        "Commands can look like attacks for innocent reasons (installers, scripts, tests). Check whether you or a tool you use ran it.",
        IF_NOT_YOU,
    )
}

fn decoy(t: &str) -> Plain {
    let path = path_in(t);
    let (key, rank, title, problem) = if t.contains("search or copy tool") {
        (
            "decoy-walk",
            2,
            "Decoy read by a search or copy tool",
            "Expected if you searched or copied root's folders (sudo grep -r, tar, cp). An intruder looking for passwords does the same.",
        )
    } else if t.contains("no terminal") {
        (
            "decoy-noterm",
            1,
            "Decoy opened by a background program",
            "A service, scheduled job or remote command opened a fake credentials file. Backup tools do this; so does an intruder's script.",
        )
    } else if t.contains("tried to open") {
        (
            "decoy-tried",
            2,
            "Someone tried to open a decoy",
            "Permissions stopped it, but someone went looking in root's files.",
        )
    } else if t.contains("allowed backup") {
        (
            "decoy-allowed",
            5,
            "Decoy read by an allowed backup tool",
            "Expected: a backup or index tool you allowed.",
        )
    } else {
        (
            "decoy",
            0,
            "Decoy file opened",
            "Decoys are fake credentials nobody should ever open. Opening one by mistake is possible; otherwise it is a break-in sign.",
        )
    };
    p(
        key,
        rank,
        title,
        format!(
            "A decoy file (fake credentials pahara placed as a trap) was read: {path}, by {}.",
            by_whom(t)
        ),
        problem,
        IF_NOT_YOU,
    )
}

/// "... by /usr/bin/cat, user hash (as root), tty pts0" -> "/usr/bin/cat, user hash (as root)".
fn by_whom(t: &str) -> String {
    let after = t.rsplit_once(" by ").map_or("", |x| x.1);
    let before_tty = after.split(", tty").next().unwrap_or(after);
    short(before_tty.split("; ").next().unwrap_or(before_tty), 100)
}

fn change(t: &str) -> Plain {
    let path = path_in(t);
    let (key, rank, title, what, problem) = match path.as_str() {
        "/etc/pahara/config.toml" => (
            "chg-pahara",
            4,
            "pahara's settings changed",
            "pahara's settings file was changed.",
            "Expected if you edited it or ran pahara setup. An intruder may change it to weaken pahara.",
        ),
        "/etc/pahara/secrets.toml" => (
            "chg-secrets",
            3,
            "pahara's mail password changed",
            "pahara's saved mail password was changed.",
            "Expected if you changed it. Otherwise someone may be redirecting or silencing alerts.",
        ),
        "/etc/passwd" | "/etc/shadow" | "/etc/group" | "/etc/gshadow" => (
            "chg-accounts",
            3,
            "Account files changed",
            "The files that list accounts, groups or passwords changed.",
            "Expected when users are added or removed, or a password changes.",
        ),
        "/etc/sudoers" => (
            "chg-sudo",
            1,
            "Admin rights changed",
            "The sudoers file (who may become root) changed.",
            "Expected only if you edited it.",
        ),
        "/etc/ssh/sshd_config" => (
            "chg-ssh",
            2,
            "SSH settings changed",
            "The SSH server's settings changed.",
            "Expected if you or pahara harden changed them.",
        ),
        "/etc/ld.so.preload" => (
            "chg-preload",
            0,
            "Library forced into every program",
            "/etc/ld.so.preload was changed: every program now loads an extra library.",
            "A classic rootkit trick; almost never done on purpose.",
        ),
        p if p.ends_with("authorized_keys") || p.ends_with("authorized_keys2") => (
            "chg-keys",
            1,
            "SSH keys changed",
            "The keys allowed to log in over SSH changed.",
            "Expected if you added or removed a key. A key nobody added is a way in.",
        ),
        p if p.contains("cron") => (
            "chg-cron",
            2,
            "Scheduled tasks changed",
            "Scheduled tasks (cron) changed.",
            "Expected if you or a package changed them. A task nobody added can bring an intruder back.",
        ),
        _ => (
            "chg-file",
            4,
            "System file changed",
            "A watched system file changed.",
            "Usually updates or your own changes.",
        ),
    };
    p(
        key,
        rank,
        title,
        format!("{what} ({path})"),
        problem,
        "Check the change below is yours.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pc_email_reads_plainly() {
        let e = explain(
            "attack",
            "SUSPICIOUS COMMAND: a service or timer (as root) in /: ufw --force disable   [turning off a defence]",
        );
        assert_eq!(e.title, "Firewall switched off");
        assert!(
            e.what.contains("background service or timer")
                && e.what.contains("ufw --force disable")
        );
        assert!(e.problem.contains("pahara harden"));
        // the whole burst shares one key
        let f = explain(
            "attack",
            "SUSPICIOUS COMMAND: a service or timer (as root) in /: iptables -F INPUT   [turning off a defence]",
        );
        assert_eq!(e.key, f.key);
    }

    #[test]
    fn container_alerts_say_so_and_group_apart() {
        let host = explain(
            "attack",
            "SUSPICIOUS COMMAND: root (as root) in /: useradd -o -u 0 x   [new admin account]",
        );
        let ctr = explain(
            "command",
            "SUSPICIOUS COMMAND: ? (as root) inside container web1 in /: useradd -o -u 0 x   [new admin account]",
        );
        assert_ne!(host.key, ctr.key);
        assert!(
            ctr.title.ends_with("(container web1)")
                && ctr
                    .problem
                    .starts_with("This happened inside the container web1")
        );
        let tmp = explain(
            "process",
            "PROGRAM RUNNING FROM A TEMP FOLDER inside container 3f2a9c1be0d8: pid 9 /tmp/s1 /tmp/s1",
        );
        assert!(
            tmp.title.contains("container 3f2a9c1be0d8"),
            "{}",
            tmp.title
        );
    }

    #[test]
    fn every_category_has_plain_words() {
        for (c, t) in [
            (
                "decoy",
                "DECOY FILE OPENED: /root/.aws/credentials.bak by /usr/bin/cat, user hash (as root), tty pts0",
            ),
            (
                "login",
                "NEW LOGIN (new address, password): hash from 45.1.2.9 with password",
            ),
            ("account", "useradd: new user: name=x, UID=1001"),
            (
                "change",
                "changed: /etc/pahara/config.toml |  -live = \"email\"",
            ),
            (
                "network",
                "listening ports changed: | new: tcp 0.0.0.0:8080 nginx",
            ),
            (
                "kernel",
                "kernel module loaded or removed by hash (as root) with /usr/bin/kmod",
            ),
            ("system", "the collector has sent nothing for 3 minutes"),
            ("whatever", "something new"),
        ] {
            let e = explain(c, t);
            assert!(
                !e.title.is_empty()
                    && !e.what.is_empty()
                    && !e.problem.is_empty()
                    && !e.todo.is_empty(),
                "{c}"
            );
        }
        assert_eq!(
            explain("change", "changed: /etc/ld.so.preload | +/tmp/x.so").rank,
            0
        );
    }
}
