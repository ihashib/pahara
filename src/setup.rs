//! `pahara setup`: everything after the files are installed. Interactive by default; every question
//! has a flag. `--remove` undoes it (settings, logs and evidence stay).

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::config::{CONFIG_PATH, Config, Every, Live, SECRETS_PATH, Secrets};
use crate::sys::{self, has, run, secs};

pub const SHARE: &str = "/usr/share/pahara";
const UNITS: [&str; 4] = [
    "pahara-responder.service",
    "pahara-analyzer.service",
    "pahara-collector.service",
    "pahara-audit.timer",
];
pub const AUDIT_RULES: &str = "/etc/audit/rules.d/pahara.rules";
const RSYSLOG: &str = "/etc/rsyslog.d/60-pahara.conf";

#[derive(Default)]
pub struct Answers {
    pub from_shell: Option<PathBuf>,
    pub smtp_url: Option<String>,
    pub to: Option<String>,
    pub username: Option<String>,
    pub password_file: Option<PathBuf>,
    pub every: Option<String>,
    pub day: Option<String>,
    pub hour: Option<u8>,
    pub timezone: Option<String>,
    pub live: Option<String>,
    /// Addresses/ranges allowed to SSH in during isolation.
    pub isolate_allow: Option<String>,
    /// Owner accounts, comma-separated.
    pub owner: Option<String>,
    /// server or workstation.
    pub profile: Option<String>,
    /// Create the `agent` account for running AI agents.
    pub agent_user: bool,
    pub heartbeat: Option<String>,
    pub remote_syslog: Option<String>,
    pub no_commands: bool,
    pub yes: bool,
    pub force: bool,
    /// Don't touch systemd (containers, tests).
    pub no_systemd: bool,
}

// ---------- prompts ----------

fn ask(q: &str, default: &str, yes: bool) -> String {
    if yes {
        return default.to_string();
    }
    print!(
        "  {q}{}: ",
        if default.is_empty() {
            String::new()
        } else {
            format!(" [{default}]")
        }
    );
    let _ = std::io::stdout().flush();
    let mut s = String::new();
    let _ = std::io::stdin().lock().read_line(&mut s);
    let s = s.trim();
    if s.is_empty() {
        default.to_string()
    } else {
        s.to_string()
    }
}

fn ask_secret(q: &str) -> String {
    print!("  {q} (hidden): ");
    let _ = std::io::stdout().flush();
    let _ = run("stty", &["-echo"], secs(5));
    let mut s = String::new();
    let _ = std::io::stdin().lock().read_line(&mut s);
    let _ = run("stty", &["echo"], secs(5));
    println!();
    s.trim().replace(' ', "")
}

fn systemd_up() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

// ---------- setup ----------

pub fn setup(a: &Answers) -> Result<()> {
    if !crate::fsutil::running_as_root() {
        bail!("run setup as root (sudo pahara setup)");
    }
    println!("pahara setup\n");
    let os = sys::read("/etc/os-release").unwrap_or_default();
    let family = os
        .lines()
        .filter_map(|l| l.strip_prefix("ID=").or_else(|| l.strip_prefix("ID_LIKE=")))
        .collect::<Vec<_>>()
        .join(" ");
    if !(family.contains("debian") || family.contains("ubuntu")) {
        println!(
            "Note: pahara is tested on Ubuntu and Debian. On this system some checks have known gaps (see \"Tested\" in the user guide).\n"
        );
    }
    let mut plan = settings(a)?;
    // an earlier --no-commands choice is kept on re-runs
    let no_commands = a.no_commands
        || sys::read_capped(Path::new(AUDIT_RULES), 1 << 20)
            .is_some_and(|t| !t.contains("-k exec"));
    preflight(a, &mut plan, no_commands)?;
    // show the full list of changes before making any
    println!("\n{}", review(&plan, no_commands));
    if !a.yes && !ask("go ahead? (y/n)", "n", false).starts_with('y') {
        println!("nothing was changed");
        return Ok(());
    }
    let mut undo = Undo::default();
    let recovery = match apply(a, &plan, no_commands, &mut undo) {
        Ok(r) => r,
        Err(e) => {
            println!("\n!! setup could not finish: {e:#}\nputting everything back as it was:");
            // setup's own stops: no "pahara was stopped" alert
            let _ = crate::guard::approve();
            for l in undo.roll_back() {
                println!("  {l}");
            }
            bail!("setup failed and was undone, nothing is installed: {e:#}");
        }
    };
    if let Some(code) = recovery {
        println!(
            "\n== RECOVERY CODE (shown once): {code}\n   Removing or switching off pahara needs a code sent to your alert email. If that email ever stops\n   working, this code works instead. Write it down somewhere off this machine; anyone with it and root here\n   can switch pahara off."
        );
    }
    if cfg_heartbeat_empty(&plan.cfg) && !plan.cfg.workstation() {
        println!(
            "\n!! No silence alarm (heartbeat.url). Someone with root can always stop pahara; an alarm off this machine\n   (healthchecks.io, Uptime Kuma...) is what notices. Strongly advised: sudo pahara setup --force --heartbeat URL"
        );
    }
    if systemd_up() && !a.no_systemd {
        old_tool(a);
    }
    println!("\nDone. sudo pahara status shows what's running.");
    println!(
        "New machine? sudo pahara harden shows how to lock it down (firewall, SSH keys only, fail2ban, updates...)."
    );
    Ok(())
}

/// Plain-language list of everything setup will change, shown before asking to continue.
fn review(plan: &Plan, no_commands: bool) -> String {
    let c = &plan.cfg;
    let mut v: Vec<String> = vec![format!(
        "profile: {}",
        if c.workstation() {
            "workstation (owners' own work is quieter; break-in signs are not)"
        } else {
            "server (anything unusual matters)"
        }
    )];
    if plan.write {
        v.push(format!("write the settings to {CONFIG_PATH} and the mail password to {SECRETS_PATH} (root only)"));
    } else {
        v.push(format!("keep the settings already in {CONFIG_PATH}"));
    }
    v.push("create the 'pahara' service account (no password, no login, no home) if it is missing, and its folders /etc/pahara and /var/lib/pahara".into());
    if has("auditctl") {
        v.push(format!(
            "add pahara's audit rules (/etc/audit/rules.d/pahara.rules: logins, account and key files{}) and raise auditd's log limits (its settings are backed up first)",
            if no_commands { "" } else { ", every command run" }
        ));
        if c.decoys.enabled {
            v.push(format!(
                "place {} decoy files (fake credentials) at random in root's folders{}; reading one is a break-in sign",
                c.decoys.count,
                if c.decoys.in_homes { " and in people's home folders" } else { "" }
            ));
        }
    }
    v.push(format!(
        "schedule the full audit ({}, {:02}:00{}) and start 3 services: collector (root, read only), analyzer (unprivileged), responder (root, acts)",
        format!("{:?}", c.schedule.every).to_lowercase(),
        c.schedule.hour,
        if c.schedule.timezone.is_empty() { String::new() } else { format!(" {}", c.schedule.timezone) }
    ));
    if !c.remote_syslog.target.is_empty() {
        v.push(format!(
            "copy security logs to {} (rsyslog)",
            c.remote_syslog.target
        ));
    }
    if has("auditctl") {
        v.push("watch who reads credential files and who writes startup files in home folders (audit rules)".into());
    }
    v.push(
        "take a baseline of this machine (a few minutes: keys, accounts, system files, ports)"
            .into(),
    );
    for u in c.agents.users.iter().filter(|u| !account_exists(u)) {
        v.push(format!(
            "create the account '{u}' for running AI agents (no password, no sudo, its own home)"
        ));
    }
    if c.owners.is_empty() {
        v.push("no owners: SSH keys and addresses are learned as they log in".into());
    } else {
        v.push(format!(
            "owners (known by SSH key): {}",
            c.owners
                .iter()
                .map(|o| format!("{} ({} keys)", o.user, o.keys.len()))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    v.push(format!("send a test email to {}", c.mail.to.join(", ")));
    v.push("show a recovery code once (for removing pahara if email stops working)".into());
    let live = match c.response.live {
        crate::config::Live::Isolate => format!(
            "CUT THE NETWORK, except SSH from {} and Tailscale SSH, until you lift it or restart the machine",
            if c.response.isolate_allow_ssh_from.is_empty() {
                "nowhere listed".to_string()
            } else {
                c.response.isolate_allow_ssh_from.join(", ")
            }
        ),
        crate::config::Live::Lockdown => {
            "stop what [lockdown] lists (SSH and Tailscale always stay)".into()
        }
        crate::config::Live::Email => "only email you".into(),
    };
    let mut out = String::from("== Setup will now change this machine:\n");
    for (i, x) in v.iter().enumerate() {
        out += &format!("  {}. {x}\n", i + 1);
    }
    let lockdown = lockdown_summary(c);
    out += &format!(
        "\nAfterwards, on a near-certain break-in sign, pahara will: {live}.\nOn a critical audit finding: {}.\n",
        match c.response.on_critical {
            crate::config::OnCritical::Lockdown => format!("lock down, which stops: {lockdown}"),
            _ => "email you".to_string(),
        }
    );
    if c.response.live == crate::config::Live::Lockdown {
        out += &format!("A lockdown stops: {lockdown}.\n");
    }
    for n in c.notes() {
        out += &format!("Note: {n}\n");
    }
    out += "Nothing else is changed. If any step fails, every step is undone.";
    out
}

/// What a lockdown would stop on this machine, named concretely (running containers counted now).
pub fn lockdown_summary(c: &Config) -> String {
    let l = &c.lockdown;
    let mut v: Vec<String> = vec![];
    if l.stop_docker {
        let n = run("docker", &["ps", "-q"], secs(20))
            .stdout
            .lines()
            .count();
        v.push(format!("all running containers ({n} now)"));
    }
    if !l.kill_names.is_empty() {
        v.push(format!("programs {}", l.kill_names.join(", ")));
    }
    if !l.stop_units.is_empty() {
        v.push(format!("services {}", l.stop_units.join(", ")));
    }
    if !l.kill_ports.is_empty() {
        v.push(format!(
            "whatever listens on ports {}",
            l.kill_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !l.kill_patterns.is_empty() {
        v.push(format!("processes matching {}", l.kill_patterns.join(", ")));
    }
    if !l.crontab_users.is_empty() {
        v.push(format!("the crontabs of {}", l.crontab_users.join(", ")));
    }
    if v.is_empty() {
        "nothing (the [lockdown] list is empty; SSH and Tailscale always stay up)".into()
    } else {
        v.join("; ")
    }
}

fn cfg_heartbeat_empty(c: &Config) -> bool {
    c.heartbeat.url.is_empty()
}

// ---------- settings and questions ----------

/// What setup will put in place. Nothing is written while it's gathered and checked.
struct Plan {
    cfg: Config,
    secrets: Secrets,
    /// New settings to write; false keeps the existing files.
    write: bool,
    /// Password typed interactively, so it can be asked again.
    asked: bool,
}

fn settings(a: &Answers) -> Result<Plan> {
    let cfg_path = Path::new(CONFIG_PATH);
    if cfg_path.exists() && !a.force {
        println!("settings: keeping {CONFIG_PATH} (--force to start over)");
        return Ok(Plan {
            cfg: Config::load(cfg_path)?,
            secrets: Secrets::load(Path::new(SECRETS_PATH)).unwrap_or_default(),
            write: false,
            asked: false,
        });
    }
    let shell = a
        .from_shell
        .clone()
        .or_else(|| Some(PathBuf::from("/etc/server-audit.conf")).filter(|p| p.exists()));
    let (mut cfg, mut secrets) = match &shell {
        Some(p) => {
            let m = crate::migrate::from_shell(
                &std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?,
            );
            println!("settings: taken from {}", p.display());
            for n in &m.notes {
                println!("  note: {n}");
            }
            (m.config, m.secrets)
        }
        None => (Config::default(), Secrets::default()),
    };
    let profile = profile(a);
    if shell.is_none() {
        cfg = Config::for_profile(profile);
    } else {
        cfg.profile = profile;
    }
    if shell.is_none() {
        println!("== Email for alerts and reports");
        if a.smtp_url.is_none() && !a.yes {
            println!("  1) Gmail   2) Outlook / Microsoft 365   3) Zoho   4) other SMTP server");
        }
        cfg.mail.smtp_url = match a.smtp_url.clone() {
            Some(u) => u,
            None => match ask("choose", "1", a.yes).as_str() {
                "2" => "smtp://smtp.office365.com:587".into(),
                "3" => "smtps://smtp.zoho.com:465".into(),
                "4" => {
                    let host = ask("SMTP host", "", false);
                    let port = ask("port", "587", false);
                    if port == "465" {
                        format!("smtps://{host}:465")
                    } else {
                        format!("smtp://{host}:{port}")
                    }
                }
                _ => "smtps://smtp.gmail.com:465".into(),
            },
        };
        let to =
            a.to.clone()
                .unwrap_or_else(|| ask("send alerts to (email)", "", a.yes));
        cfg.mail.to = to
            .split([',', ' '])
            .filter(|x| !x.is_empty())
            .map(String::from)
            .collect();
        cfg.mail.username = a.username.clone().unwrap_or_else(|| {
            ask(
                "SMTP login",
                cfg.mail.to.first().map(String::as_str).unwrap_or(""),
                a.yes,
            )
        });
        secrets.smtp_password = match &a.password_file {
            Some(f) => std::fs::read_to_string(f)
                .with_context(|| format!("reading {}", f.display()))?
                .trim()
                .replace(' ', ""),
            None if a.yes => String::new(),
            None => ask_secret("SMTP password / app password"),
        };
        println!("== Full audit schedule");
        cfg.schedule.every = match a
            .every
            .clone()
            .unwrap_or_else(|| ask("daily, weekly or monthly", "daily", a.yes))
            .as_str()
        {
            "weekly" => Every::Weekly,
            "monthly" => Every::Monthly,
            _ => Every::Daily,
        };
        cfg.schedule.day = match cfg.schedule.every {
            Every::Daily => String::new(),
            Every::Weekly => a
                .day
                .clone()
                .unwrap_or_else(|| ask("day (mon..sun)", "mon", a.yes)),
            Every::Monthly => a
                .day
                .clone()
                .unwrap_or_else(|| ask("day of month (1..28)", "1", a.yes)),
        };
        cfg.schedule.hour = a
            .hour
            .unwrap_or_else(|| ask("hour (0..23)", "1", a.yes).parse().unwrap_or(1));
        let tz0 = sys::read("/etc/timezone")
            .map(|t| t.trim().to_string())
            .unwrap_or_else(|| {
                run(
                    "timedatectl",
                    &["show", "-p", "Timezone", "--value"],
                    secs(10),
                )
                .stdout
                .trim()
                .to_string()
            });
        cfg.schedule.timezone = a
            .timezone
            .clone()
            .unwrap_or_else(|| ask("time zone (e.g. Asia/Dhaka)", &tz0, a.yes));
        owners(a, &mut cfg)?;
        agent_account(a, &mut cfg);
        println!("== When pahara sees a near-certain break-in");
        if a.live.is_none() && !a.yes {
            println!(
                "  1) isolate    cut the internet (Tailscale and the addresses you list still get in)"
            );
            println!("  2) lockdown   stop the services listed in the settings; internet stays on");
            println!("  3) email      only send an alert");
        }
        cfg.response.live = match a
            .live
            .clone()
            .unwrap_or_else(|| {
                let d = match cfg.response.live {
                    Live::Isolate => "1",
                    Live::Lockdown => "2",
                    Live::Email => "3",
                };
                ask("choose", d, a.yes)
            })
            .trim()
        {
            "2" | "lockdown" => Live::Lockdown,
            "3" | "email" => Live::Email,
            _ => Live::Isolate,
        };
        if cfg.response.live == Live::Isolate {
            way_back_in(a, &mut cfg);
        }
        println!("== When the nightly audit finds a critical problem");
        if !a.yes {
            println!(
                "  1) lockdown   email, then stop: {}",
                lockdown_summary(&cfg)
            );
            println!("  2) email      only report it");
            println!("  Change later: response.on_critical and [lockdown] in the settings.");
        }
        let d = match cfg.response.on_critical {
            crate::config::OnCritical::Lockdown => "1",
            crate::config::OnCritical::Email => "2",
        };
        cfg.response.on_critical = match ask("choose", d, a.yes).trim() {
            "2" | "email" => crate::config::OnCritical::Email,
            _ => crate::config::OnCritical::Lockdown,
        };
        cfg.heartbeat.url = a.heartbeat.clone().unwrap_or_else(|| {
            ask(
                "silence alarm ping URL (healthchecks.io, Uptime Kuma...; empty to skip)",
                "",
                a.yes,
            )
        });
        cfg.remote_syslog.target = a.remote_syslog.clone().unwrap_or_else(|| {
            ask(
                "off-machine logs, syslog server host:port (empty to skip)",
                "",
                a.yes,
            )
        });
    } else {
        // the old shell config is only a starting point: given answers win, and missing mail
        // settings are asked for
        over_shell(a, &mut cfg, &mut secrets)?;
    }
    Ok(Plan {
        cfg,
        secrets,
        write: true,
        asked: a.password_file.is_none() && !a.yes,
    })
}

/// Isolation needs a way back in: connected Tailscale or SSH from listed addresses. Ask until there
/// is one, or let the user pick lockdown or email instead. `--yes` and `--isolate-allow` don't ask;
/// preflight catches a missing way in.
/// Signs of a machine someone sits at: a battery or a graphical login.
fn looks_like_workstation() -> bool {
    let battery = std::fs::read_dir("/sys/class/power_supply")
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with("BAT"));
    battery
        || run(
            "systemctl",
            &["is-active", "--quiet", "display-manager.service"],
            secs(10),
        )
        .ok
}

fn profile(a: &Answers) -> crate::config::Profile {
    use crate::config::Profile;
    let suggest = if looks_like_workstation() { "2" } else { "1" };
    if a.profile.is_none() && !a.yes {
        println!("== What is this machine");
        println!("  1) server        a quiet production machine: anything unusual matters");
        println!(
            "  2) workstation   people work on it (a laptop, a dev machine): their own work is quieter,"
        );
        println!("                   break-in signs are not; responses only email by default");
    }
    let pick = a
        .profile
        .clone()
        .unwrap_or_else(|| ask("choose", suggest, a.yes));
    match pick.trim() {
        "2" | "workstation" => Profile::Workstation,
        _ => Profile::Server,
    }
}

pub const AGENT_USER: &str = "agent";

fn account_exists(name: &str) -> bool {
    sys::read("/etc/passwd")
        .unwrap_or_default()
        .lines()
        .any(|l| l.split(':').next() == Some(name))
}

/// Offer an account that only runs AI agents: they can't read the owners' keys and files at all.
fn agent_account(a: &Answers, cfg: &mut Config) {
    if !a.agent_user && !a.yes {
        println!("== AI agents (Claude Code, Codex, Gemini CLI...)");
        println!(
            "  They are watched with zero trust. Run as their own account, they can't read your keys or files at all."
        );
    }
    let make = a.agent_user
        || (!a.yes
            && ask(
                &format!("create an '{AGENT_USER}' account for running agents? (y/n)"),
                "n",
                false,
            )
            .starts_with('y'));
    if make && !cfg.agents.users.iter().any(|u| u == AGENT_USER) {
        cfg.agents.users.push(AGENT_USER.into());
    }
}

/// The people who work on this machine, with their current SSH keys.
fn owners(a: &Answers, cfg: &mut Config) -> Result<()> {
    let me = std::env::var("SUDO_USER")
        .ok()
        .filter(|u| !u.is_empty() && u != "root")
        .unwrap_or_default();
    if a.owner.is_none() && !a.yes {
        println!("== Who works on this machine");
        println!(
            "  Their logins are known by SSH key, not by address (many people can share one IPv4 address)."
        );
    }
    let names = a.owner.clone().unwrap_or_else(|| {
        ask(
            "owner accounts (comma-separated; empty for none)",
            &me,
            a.yes,
        )
    });
    for u in names
        .split([',', ' '])
        .map(str::trim)
        .filter(|u| !u.is_empty())
    {
        let found = crate::owners::keys_of(u)?;
        // an account's authorized_keys can hold other people's keys: let them pick
        let mut keys: Vec<String> = found.iter().map(|k| k.0.clone()).collect();
        if !a.yes && found.len() > 1 {
            println!("  {u}'s authorized_keys:");
            for (i, (k, c)) in found.iter().enumerate() {
                println!("    {}) {c} ({k})", i + 1);
            }
            let pick = ask(
                &format!("which are {u}'s own? (all, or numbers like 1,3)"),
                "all",
                false,
            );
            if pick.trim() != "all" {
                keys = pick
                    .split([',', ' '])
                    .filter_map(|n| n.trim().parse::<usize>().ok())
                    .filter_map(|n| found.get(n.wrapping_sub(1)).map(|k| k.0.clone()))
                    .collect();
            }
        }
        if keys.is_empty() {
            println!("  {u}: no SSH keys; only local logins count as theirs");
        }
        crate::owners::add_exact(cfg, u, &keys, "")?;
    }
    Ok(())
}

fn way_back_in(a: &Answers, cfg: &mut Config) {
    let ts_installed = has("tailscale");
    let ts_up = ts_installed
        && crate::respond::tailscale_connected(
            &run("tailscale", &["status", "--json"], secs(10)).stdout,
        );
    let list = |v: &str| -> Vec<String> {
        v.split([',', ' '])
            .filter(|x| !x.is_empty())
            .map(String::from)
            .collect()
    };
    if let Some(x) = &a.isolate_allow {
        cfg.response.isolate_allow_ssh_from = list(x);
        return;
    }
    // suggest this session's address (never filled in automatically with --yes)
    let here = if a.yes { None } else { login_address() };
    println!("== Who can still log in while isolated");
    println!(
        "  Tailscale SSH: {}",
        if ts_up {
            "yes"
        } else if ts_installed {
            "no (Tailscale is not connected)"
        } else {
            "no (no Tailscale here)"
        }
    );
    loop {
        let allow = ask(
            "also allow SSH from (your computer's public IP, comma separated; 'none' for none)",
            here.as_deref().unwrap_or(""),
            a.yes,
        );
        let allow = if allow.trim().eq_ignore_ascii_case("none") {
            String::new()
        } else {
            allow
        };
        cfg.response.isolate_allow_ssh_from = list(&allow);
        if a.yes || ts_up || !cfg.response.isolate_allow_ssh_from.is_empty() {
            return;
        }
        println!(
            "  !! With no address and {}, isolating would leave no way back in.",
            if ts_installed {
                "Tailscale not connected (to use it: sudo tailscale up)"
            } else {
                "no Tailscale"
            }
        );
        println!(
            "     1) list an address   2) lock down instead (stops what [lockdown] lists, keeps the network)   3) email only"
        );
        match ask("choose", "1", false).as_str() {
            "2" => {
                cfg.response.live = Live::Lockdown;
                println!("  on a break-in sign: lock down");
                return;
            }
            "3" => {
                cfg.response.live = Live::Email;
                println!("  on a break-in sign: email only");
                return;
            }
            _ => {}
        }
    }
}

/// Address of the SSH session on this terminal, to suggest.
fn login_address() -> Option<String> {
    let tty = std::fs::read_link("/proc/self/fd/0").ok()?;
    let tty = tty.to_str()?.strip_prefix("/dev/")?.to_string();
    run("who", &[], secs(10))
        .stdout
        .lines()
        .filter(|l| l.split_whitespace().nth(1) == Some(tty.as_str()))
        .find_map(|l| {
            let a = l.rsplit_once('(')?.1.trim_end_matches(')');
            a.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string())
        })
}

/// Apply command-line answers over settings imported from the shell config, then ask for missing
/// mail settings.
fn over_shell(a: &Answers, cfg: &mut Config, secrets: &mut Secrets) -> Result<()> {
    let list = |v: &str| -> Vec<String> {
        v.split([',', ' '])
            .filter(|x| !x.is_empty())
            .map(String::from)
            .collect()
    };
    if let Some(u) = &a.smtp_url {
        cfg.mail.smtp_url = u.clone();
    }
    if let Some(t) = &a.to {
        cfg.mail.to = list(t);
    }
    if let Some(u) = &a.username {
        cfg.mail.username = u.clone();
    }
    if let Some(f) = &a.password_file {
        secrets.smtp_password = std::fs::read_to_string(f)
            .with_context(|| format!("reading {}", f.display()))?
            .trim()
            .replace(' ', "");
    }
    if let Some(e) = &a.every {
        cfg.schedule.every = match e.as_str() {
            "weekly" => Every::Weekly,
            "monthly" => Every::Monthly,
            _ => Every::Daily,
        };
    }
    if let Some(d) = &a.day {
        cfg.schedule.day = d.clone();
    }
    if let Some(h) = a.hour {
        cfg.schedule.hour = h;
    }
    if let Some(z) = &a.timezone {
        cfg.schedule.timezone = z.clone();
    }
    if let Some(l) = &a.live {
        cfg.response.live = match l.as_str() {
            "lockdown" => Live::Lockdown,
            "email" => Live::Email,
            _ => Live::Isolate,
        };
    }
    if let Some(x) = &a.isolate_allow {
        cfg.response.isolate_allow_ssh_from = list(x);
    }
    if let Some(h) = &a.heartbeat {
        cfg.heartbeat.url = h.clone();
    }
    if let Some(r) = &a.remote_syslog {
        cfg.remote_syslog.target = r.clone();
    }
    if cfg.mail.to.is_empty() {
        cfg.mail.to = list(&ask("send alerts to (email)", "", a.yes));
    }
    if cfg.mail.username.is_empty() {
        cfg.mail.username = ask(
            "SMTP login",
            cfg.mail.to.first().map(String::as_str).unwrap_or(""),
            a.yes,
        );
    }
    if secrets.smtp_password.is_empty() && !a.yes {
        secrets.smtp_password = ask_secret("SMTP password / app password");
    }
    Ok(())
}

// ---------- checks before any change ----------

/// Check everything before changing anything: required programs, settings, and a real SMTP login.
/// With `--no-systemd` (bare test containers, often offline) gaps are only noted.
fn preflight(a: &Answers, plan: &mut Plan, no_commands: bool) -> Result<()> {
    let test = a.no_systemd;
    let mut gaps: Vec<String> = vec![];
    if !test && !systemd_up() {
        gaps.push("systemd is not running here; pahara's services need it".into());
    }
    if (plan.cfg.decoys.enabled || !no_commands)
        && !(has("auditctl") && Path::new("/etc/audit").is_dir())
    {
        gaps.push("auditd is not installed: attack-command detection and decoys need it (sudo apt install auditd, or sudo pahara harden --apply auditd)".into());
    }
    if (plan.cfg.autoban.enabled || plan.cfg.response.live == crate::config::Live::Isolate)
        && !has("nft")
    {
        gaps.push(
            "nftables is not installed: bans and isolation need it (sudo apt install nftables)"
                .into(),
        );
    }
    for p in plan
        .cfg
        .problems()
        .into_iter()
        .chain(plan.cfg.environment())
    {
        // missing programs are already listed above
        if !p.contains("(nft) is not installed") {
            gaps.push(format!("settings: {p}"));
        }
    }
    if plan.cfg.mail.to.is_empty() {
        gaps.push("no address to send alerts to (mail.to)".into());
    } else {
        let mut tries = 0;
        loop {
            match crate::mail::check_login(&plan.cfg.mail, &plan.secrets) {
                crate::mail::Login::Ok => {
                    println!("  mail login: accepted by the server");
                    break;
                }
                crate::mail::Login::Refused(why) if plan.asked && tries < 3 => {
                    tries += 1;
                    println!("  mail login refused: {why}");
                    plan.secrets.smtp_password = ask_secret("SMTP password / app password, again");
                }
                crate::mail::Login::Refused(why) => {
                    gaps.push(format!(
                        "the mail server refused the login: {why}{}",
                        if plan.write {
                            ""
                        } else {
                            " (fix /etc/pahara/secrets.toml, or run setup --force to start over)"
                        }
                    ));
                    break;
                }
                crate::mail::Login::Unreachable(why) => {
                    gaps.push(format!(
                        "the mail server could not be reached, so alerts could not be sent: {why}"
                    ));
                    break;
                }
            }
        }
    }
    if gaps.is_empty() {
        return Ok(());
    }
    if test {
        for g in &gaps {
            println!("  note: {g}");
        }
        return Ok(());
    }
    bail!(
        "setup can't finish, so nothing was installed or changed:\n  - {}\nFix these and run setup again.",
        gaps.join("\n  - ")
    )
}

// ---------- apply with rollback ----------

/// Changes made so far, so a later failure can restore the machine: all of setup or none of it.
#[derive(Default)]
struct Undo {
    steps: Vec<Step>,
}

enum Step {
    /// A file as it was (None: didn't exist): contents, mode, owner, group.
    File(PathBuf, Option<(Vec<u8>, u32, u32, u32)>),
    /// A directory setup created.
    Dir(PathBuf),
    /// The pahara user, created by setup.
    User,
    /// An account for agents, created by setup (with its new, empty home).
    Account(String),
    Decoys,
    /// (unit, was enabled, was running)
    Units(Vec<(String, bool, bool)>),
    /// Run after the files recorded later are restored.
    Reload(&'static str),
}

impl Undo {
    fn file(&mut self, p: &Path) {
        use std::os::unix::fs::MetadataExt;
        let before = std::fs::symlink_metadata(p)
            .ok()
            .filter(|m| m.is_file())
            .and_then(|m| Some((std::fs::read(p).ok()?, m.mode() & 0o7777, m.uid(), m.gid())));
        self.steps.push(Step::File(p.to_path_buf(), before));
    }

    /// Create a directory and missing parents, remembering the new ones.
    fn dir(&mut self, p: &Path) -> Result<()> {
        let mut new: Vec<PathBuf> = p
            .ancestors()
            .take_while(|d| !d.exists())
            .map(Path::to_path_buf)
            .collect();
        std::fs::create_dir_all(p).with_context(|| format!("creating {}", p.display()))?;
        new.reverse();
        self.steps.extend(new.into_iter().map(Step::Dir));
        Ok(())
    }

    fn roll_back(self) -> Vec<String> {
        use std::os::unix::fs::PermissionsExt;
        let mut done = vec![];
        for s in self.steps.into_iter().rev() {
            match s {
                Step::File(p, Some((bytes, mode, uid, gid))) => {
                    let ok = std::fs::write(&p, &bytes).is_ok()
                        && std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode))
                            .is_ok()
                        && std::os::unix::fs::chown(&p, Some(uid), Some(gid)).is_ok();
                    done.push(format!(
                        "{} {}",
                        if ok {
                            "put back"
                        } else {
                            "!! could not put back"
                        },
                        p.display()
                    ));
                }
                Step::File(p, None) => {
                    if crate::fsutil::delete(&p).is_ok_and(|gone| gone) {
                        done.push(format!("removed {}", p.display()));
                    }
                }
                Step::Dir(p) => {
                    if crate::fsutil::delete(&p).is_ok_and(|gone| gone) {
                        done.push(format!("removed {}", p.display()));
                    }
                }
                Step::User => {
                    let ok = run("userdel", &["pahara"], secs(30)).ok;
                    done.push(if ok {
                        "removed the pahara user".into()
                    } else {
                        "!! could not remove the pahara user (sudo userdel pahara)".into()
                    });
                }
                Step::Account(u) => {
                    let ok = run("userdel", &["--remove", &u], secs(30)).ok;
                    done.push(if ok {
                        format!("removed the account {u}")
                    } else {
                        format!("!! could not remove the account {u} (sudo userdel -r {u})")
                    });
                }
                Step::Decoys => {
                    if let Ok(gone) = crate::decoys::remove(Path::new(crate::audit::STATE_DIR)) {
                        done.push(format!("removed {} decoys", gone.len()));
                    }
                }
                Step::Units(units) => {
                    let _ = run("systemctl", &["daemon-reload"], secs(60));
                    for (u, enabled, active) in units.iter().rev() {
                        if !enabled {
                            let _ = run("systemctl", &["disable", "--now", u], secs(120));
                        } else if *active {
                            let _ = run("systemctl", &["restart", u], secs(120));
                        }
                    }
                    done.push("services back as they were".into());
                }
                Step::Reload(what) => {
                    let _ = match what {
                        "augenrules" => run("augenrules", &["--load"], secs(60)),
                        "auditd" => run("pkill", &["-HUP", "-x", "auditd"], secs(10)),
                        "rsyslog" => run("systemctl", &["try-restart", "rsyslog"], secs(60)),
                        _ => run("systemctl", &["daemon-reload"], secs(60)),
                    };
                }
            }
        }
        done
    }
}

/// Apply setup, recording each change in `undo` first. On error the caller rolls everything back.
fn apply(a: &Answers, plan: &Plan, no_commands: bool, undo: &mut Undo) -> Result<Option<String>> {
    let cfg = &plan.cfg;
    ensure_user_and_folders(undo)?;
    for u in cfg.agents.users.iter().filter(|u| !account_exists(u)) {
        if !run(
            "useradd",
            &["--create-home", "--user-group", "--shell", "/bin/bash", u],
            secs(30),
        )
        .ok
        {
            bail!("could not create the account {u}");
        }
        undo.steps.push(Step::Account(u.clone()));
        let _ = run("passwd", &["--lock", u], secs(10));
        let _ = run("chmod", &["750", &format!("/home/{u}")], secs(10));
        println!("account: {u} created for AI agents (sudo -iu {u}, then start the agent)");
    }
    let state = PathBuf::from(crate::audit::STATE_DIR);
    for d in ["collector", "evidence"] {
        undo.dir(&state.join(d))?;
    }
    let cfg_path = Path::new(CONFIG_PATH);
    undo.file(cfg_path);
    undo.file(Path::new(SECRETS_PATH));
    if plan.write {
        crate::fsutil::write_atomic_group(
            cfg_path,
            format!(
                "# pahara settings (pahara setup). Check: sudo pahara check-config\n\n{}",
                cfg.to_toml()
            )
            .as_bytes(),
            0o640,
            crate::fsutil::gid_of("pahara"),
        )?;
        crate::fsutil::write_atomic(
            Path::new(SECRETS_PATH),
            toml::to_string(&plan.secrets)?.as_bytes(),
            0o600,
        )?;
        println!(
            "settings: written to {CONFIG_PATH} (and the password to {SECRETS_PATH}, root only)"
        );
    } else {
        // the analyzer must be able to read it whoever wrote it (migrate, an editor, umask 077)
        crate::fsutil::fix_access(cfg_path, 0o640, crate::fsutil::gid_of("pahara"))?;
    }

    // auditd: command and module records, capped; decoys
    if has("auditctl") && Path::new("/etc/audit").is_dir() {
        let rules = std::fs::read_to_string(Path::new(SHARE).join("audit/pahara.rules"))
            .unwrap_or_else(|_| include_str!("../packaging/audit/pahara.rules").to_string());
        let rules = if no_commands {
            rules
                .lines()
                .filter(|l| !l.contains("-k exec"))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n"
        } else {
            rules
        };
        // augenrules rewrites audit.rules and keeps audit.rules.prev: restore both last, after
        // reloading from the restored rules.d
        undo.file(Path::new("/etc/audit/audit.rules"));
        undo.file(Path::new("/etc/audit/audit.rules.prev"));
        undo.steps.push(Step::Reload("augenrules"));
        undo.dir(Path::new("/etc/audit/rules.d"))?;
        undo.file(Path::new(AUDIT_RULES));
        crate::fsutil::write_atomic(Path::new(AUDIT_RULES), rules.as_bytes(), 0o640)?;
        undo.steps.push(Step::Reload("auditd"));
        undo.file(Path::new(AUDITD_CONF));
        undo.file(Path::new(AUDITD_BACKUP));
        tune_auditd();
        let _ = run("augenrules", &["--load"], secs(60));
        let _ = run("auditctl", &["-f", "1", "-b", "8192"], secs(10));
        println!(
            "auditd: rules installed{}",
            if no_commands {
                " (without recording every command)"
            } else {
                ""
            }
        );
    } else {
        println!(
            "auditd is not installed: attack-command detection and decoys need it. Fix: sudo pahara harden --apply auditd, then run setup again."
        );
    }
    if cfg.decoys.enabled && has("auditctl") {
        let fresh = !state.join("decoys").exists();
        if fresh {
            undo.steps.push(Step::Decoys);
        }
        let made = crate::decoys::install(cfg, &state)?;
        println!(
            "decoys: {} placed at random (list: sudo pahara decoys list)",
            made.len()
        );
    }
    if has("auditctl") && Path::new("/etc/audit/rules.d").is_dir() {
        undo.file(Path::new(crate::homes::RULES));
        undo.file(Path::new(crate::homes::MAP));
        let n = crate::homes::refresh()?;
        println!("home folders: {n} credential and startup files watched");
    }

    // schedule
    let systemd = systemd_up() && !a.no_systemd;
    if systemd {
        undo.steps.push(Step::Reload("daemon"));
        let dropin = Path::new("/etc/systemd/system/pahara-audit.timer.d");
        undo.dir(dropin)?;
        undo.file(&dropin.join("schedule.conf"));
        let unit = crate::schedule_dropin(cfg);
        crate::fsutil::write_atomic(&dropin.join("schedule.conf"), unit.as_bytes(), 0o644)?;
    }
    undo.steps.push(Step::Reload("rsyslog"));
    undo.file(Path::new(RSYSLOG));
    remote_syslog(cfg)?;

    // baseline, then services. Re-running setup never accepts interim changes; that's `audit
    // --accept`.
    if state.join("base").join("keys").exists() || state.join("base").join(".manifest").exists() {
        println!(
            "\nbaseline: keeping the existing one (sudo pahara audit --accept takes a new one)"
        );
    } else {
        println!("\ntaking the baseline (a few minutes)...");
        undo.dir(&state.join("base"))?;
        crate::audit::run(cfg, None, &state, crate::audit::Mode::Accept)
            .context("taking the baseline")?;
    }
    if systemd {
        let active = |u: &str| run("systemctl", &["is-active", "--quiet", u], secs(10)).ok;
        let enabled = |u: &str| run("systemctl", &["is-enabled", "--quiet", u], secs(10)).ok;
        undo.steps.push(Step::Units(
            UNITS
                .iter()
                .map(|u| (u.to_string(), enabled(u), active(u)))
                .collect(),
        ));
        let _ = run("systemctl", &["daemon-reload"], secs(60));
        for u in UNITS {
            let o = run("systemctl", &["enable", "--now", u], secs(120));
            if !o.ok {
                bail!("{u} could not be started: {}", o.stderr.trim());
            }
            // already running from an earlier setup: restart to pick up new settings and decoys
            if !u.ends_with(".timer") {
                let _ = run("systemctl", &["try-restart", u], secs(120));
            }
        }
        // a service that dies right after start (sandbox refusal, bad settings) must fail setup
        std::thread::sleep(std::time::Duration::from_secs(5));
        for u in UNITS {
            if !active(u) {
                let log = run(
                    "journalctl",
                    &["-u", u, "-n", "15", "--no-pager", "-o", "cat"],
                    secs(20),
                )
                .stdout;
                bail!("{u} stopped right after starting:\n{}", log.trim());
            }
            println!("{u}: on");
        }
        // final check: an email actually goes out
        crate::mail::send(
            &cfg.mail,
            &plan.secrets,
            &format!("[{}] pahara is set up", sys::hostname()),
            "pahara is watching this machine.\n",
        )
        .context("the first email")?;
        println!("\ntest email sent to {}", cfg.mail.to.join(", "));
    } else {
        println!("\nservices and the test email skipped (--no-systemd)");
    }
    // recovery code for when email stops working (shown once, only the hash is kept)
    undo.file(Path::new(crate::guard::RECOVERY));
    crate::guard::make_recovery()
}

fn ensure_user_and_folders(undo: &mut Undo) -> Result<()> {
    let has_user = sys::read("/etc/passwd")
        .unwrap_or_default()
        .lines()
        .any(|l| l.starts_with("pahara:"));
    if !has_user {
        let conf = Path::new("/usr/lib/sysusers.d/pahara.conf");
        let ok =
            conf.exists() && run("systemd-sysusers", &[&conf.display().to_string()], secs(30)).ok;
        if !ok
            && !run(
                "useradd",
                &[
                    "--system",
                    "--no-create-home",
                    "--home-dir",
                    "/nonexistent",
                    "--shell",
                    "/usr/sbin/nologin",
                    "pahara",
                ],
                secs(30),
            )
            .ok
        {
            bail!("could not create the pahara user");
        }
        undo.steps.push(Step::User);
    }
    for (d, mode) in [
        ("/etc/pahara", "750"),
        (crate::audit::STATE_DIR, "750"),
        ("/var/lib/pahara/watch", "700"),
    ] {
        undo.dir(Path::new(d))?;
        let _ = run("chmod", &[mode, d], secs(10));
    }
    let _ = run(
        "chgrp",
        &["pahara", "/etc/pahara", crate::audit::STATE_DIR],
        secs(10),
    );
    let _ = run(
        "chown",
        &["pahara:pahara", "/var/lib/pahara/watch"],
        secs(10),
    );
    Ok(())
}

const AUDITD_CONF: &str = "/etc/audit/auditd.conf";

const AUDITD_BACKUP: &str = "/etc/audit/auditd.conf.before-pahara";

/// Make auditd keep enough and keep running: back up the config first (restored by `--remove`),
/// only ever raise sizes, keep any log format already set (pahara reads RAW and ENRICHED), then
/// reload.
fn tune_auditd() {
    let p = Path::new(AUDITD_CONF);
    let Some(text) = sys::read_capped(p, 1 << 20) else {
        return;
    };
    if !Path::new(AUDITD_BACKUP).exists() {
        let _ = crate::fsutil::write_atomic(Path::new(AUDITD_BACKUP), text.as_bytes(), 0o640);
    }
    let get = |k: &str| {
        text.lines()
            .find(|l| l.split('=').next().is_some_and(|x| x.trim() == k))
            .and_then(|l| l.split_once('='))
            .map(|(_, v)| v.trim().to_string())
    };
    let at_least = |k: &str, min: u64| {
        let v = get(k)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            .max(min);
        v.to_string()
    };
    let mut want: Vec<(&str, String)> = vec![
        ("max_log_file", at_least("max_log_file", 8)),
        ("num_logs", at_least("num_logs", 3)),
        ("max_log_file_action", "ROTATE".into()),
        ("space_left_action", "SYSLOG".into()),
        ("disk_error_action", "SYSLOG".into()),
    ];
    if get("log_format").is_none() {
        want.push(("log_format", "RAW".into()));
    }
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    for (k, v) in want {
        let line = format!("{k} = {v}");
        match lines
            .iter_mut()
            .find(|l| l.split('=').next().is_some_and(|x| x.trim() == k))
        {
            Some(l) => *l = line,
            None => lines.push(line),
        }
    }
    let new = lines.join("\n") + "\n";
    if new != text {
        let _ = crate::fsutil::write_atomic(p, new.as_bytes(), 0o640);
        // auditd reloads on HUP (its unit refuses manual restarts)
        let _ = run("pkill", &["-HUP", "-x", "auditd"], secs(10));
    }
}

fn remote_syslog(cfg: &Config) -> Result<()> {
    let t = &cfg.remote_syslog.target;
    if t.is_empty() {
        if Path::new(RSYSLOG).exists() {
            crate::fsutil::delete(Path::new(RSYSLOG)).map_err(anyhow::Error::msg)?;
            let _ = run("systemctl", &["restart", "rsyslog"], secs(60));
        }
        return Ok(());
    }
    if !has("rsyslogd") {
        println!(
            "off-machine logs: rsyslog is not installed (apt install rsyslog{}), skipped",
            if cfg.remote_syslog.tls {
                " rsyslog-gnutls"
            } else {
                ""
            }
        );
        return Ok(());
    }
    let Some((host, port)) = crate::config::host_port(t) else {
        bail!("remote_syslog.target '{t}' is not host:port")
    };
    let ca = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
    ]
    .into_iter()
    .find(|p| Path::new(p).exists())
    .unwrap_or("/etc/ssl/certs/ca-certificates.crt");
    let tls = if cfg.remote_syslog.tls {
        format!(
            " StreamDriver=\"gtls\" StreamDriverMode=\"1\" StreamDriverAuthMode=\"x509/name\" StreamDriverPermittedPeers=\"{host}\""
        )
    } else {
        String::new()
    };
    let conf = format!(
        "# pahara: copy security logs off this machine (pahara setup)\n{}if ($syslogfacility-text == \"auth\" or $syslogfacility-text == \"authpriv\" or $programname startswith \"pahara\") then {{\n  action(type=\"omfwd\" target=\"{host}\" port=\"{port}\" protocol=\"tcp\"{tls} queue.type=\"LinkedList\" queue.filename=\"pahara_fwd\" queue.maxDiskSpace=\"100m\" queue.saveOnShutdown=\"on\" action.resumeRetryCount=\"-1\")\n}}\n",
        if cfg.remote_syslog.tls {
            format!("global(DefaultNetstreamDriverCAFile=\"{ca}\")\n")
        } else {
            String::new()
        }
    );
    crate::fsutil::write_atomic(Path::new(RSYSLOG), conf.as_bytes(), 0o644)?;
    if run("rsyslogd", &["-N1"], secs(60)).ok {
        let _ = run("systemctl", &["restart", "rsyslog"], secs(60));
        println!(
            "off-machine logs: forwarding to {host}:{port}{}",
            if cfg.remote_syslog.tls {
                " over TLS"
            } else {
                ""
            }
        );
    } else {
        crate::fsutil::delete(Path::new(RSYSLOG)).map_err(anyhow::Error::msg)?;
        println!("!! rsyslog refused the forwarding settings; logs stay on this machine");
    }
    Ok(())
}

/// The older shell version watches the same things with its own decoys and bans; two watchers
/// conflict.
/// The older shell tool's cron job. It runs its own lockdown and email.
pub const OLD_CRON: &str = "/etc/cron.d/server-audit";

fn old_tool(a: &Answers) {
    if Path::new(OLD_CRON).exists() {
        let off = ask(
            &format!(
                "the older shell tool still runs from {OLD_CRON} (its own lockdown and email); turn it off now? (y/n)"
            ),
            "y",
            a.yes,
        );
        // cron skips file names with a dot, so a rename turns it off and keeps it
        let to = format!("{OLD_CRON}.disabled");
        if off.starts_with('y') {
            match std::fs::rename(OLD_CRON, &to) {
                Ok(()) => println!("{OLD_CRON}: off (kept as {to})"),
                Err(e) => println!("could not turn it off ({e}): sudo mv {OLD_CRON} {to}"),
            }
        } else {
            println!("!! left on: it can lock down on its own. Later: sudo mv {OLD_CRON} {to}");
        }
    }
    for old in ["server-watch.service", "server-audit.timer"] {
        if !run("systemctl", &["is-enabled", "--quiet", old], secs(10)).ok {
            continue;
        }
        // offer to disable it (its settings and logs stay)
        let off = ask(
            &format!("the older shell tool is still on ({old}); turn it off now? (y/n)"),
            "y",
            a.yes,
        );
        if off.starts_with('y') {
            let o = run("systemctl", &["disable", "--now", old], secs(60));
            println!(
                "{old}: {}",
                if o.ok {
                    "off".to_string()
                } else {
                    format!(
                        "could not turn it off ({}): sudo systemctl disable --now {old}",
                        o.stderr.trim()
                    )
                }
            );
        } else {
            println!(
                "!! left on: two watchers confuse each other. Later: sudo systemctl disable --now {old}"
            );
        }
    }
}

// ---------- switch off ----------

/// Undo setup: services off, decoys and rules removed, bans and isolation lifted. Settings, logs
/// and evidence stay.
pub fn remove() -> Result<Vec<String>> {
    if !crate::fsutil::running_as_root() {
        bail!("run as root (sudo pahara setup --remove)");
    }
    let mut done = vec![];
    let st = Path::new(crate::audit::STATE_DIR);
    // a lockdown keeps crontabs in the state dir: restore them first
    if st.join("LOCKDOWN").exists() {
        done.extend(crate::lockdown::unlock(st));
    }
    if systemd_up() {
        for u in UNITS.iter().rev() {
            let _ = run("systemctl", &["disable", "--now", u], secs(120));
        }
        done.push("services stopped and disabled".to_string());
    }
    let gone = crate::decoys::remove(Path::new(crate::audit::STATE_DIR))?;
    done.push(format!("{} decoys removed", gone.len()));
    for f in [
        AUDIT_RULES,
        crate::homes::RULES,
        crate::homes::MAP,
        RSYSLOG,
        "/etc/systemd/system/pahara-audit.timer.d/schedule.conf",
    ] {
        let _ = crate::fsutil::delete(Path::new(f));
    }
    let _ = run("augenrules", &["--load"], secs(60));
    for t in [crate::respond::BAN_TABLE, crate::respond::ISOLATE_TABLE] {
        let _ = run("nft", &["delete", "table", "inet", t], secs(10));
    }
    let _ = crate::fsutil::delete(&Path::new(crate::audit::STATE_DIR).join("ISOLATED"));
    done.push("audit rules, log forwarding, bans and isolation removed".into());
    if let Some(t) = sys::read_capped(Path::new(AUDITD_BACKUP), 1 << 20)
        && crate::fsutil::write_atomic(Path::new(AUDITD_CONF), t.as_bytes(), 0o640).is_ok()
    {
        let _ = crate::fsutil::delete(Path::new(AUDITD_BACKUP));
        let _ = run("pkill", &["-HUP", "-x", "auditd"], secs(10));
        done.push("auditd settings restored".into());
    }
    if systemd_up() {
        let _ = run("systemctl", &["daemon-reload"], secs(60));
    }
    if has("rsyslogd") {
        let _ = run("systemctl", &["try-restart", "rsyslog"], secs(60));
    }
    done.push(format!(
        "kept: {CONFIG_PATH}, {SECRETS_PATH}, {} (delete them yourself if you want)",
        crate::audit::STATE_DIR
    ));
    Ok(done)
}

// ---------- purge ----------

/// Everything pahara keeps outside its package.
const DATA: [&str; 5] = [
    "/etc/pahara",
    "/var/lib/pahara",
    "/etc/systemd/system/pahara-audit.timer.d",
    "/run/pahara",
    "/run/pahara-responder",
];

/// Files a tarball install creates (packaging/install-files.sh); packages remove their own.
const TARBALL_FILES: [&str; 10] = [
    "/usr/bin/pahara",
    "/usr/lib/sysusers.d/pahara.conf",
    "/usr/lib/tmpfiles.d/pahara.conf",
    "/usr/share/pahara",
    "/usr/share/doc/pahara",
    "/usr/lib/systemd/system/pahara-analyzer.service",
    "/usr/lib/systemd/system/pahara-collector.service",
    "/usr/lib/systemd/system/pahara-responder.service",
    "/usr/lib/systemd/system/pahara-audit.service",
    "/usr/lib/systemd/system/pahara-audit.timer",
];

/// What pahara saw, kept on removal (relative to the state dir): evidence, alert history, unsent
/// alerts, audit results. Never the mail password.
const RECORDS: [&str; 11] = [
    "evidence",
    "watch/events.log",
    "watch/events.log.1",
    "watch/digest.jsonl",
    "watch/queue.json",
    "unsent-report.txt",
    "last-warnings",
    "vulns.txt",
    "hardening.score",
    "last-run",
    "last-report.txt",
];

/// Copy the records to a new root-only dir in /root (symlinks copied as links). Ok(None): nothing
/// to keep.
fn keep_records() -> Result<Option<PathBuf>> {
    use std::os::unix::fs::DirBuilderExt;
    let st = Path::new(crate::audit::STATE_DIR);
    let have: Vec<&str> = RECORDS
        .iter()
        .copied()
        .filter(|r| std::fs::symlink_metadata(st.join(r)).is_ok())
        .collect();
    if have.is_empty() {
        return Ok(None);
    }
    let stamp = jiff::Zoned::now().strftime("%Y%m%d-%H%M%S").to_string();
    let out = PathBuf::from(format!("/root/pahara-records-{stamp}"));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&out)
        .with_context(|| format!("creating {}", out.display()))?;
    for r in have {
        let to = out.join(r);
        if let Some(d) = to.parent() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(d)?;
        }
        let from = st.join(r);
        let o = run(
            "cp",
            &[
                "-a",
                "--no-dereference",
                "--",
                &from.display().to_string(),
                &to.display().to_string(),
            ],
            secs(600),
        );
        if !o.ok {
            bail!(
                "keeping {} failed, so nothing was removed: {}",
                from.display(),
                o.stderr.trim()
            );
        }
    }
    Ok(Some(out))
}

/// `pahara purge`: remove pahara and check nothing is left. Ok(true) if something remains (listed).
pub fn purge(yes: bool, backup: Option<bool>, delete_evidence: bool) -> Result<bool> {
    if !crate::fsutil::running_as_root() {
        bail!("run as root (sudo pahara purge)");
    }
    println!("pahara purge removes pahara completely from this machine:");
    println!("  - lifts a lockdown (crontabs are given back) and network isolation, removes bans");
    println!(
        "  - stops its services, removes decoys, audit rules, log forwarding, restores auditd's settings"
    );
    println!(
        "  - deletes {} (settings, the mail password, state)",
        DATA[..3].join(", ")
    );
    if delete_evidence {
        println!(
            "  - and DELETES the evidence, the alert history and the audit results (--delete-evidence)"
        );
    } else {
        println!(
            "  - keeps the evidence, the alert history and the audit results: moved to /root/pahara-records-<time> (root only)"
        );
    }
    println!("  - deletes the pahara user and group, and the pahara package itself");
    if !yes && ask("type purge to go on", "", false) != "purge" {
        println!("nothing done");
        return Ok(false);
    }
    // owner confirmation: emailed code or recovery code
    crate::guard::confirm("remove pahara")?;
    let keep = backup.unwrap_or_else(|| {
        yes || ask("keep a backup in /root first? (y/n)", "y", false).starts_with('y')
    });
    if keep {
        // nothing is removed unless the backup succeeded
        println!("backup: {}", make_backup()?);
    }
    // keep the records unless asked not to; nothing is removed unless the copy succeeded
    let records = if delete_evidence {
        None
    } else {
        keep_records()?
    };
    let st = Path::new(crate::audit::STATE_DIR);
    if st.join("ISOLATED").exists()
        || run(
            "nft",
            &["list", "table", "inet", crate::respond::ISOLATE_TABLE],
            secs(10),
        )
        .ok
    {
        println!(
            "{}",
            crate::respond::release(st).unwrap_or_else(|e| format!("isolation: {e:#}"))
        );
    }
    for l in remove()? {
        if !l.starts_with("kept:") {
            println!("{l}");
        }
    }
    for d in DATA {
        match crate::fsutil::delete(Path::new(d)) {
            Ok(true) => println!("deleted {d}"),
            Ok(false) => {}
            Err(e) => println!("!! not deleted: {e}"),
        }
    }
    // remove the package (its scripts run setup --remove again, which finds nothing to do)
    let pkg = if run("dpkg-query", &["-W", "-f", "${Status}", "pahara"], secs(20))
        .stdout
        .contains("installed")
    {
        Some(("apt-get", vec!["purge", "-y", "-q", "pahara"]))
    } else if run("rpm", &["-q", "pahara"], secs(20)).ok {
        Some(("rpm", vec!["-e", "pahara"]))
    } else if run("pacman", &["-Q", "pahara"], secs(20)).ok {
        Some(("pacman", vec!["-Rns", "--noconfirm", "pahara"]))
    } else {
        None
    };
    match pkg {
        Some((tool, args)) => {
            let o = run(tool, &args, secs(600));
            println!(
                "{}",
                if o.ok {
                    format!("package removed ({tool})")
                } else {
                    format!(
                        "!! {tool} could not remove the package: {}",
                        o.stderr.trim()
                    )
                }
            );
        }
        None => {
            // tarball install: its files and units
            for f in TARBALL_FILES {
                if let Err(e) = crate::fsutil::delete(Path::new(f)) {
                    println!("!! not deleted: {e}");
                }
            }
            println!("program files removed (tarball install)");
        }
    }
    // only the service account, never a person's account named pahara
    match service_account() {
        Some(true) => {
            let _ = run("userdel", &["pahara"], secs(30));
        }
        Some(false) => println!(
            "!! kept the user pahara: it is not pahara's service account (it has a home, a shell or a person's uid)"
        ),
        None => {}
    }
    if group_exists("pahara") && group_unused("pahara") {
        let _ = run("groupdel", &["pahara"], secs(30));
    }
    if systemd_up() {
        let _ = run("systemctl", &["daemon-reload"], secs(60));
    }
    let _ = crate::fsutil::delete(Path::new(crate::guard::AUTHORIZED));
    if let Some(r) = &records {
        println!(
            "kept: {} (evidence, alert history, audit results; root only)",
            r.display()
        );
    }
    let left = leftovers();
    if left.is_empty() {
        println!(
            "\npahara is gone: nothing of it is left on this machine{}.",
            if records.is_some() {
                " but its records"
            } else {
                ""
            }
        );
    } else {
        println!("\n!! still here:\n  {}", left.join("\n  "));
    }
    Ok(!left.is_empty())
}

/// Some(true): pahara is the service account (system uid, no home, no login); Some(false): an
/// account by that name that isn't; None: no such account.
fn service_account() -> Option<bool> {
    let passwd = sys::read("/etc/passwd").unwrap_or_default();
    let f: Vec<&str> = passwd
        .lines()
        .find(|l| l.starts_with("pahara:"))?
        .split(':')
        .collect();
    let uid: u32 = f.get(2)?.parse().ok()?;
    let home = f.get(5).copied().unwrap_or("");
    let shell = f.get(6).copied().unwrap_or("");
    Some(
        (1..1000).contains(&uid)
            && home == "/nonexistent"
            && (shell.ends_with("/nologin") || shell.ends_with("/false")),
    )
}

/// No listed members and no other account uses it as its primary group.
fn group_unused(name: &str) -> bool {
    let groups = sys::read("/etc/group").unwrap_or_default();
    let Some(g) = groups.lines().find(|l| l.split(':').next() == Some(name)) else {
        return false;
    };
    let f: Vec<&str> = g.split(':').collect();
    let members_empty = f
        .get(3)
        .is_none_or(|m| m.trim().is_empty() || m.trim() == name);
    let gid = f.get(2).copied().unwrap_or("");
    let others = sys::read("/etc/passwd")
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.starts_with(&format!("{name}:")))
        .any(|l| l.split(':').nth(3) == Some(gid));
    members_empty && !others
}

fn group_exists(name: &str) -> bool {
    sys::read("/etc/group")
        .unwrap_or_default()
        .lines()
        .any(|l| l.split(':').next() == Some(name))
}

/// Paths a backup includes (relative to /).
const BACKUP: [&str; 7] = [
    "etc/pahara",
    "var/lib/pahara",
    "etc/audit/rules.d/pahara.rules",
    "etc/audit/rules.d/05-pahara-decoys.rules",
    "etc/audit/auditd.conf.before-pahara",
    "etc/rsyslog.d/60-pahara.conf",
    "etc/systemd/system/pahara-audit.timer.d",
];

/// Root-only archive of settings (including the mail password), state and evidence in /root.
/// Symlinks stored as links.
fn make_backup() -> Result<String> {
    use std::os::unix::fs::OpenOptionsExt;
    let stamp = jiff::Zoned::now().strftime("%Y%m%d-%H%M%S").to_string();
    let out = PathBuf::from(format!("/root/pahara-backup-{stamp}.tar.gz"));
    let have: Vec<&str> = BACKUP
        .iter()
        .copied()
        .filter(|p| std::fs::symlink_metadata(Path::new("/").join(p)).is_ok())
        .collect();
    if have.is_empty() {
        return Ok("nothing to back up".into());
    }
    // create it first as a new 0600 file so it's never readable by others
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&out)
        .with_context(|| format!("creating {}", out.display()))?;
    let mut args = vec!["-czf", out.to_str().context("backup path")?, "-C", "/"];
    args.extend(&have);
    let o = run("tar", &args, secs(600));
    if !o.ok {
        let _ = std::fs::remove_file(&out);
        bail!(
            "the backup failed, so nothing was removed: {}",
            o.stderr.trim()
        );
    }
    Ok(format!(
        "{} (root only; it holds the mail password. Put back with: sudo tar -xzf {} -C /)",
        out.display(),
        out.display()
    ))
}

/// What's left of pahara on this machine.
fn leftovers() -> Vec<String> {
    let mut left: Vec<String> = DATA
        .iter()
        .chain(TARBALL_FILES.iter())
        .chain([crate::guard::AUTHORIZED].iter())
        .chain(
            [
                AUDIT_RULES,
                RSYSLOG,
                AUDITD_BACKUP,
                crate::decoys::RULES,
                crate::homes::RULES,
            ]
            .iter(),
        )
        .filter(|p| Path::new(p).exists())
        .map(|p| p.to_string())
        .collect();
    if service_account() == Some(true) {
        left.push("user pahara".into());
    }
    if group_exists("pahara") {
        left.push("group pahara".into());
    }
    for t in [crate::respond::BAN_TABLE, crate::respond::ISOLATE_TABLE] {
        if run("nft", &["list", "table", "inet", t], secs(10)).ok {
            left.push(format!("firewall table inet {t}"));
        }
    }
    left
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_failed_setup_puts_files_and_folders_back() {
        let base = std::env::temp_dir().join(format!("pahara-undo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let kept = base.join("auditd.conf");
        std::fs::write(&kept, "num_logs = 5\n").unwrap();
        std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(0o640)).unwrap();
        let mut u = Undo::default();
        // an existing file changed, a new file written, new dirs (with a parent) created
        u.file(&kept);
        std::fs::write(&kept, "num_logs = 99\n").unwrap();
        std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(0o600)).unwrap();
        u.dir(&base.join("etc/pahara")).unwrap();
        let new = base.join("etc/pahara/config.toml");
        u.file(&new);
        std::fs::write(&new, "x").unwrap();
        let done = u.roll_back();
        assert_eq!(std::fs::read_to_string(&kept).unwrap(), "num_logs = 5\n");
        assert_eq!(
            std::fs::metadata(&kept).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert!(
            !new.exists() && !base.join("etc").exists(),
            "new folders go, parents included: {done:?}"
        );
        assert!(base.exists(), "a folder that was there stays");
        std::fs::remove_dir_all(&base).unwrap();
    }
}
