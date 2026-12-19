//! pahara: security monitor for a single Linux machine.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

use pahara::config::{CONFIG_PATH, Config, SECRETS_PATH, Secrets};
use pahara::{
    audit, decoys, fsutil, ipc, lockdown, mail, migrate, respond, sandbox, setup, sys, watch,
};

#[derive(Parser)]
#[command(name = "pahara", version, about = "A light security agent for Linux.")]
struct Cli {
    /// Settings file.
    #[arg(long, global = true, default_value = CONFIG_PATH)]
    config: PathBuf,
    /// Secrets file.
    #[arg(long, global = true, default_value = SECRETS_PATH)]
    secrets: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum DecoyAction {
    /// Pick (random unless configured), create and watch decoys; replaces earlier ones.
    Install,
    /// Delete unchanged decoys and stop watching them.
    Remove,
    /// Show decoy locations (keep this private).
    List,
}

#[derive(Subcommand)]
enum AgentAction {
    /// Running and frozen agents, and their recent commands.
    List {
        /// Recent commands to show.
        #[arg(short, default_value_t = 20)]
        n: usize,
    },
    /// Let a frozen agent go on (all frozen agents, or the one with this pid).
    Resume { pid: Option<u32> },
    /// End a frozen agent and everything under it.
    Kill { pid: Option<u32> },
}

#[derive(Subcommand)]
enum OwnerAction {
    /// Show the owners and their keys.
    List,
    /// Add an owner, or keys to one (default: the account's current authorized_keys).
    Add {
        user: String,
        /// Key fingerprint (SHA256:..., from ssh-keygen -lf); repeat for more.
        #[arg(long = "key")]
        keys: Vec<String>,
        /// Tailscale login (name@example.com).
        #[arg(long, default_value = "")]
        tailscale: String,
    },
    /// Remove an owner, or only some of their keys.
    Remove {
        user: String,
        /// Only this key (repeat for more).
        #[arg(long = "key")]
        keys: Vec<String>,
    },
}

#[derive(Subcommand)]
enum DecoyFileAction {
    /// Create from stdin, backdated this many days.
    Make {
        #[arg(long)]
        days: u32,
        path: PathBuf,
    },

    /// Delete if the hash still matches.
    Remove {
        #[arg(long)]
        sha256: String,
        path: PathBuf,
    },
}

// parsed once per run: the size of the setup variant costs nothing
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Command {
    /// Check the settings; exit 1 on any problem.
    CheckConfig,
    /// Send a test email.
    TestMail,
    /// Harden a new machine. Shows each step first; nothing changes without --apply.
    Harden {
        /// Steps to apply ("all" = everything except io_uring).
        #[arg(long, num_args = 1..)]
        apply: Vec<String>,
        /// Don't ask before each step.
        #[arg(long, requires = "apply")]
        yes: bool,
        /// Restore the files a step changed.
        #[arg(long, conflicts_with = "apply")]
        undo: Option<String>,
        /// Keep an SSH or firewall change (cancels the rollback). Run from a new login.
        #[arg(long, conflicts_with_all = ["apply", "undo"])]
        confirm: Option<String>,
    },

    /// Send a test to ntfy and the webhook through the running watch.
    TestNotify,
    /// Show recent alerts, newest last; with an id, that alert in full.
    Alerts {
        /// Alert id (8 hex characters).
        id: Option<String>,
        /// Number of entries.
        #[arg(short, default_value_t = 30)]
        n: usize,
        /// Log lines as written, every event (not just alerts).
        #[arg(long)]
        raw: bool,
    },

    /// Send an alert's repeats to the digest for 24 hours. Not for break-in signs.
    Ack {
        /// Alert id from the email or `pahara alerts`.
        id: String,
    },

    /// Print the default settings.
    DefaultConfig,
    /// Run the audit now (emails and responds unless --dry-run).
    Audit {
        /// Print only: no email, no lockdown, nothing recorded.
        #[arg(long, conflicts_with = "accept")]
        dry_run: bool,
        /// Accept the current state as the new baseline.
        #[arg(long)]
        accept: bool,
        /// State directory.
        #[arg(long, default_value = audit::STATE_DIR)]
        state: PathBuf,
    },

    /// Lift a lockdown: restore saved crontabs, clear the flag.
    Unlock {
        #[arg(long, default_value = audit::STATE_DIR)]
        state: PathBuf,
    },

    /// Print the audit timer for the configured schedule.
    TimerUnit,
    /// Collector (root): follow logs and system state, forward to the analyzer.
    Collector {
        #[arg(long, default_value = ipc::SOCKET)]
        socket: PathBuf,
        #[arg(long, default_value = "/var/lib/pahara/collector")]
        state: PathBuf,
        #[arg(long, default_value = "/var/log/audit/audit.log")]
        audit_log: PathBuf,
        /// Seconds between fact rounds.
        #[arg(long, default_value_t = 60, hide = true)]
        tick: u64,
    },

    /// Analyzer (unprivileged): judge events, send alerts and the digest, ping the heartbeat.
    Analyzer {
        #[arg(long, default_value = ipc::SOCKET)]
        socket: PathBuf,
        #[arg(long, default_value = "/var/lib/pahara/watch")]
        state: PathBuf,
        #[arg(long, default_value = "/var/lib/pahara/decoys")]
        decoys: PathBuf,
        #[arg(long, default_value = pahara::homes::MAP)]
        homes: PathBuf,
        /// Write emails to files here instead of sending (testing).
        #[arg(long, hide = true)]
        outbox: Option<PathBuf>,
        #[arg(long, default_value = respond::SOCKET)]
        responder: PathBuf,
    },

    /// Responder (root): bans, isolation, lockdown, evidence, ending sessions, on the analyzer's
    /// request.
    Responder {
        #[arg(long, default_value = respond::SOCKET)]
        socket: PathBuf,
        #[arg(long, default_value = audit::STATE_DIR)]
        state: PathBuf,
        /// User allowed to send requests.
        #[arg(long, default_value = "pahara")]
        allow_user: String,
    },

    /// Uninstall pahara: lift any lockdown or isolation, undo setup, remove settings, state, the
    /// user and the package, then check nothing is left. Records are kept in /root.
    Purge {
        /// Skip the "type purge" prompt (the emailed code is still required).
        #[arg(long)]
        yes: bool,
        /// Back up settings (incl. mail password), state and evidence to /root first.
        #[arg(long, conflicts_with = "no_backup")]
        backup: bool,
        /// No backup, don't ask.
        #[arg(long)]
        no_backup: bool,
        /// Also delete evidence, alert history and audit results.
        #[arg(long)]
        delete_evidence: bool,
    },

    /// Run by systemd when a pahara service stops: emails unless approved.
    #[command(hide = true)]
    Stopped { unit: String },
    /// Exit 0 if a stop/removal was approved in the last 10 minutes (for package scripts).
    #[command(hide = true)]
    Authorized,
    /// Set up this machine: settings, service user, auditd rules, decoys, schedule, services,
    /// baseline, test email. Every question has a flag.
    Setup {
        /// Switch pahara off (settings, logs and evidence stay). Needs the emailed code.
        #[arg(long)]
        remove: bool,
        /// Import settings from this shell config (default: /etc/server-audit.conf if present).
        #[arg(long)]
        from_shell: Option<PathBuf>,
        #[arg(long)]
        smtp_url: Option<String>,
        /// Alert recipients (comma-separated).
        #[arg(long)]
        to: Option<String>,
        /// SMTP login.
        #[arg(long)]
        username: Option<String>,
        /// File containing the SMTP password (not on the command line).
        #[arg(long)]
        password_file: Option<PathBuf>,
        #[arg(long)]
        every: Option<String>,
        #[arg(long)]
        day: Option<String>,
        #[arg(long)]
        hour: Option<u8>,
        #[arg(long)]
        timezone: Option<String>,
        /// isolate, lockdown or email
        #[arg(long)]
        live: Option<String>,
        /// Addresses/ranges allowed to SSH in during isolation (comma-separated).
        #[arg(long)]
        isolate_allow: Option<String>,
        /// Owner accounts (comma-separated); their current SSH keys are registered.
        #[arg(long)]
        owner: Option<String>,
        /// server or workstation (default: suggested from the machine).
        #[arg(long)]
        profile: Option<String>,
        /// Create an `agent` account for running AI agents.
        #[arg(long)]
        agent_user: bool,
        #[arg(long)]
        heartbeat: Option<String>,
        #[arg(long)]
        remote_syslog: Option<String>,
        /// Don't record every command (for busy build machines).
        #[arg(long)]
        no_commands: bool,
        /// Use defaults for anything not given; no prompts.
        #[arg(long)]
        yes: bool,
        /// Overwrite existing settings.
        #[arg(long)]
        force: bool,
        #[arg(long, hide = true)]
        no_systemd: bool,
    },

    /// Apply the analyzer sandbox and test it (tests, support).
    #[command(hide = true)]
    SandboxSelftest { state: PathBuf },
    /// Run saved logs through the rules offline and count what would be emailed (tuning).
    #[command(hide = true)]
    Replay {
        /// auditd log (audit.log).
        #[arg(long)]
        audit: Option<PathBuf>,
        /// `journalctl -o json` output.
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Judge as this profile instead of the settings' one.
        #[arg(long)]
        profile: Option<String>,
    },
    /// Protection state, responses, email health, services, last audit.
    Status {
        #[arg(long, default_value = audit::STATE_DIR)]
        state: PathBuf,
    },
    /// Show the last audit report (what the audit email said).
    Report {
        #[arg(long, default_value = audit::STATE_DIR)]
        state: PathBuf,
    },

    /// List banned addresses.
    Bans,
    /// Unban an address.
    Unban { ip: std::net::IpAddr },
    /// Lift network isolation.
    Release {
        #[arg(long, default_value = audit::STATE_DIR)]
        state: PathBuf,
    },

    /// AI agents: what they run, and the ones stopped for reaching too far.
    Agents {
        #[command(subcommand)]
        action: Option<AgentAction>,
        #[arg(long, default_value = audit::STATE_DIR)]
        state: PathBuf,
    },
    /// The people who work on this machine, known by SSH key (not by address).
    Owners {
        #[command(subcommand)]
        action: OwnerAction,
    },
    /// Decoy files: fake secrets that raise an alarm when opened.
    Decoys {
        #[command(subcommand)]
        action: DecoyAction,
        #[arg(long, default_value = audit::STATE_DIR)]
        state: PathBuf,
    },

    /// Internal: create or remove one home decoy, run as the home's owner.
    #[command(hide = true)]
    DecoyFile {
        #[command(subcommand)]
        action: DecoyFileAction,
    },

    /// Convert /etc/server-audit.conf into settings and secrets files.
    Migrate {
        #[arg(long, default_value = "/etc/server-audit.conf")]
        from: PathBuf,
        /// Directory for config.toml and secrets.toml.
        #[arg(long, default_value = "/etc/pahara")]
        to: PathBuf,
        /// Show the result without writing.
        #[arg(long)]
        dry_run: bool,
        /// Overwrite existing files.
        #[arg(long)]
        force: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Err(e) = pahara::tls::init() {
        eprintln!("pahara: {e:#}");
        return ExitCode::from(2);
    }
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("pahara: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Command::CheckConfig => {
            let c = Config::load(&cli.config)?;
            let mut problems = c.problems();
            problems.extend(c.environment());
            if let Err(e) = Secrets::load(&cli.secrets) {
                problems.push(format!("secrets: {e}"));
            }
            for n in c.notes() {
                println!("note: {n}");
            }
            if problems.is_empty() {
                println!("{}: fine.", cli.config.display());
                Ok(ExitCode::SUCCESS)
            } else {
                println!("{}: {} problem(s):", cli.config.display(), problems.len());
                for p in problems {
                    println!("  - {p}");
                }
                Ok(ExitCode::from(1))
            }
        }
        Command::TestMail => {
            let c = Config::load(&cli.config)?;
            let s = Secrets::load(&cli.secrets)?;
            let host = std::fs::read_to_string("/etc/hostname").unwrap_or_default();
            let host = host.trim();
            mail::send(
                &c.mail,
                &s,
                &format!("[{host}] pahara test"),
                &format!("Test email from pahara on {host}.\n"),
            )?;
            println!("Sent to {}.", c.mail.to.join(", "));
            Ok(ExitCode::SUCCESS)
        }
        Command::Harden {
            apply,
            yes,
            undo,
            confirm,
        } => {
            let c = Config::load(&cli.config).unwrap_or_default();
            if let Some(step) = confirm {
                pahara::fortify::confirm(&step)?;
            } else if let Some(step) = undo {
                pahara::fortify::undo(&step)?;
            } else if !apply.is_empty() {
                pahara::fortify::apply(&c, &apply, yes)?;
            } else {
                println!(
                    "Hardening steps (nothing changes until you run: sudo pahara harden --apply STEP... or all):\n"
                );
                for l in pahara::fortify::plan(&c) {
                    println!("  {l}");
                }
                println!(
                    "\nEach step shows its exact change and asks first; every changed file is backed up (--undo STEP)."
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Alerts { id, n, raw } => {
            let log = Path::new("/var/lib/pahara/watch/events.log");
            let text = sys::read_tail(log, 4 << 20)
                .context("no events log yet (is the watch running?)")?;
            if let Some(id) = id {
                let one = watch::view::one(&text, &id)
                    .with_context(|| format!("no alert {id} in the recent log"))?;
                print!("{one}");
            } else if raw {
                let lines: Vec<&str> = text.lines().collect();
                for l in &lines[lines.len().saturating_sub(n)..] {
                    println!("{l}");
                }
            } else {
                let width = std::env::var("COLUMNS")
                    .ok()
                    .and_then(|c| c.parse().ok())
                    .unwrap_or(100);
                print!("{}", watch::view::list(&text, n, width));
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Ack { id } => {
            if id.len() != 8 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("an alert id is 8 hex characters, as in [id 3fa2c1d0]");
            }
            watch::spool::hand(&watch::spool::Handoff {
                ack: Some(id.to_ascii_lowercase()),
                ..Default::default()
            })
            .context("the watch must be running to take an acknowledgement")?;
            println!("Alert {id}: its repeats go to the digest for 24 hours (within 20 seconds).");
            Ok(ExitCode::SUCCESS)
        }
        // sent by the running (sandboxed) watch, so this also tests its outbound path
        Command::TestNotify => {
            let log = Path::new("/var/lib/pahara/watch/events.log");
            let before = std::fs::metadata(log).map(|m| m.len()).unwrap_or(0);
            watch::spool::hand(&watch::spool::Handoff {
                test_notify: true,
                ..Default::default()
            })
            .context("the watch must be running")?;
            for _ in 0..45 {
                std::thread::sleep(std::time::Duration::from_secs(1));
                let now = std::fs::metadata(log).map(|m| m.len()).unwrap_or(0);
                if now <= before {
                    continue;
                }
                // only what was written since the request
                let new = |now: u64| sys::read_tail(log, now - before + 1).unwrap_or_default();
                if new(now).contains("notify test:") {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    let now = std::fs::metadata(log).map(|m| m.len()).unwrap_or(0);
                    for r in new(now).lines().filter(|l| l.contains("notify test:")) {
                        println!("{r}");
                    }
                    return Ok(ExitCode::SUCCESS);
                }
            }
            println!(
                "No result within 45 seconds; see sudo pahara alerts --raw (or no ntfy / webhook is set up)"
            );
            Ok(ExitCode::from(1))
        }
        Command::DefaultConfig => {
            print!("{}", Config::default().to_toml());
            Ok(ExitCode::SUCCESS)
        }
        Command::Migrate {
            from,
            to,
            dry_run,
            force,
        } => migrate_cmd(&from, &to, dry_run, force),
        Command::Audit {
            dry_run,
            accept,
            state,
        } => {
            let c = Config::load(&cli.config)?;
            let mode = if accept {
                audit::Mode::Accept
            } else if dry_run {
                audit::Mode::DryRun
            } else {
                audit::Mode::Run
            };
            let secrets = if mode == audit::Mode::Run {
                Secrets::load(&cli.secrets).ok()
            } else {
                None
            };
            print!("{}", audit::run(&c, secrets.as_ref(), &state, mode)?);
            Ok(ExitCode::SUCCESS)
        }
        Command::Unlock { state } => {
            for line in lockdown::unlock(&state) {
                println!("{line}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Collector {
            socket,
            state,
            audit_log,
            tick,
        } => {
            let (web_logs, agents) = match Config::load_or_last_good(&cli.config, &state) {
                Ok((c, warn)) => {
                    if let Some(w) = warn {
                        eprintln!("pahara: settings error, using the last good settings: {w}");
                    }
                    (
                        c.autoban.web_logs.iter().map(PathBuf::from).collect(),
                        c.agents.enabled.then(|| c.agents.spec()),
                    )
                }
                Err(e) => {
                    eprintln!("pahara: settings error: {e}");
                    // agents are still recognised with the built-in list
                    (vec![], Some(Default::default()))
                }
            };
            eprintln!("{}", sandbox::root_process());
            watch::collector::run_collector(watch::collector::Opts {
                socket,
                state,
                audit_log,
                tick,
                web_logs,
                agents,
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Analyzer {
            socket,
            state,
            decoys,
            homes,
            outbox,
            responder,
        } => {
            let (c, config_warning) = Config::load_or_last_good(&cli.config, &state)?;
            let s = Secrets::load(&cli.secrets).ok();
            if s.is_none() && outbox.is_none() {
                eprintln!("pahara: no secrets; alerts will only be logged until email works");
            }
            watch::analyzer::run_analyzer(
                c,
                s,
                watch::analyzer::Opts {
                    socket,
                    state,
                    decoys,
                    homes,
                    outbox,
                    responder,
                    config_warning,
                },
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Responder {
            socket,
            state,
            allow_user,
        } => {
            let (c, warn) = Config::load_or_last_good(&cli.config, &state)?;
            if let Some(w) = warn {
                eprintln!("pahara: settings error, using the last good settings: {w}");
            }
            let uid = sys::read("/etc/passwd")
                .unwrap_or_default()
                .lines()
                .find(|l| l.split(':').next() == Some(allow_user.as_str()))
                .and_then(|l| l.split(':').nth(2)?.parse::<u32>().ok())
                .or_else(|| allow_user.parse().ok())
                .with_context(|| format!("no user {allow_user}"))?;
            eprintln!("{}", sandbox::root_process());
            respond::serve(
                &c,
                &respond::Opts {
                    socket,
                    state,
                    allow_uid: uid,
                },
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Stopped { unit } => {
            pahara::guard::stopped(&unit);
            Ok(ExitCode::SUCCESS)
        }
        Command::Authorized => Ok(if pahara::guard::authorized() {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        }),
        Command::Purge {
            yes,
            backup,
            no_backup,
            delete_evidence,
        } => {
            let keep = if backup {
                Some(true)
            } else if no_backup {
                Some(false)
            } else {
                None
            };
            let left = setup::purge(yes, keep, delete_evidence)?;
            Ok(if left {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        Command::Setup {
            remove,
            from_shell,
            smtp_url,
            to,
            username,
            password_file,
            every,
            day,
            hour,
            timezone,
            live,
            isolate_allow,
            owner,
            profile,
            agent_user,
            heartbeat,
            remote_syslog,
            no_commands,
            yes,
            force,
            no_systemd,
        } => {
            if remove {
                pahara::guard::confirm("switch pahara off")?;
                for l in setup::remove()? {
                    println!("{l}");
                }
            } else {
                setup::setup(&setup::Answers {
                    from_shell,
                    smtp_url,
                    to,
                    username,
                    password_file,
                    every,
                    day,
                    hour,
                    timezone,
                    live,
                    isolate_allow,
                    owner,
                    profile,
                    agent_user,
                    heartbeat,
                    remote_syslog,
                    no_commands,
                    yes,
                    force,
                    no_systemd,
                })?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::SandboxSelftest { state } => {
            let mut all = true;
            for (what, ok) in sandbox::selftest(&state) {
                println!("{} {what}", if ok { "PASS" } else { "FAIL" });
                all &= ok;
            }
            Ok(if all {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Command::Status { state } => {
            let c = Config::load(&cli.config).ok();
            print!("{}", pahara::status::report(c.as_ref(), &state));
            Ok(ExitCode::SUCCESS)
        }
        Command::Report { state } => {
            let r = sys::read_capped(&state.join("last-report.txt"), 4 << 20)
                .context("no audit report yet (sudo pahara audit runs one)")?;
            print!("{r}");
            Ok(ExitCode::SUCCESS)
        }
        Command::Replay {
            audit,
            journal,
            profile,
        } => {
            let mut c = Config::load(&cli.config).unwrap_or_default();
            match profile.as_deref() {
                Some("workstation") => c.profile = pahara::config::Profile::Workstation,
                Some("server") => c.profile = pahara::config::Profile::Server,
                Some(p) => anyhow::bail!("--profile is server or workstation, not {p}"),
                None => {}
            }
            let read = |p: &Option<PathBuf>| -> Result<String> {
                Ok(match p {
                    Some(p) => String::from_utf8_lossy(
                        &std::fs::read(p).with_context(|| format!("reading {}", p.display()))?,
                    )
                    .into_owned(),
                    None => String::new(),
                })
            };
            print!(
                "{}",
                watch::analyzer::replay(c, &read(&audit)?, &read(&journal)?)?
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Bans => {
            print!("{}", respond::bans());
            Ok(ExitCode::SUCCESS)
        }
        Command::Unban { ip } => {
            let r = respond::ask(Path::new(respond::SOCKET), &respond::Request::Unban { ip });
            println!("{}", r.text);
            Ok(if r.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        // through the responder when it runs, so its keeper can't race the release; directly only
        // when it's down
        Command::Release { state } => {
            let r = respond::ask(Path::new(respond::SOCKET), &respond::Request::Release {});
            if r.ok {
                println!("{}", r.text);
                return Ok(ExitCode::SUCCESS);
            }
            if !r.text.starts_with("responder unreachable") {
                println!("{}", r.text);
                return Ok(ExitCode::from(1));
            }
            println!("{}", respond::release(&state)?);
            Ok(ExitCode::SUCCESS)
        }
        Command::Agents { action, state } => {
            let c = Config::load(&cli.config).unwrap_or_default();
            match action.unwrap_or(AgentAction::List { n: 20 }) {
                AgentAction::List { n } => print!("{}", pahara::status::agents(&c, &state, n)),
                AgentAction::Resume { pid } => {
                    println!("{}", pahara::status::release_agents(&state, pid, false)?)
                }
                AgentAction::Kill { pid } => {
                    println!("{}", pahara::status::release_agents(&state, pid, true)?)
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Owners { action } => {
            let mut c = Config::load(&cli.config)?;
            match action {
                OwnerAction::List => print!("{}", pahara::owners::list(&c)),
                OwnerAction::Add {
                    user,
                    keys,
                    tailscale,
                } => {
                    for l in pahara::owners::add(&mut c, &user, &keys, &tailscale)? {
                        println!("{l}");
                    }
                    if keys.is_empty() {
                        println!(
                            "All of the account's keys are now {user}'s. One that isn't: sudo pahara owners remove {user} --key SHA256:..."
                        );
                    }
                    pahara::owners::save(&cli.config, &c)?;
                    println!("{user} is an owner; the watch now uses it.");
                }
                OwnerAction::Remove { user, keys } => {
                    pahara::owners::remove(&mut c, &user, &keys)?;
                    pahara::owners::save(&cli.config, &c)?;
                    if keys.is_empty() {
                        println!("{user} is no longer an owner.");
                    } else {
                        println!("{} key(s) removed from {user}.", keys.len());
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Decoys { action, state } => {
            std::fs::create_dir_all(&state)?;
            match action {
                DecoyAction::Install => {
                    let c = Config::load(&cli.config)?;
                    let made = decoys::install(&c, &state)?;
                    println!(
                        "{} decoy files made and watched (list: pahara decoys list).",
                        made.len()
                    );
                }
                DecoyAction::Remove => {
                    let gone = decoys::remove(&state)?;
                    println!("{} decoy files removed.", gone.len());
                }
                DecoyAction::List => {
                    print!(
                        "{}",
                        sys::read_capped(&state.join("decoys"), 1 << 20).unwrap_or_default()
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        // exit 0 done, 3 already there / not our decoy, 1 failed
        Command::DecoyFile { action } => {
            let r = match &action {
                DecoyFileAction::Make { days, path } => decoys::decoy_file(true, path, *days, ""),
                DecoyFileAction::Remove { sha256, path } => {
                    decoys::decoy_file(false, path, 0, sha256)
                }
            };
            Ok(match r {
                Ok(true) => ExitCode::SUCCESS,
                Ok(false) => ExitCode::from(3),
                Err(e)
                    if e.downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::AlreadyExists) =>
                {
                    ExitCode::from(3)
                }
                Err(_) => ExitCode::from(1),
            })
        }
        Command::TimerUnit => {
            let c = Config::load(&cli.config)?;
            print!("{}", timer_unit(&c));
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn timer_unit(c: &Config) -> String {
    format!(
        "# Generated by `pahara timer-unit` from {CONFIG_PATH}\n[Unit]\nDescription=pahara scheduled security audit\n\n[Timer]\nOnCalendar={}\nPersistent=true\nRandomizedDelaySec=120\n\n[Install]\nWantedBy=timers.target\n",
        pahara::on_calendar(c)
    )
}

fn migrate_cmd(from: &Path, to: &Path, dry_run: bool, force: bool) -> Result<ExitCode> {
    let text =
        std::fs::read_to_string(from).with_context(|| format!("reading {}", from.display()))?;
    let m = migrate::from_shell(&text);
    let cfg_path = to.join("config.toml");
    let sec_path = to.join("secrets.toml");
    let config_text = format!(
        "# pahara settings, migrated from {}\n\n{}",
        from.display(),
        m.config.to_toml()
    );
    let secrets_text = toml::to_string(&m.secrets).context("secrets")?;
    if dry_run {
        println!("== {}\n{config_text}", cfg_path.display());
        println!(
            "== {} (password hidden)\nsmtp_password = \"{}\"\n",
            sec_path.display(),
            if m.secrets.smtp_password.is_empty() {
                ""
            } else {
                "********"
            }
        );
    } else {
        for p in [&cfg_path, &sec_path] {
            if p.exists() && !force {
                bail!("{} exists; use --force to replace it", p.display());
            }
        }
        std::fs::create_dir_all(to).with_context(|| format!("creating {}", to.display()))?;
        fsutil::write_atomic_group(
            &cfg_path,
            config_text.as_bytes(),
            0o640,
            fsutil::gid_of("pahara"),
        )?;
        fsutil::write_atomic(&sec_path, secrets_text.as_bytes(), 0o600)?;
        println!("Wrote {} and {}.", cfg_path.display(), sec_path.display());
    }
    for n in &m.notes {
        println!("note: {n}");
    }
    let problems = m.config.problems();
    for p in &problems {
        println!("problem: {p}");
    }
    // what the machine lacks isn't a migration error: noted, not failed
    for n in m.config.environment() {
        println!("note: {n}");
    }
    Ok(if problems.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}
