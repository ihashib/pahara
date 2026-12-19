//! Hardening score (0-100) with a fix per failed check, plus checks below the OS: kernel exploit
//! surface, rootkit signs (new modules, taint, hooked functions, eBPF, hidden processes), CPU, RAM,
//! firmware.

use std::collections::BTreeSet;

use super::vulns::{newest_kernel, running_kernel};
use super::{Ctx, Mode, Report};
use crate::sys::{self, has, run, secs};

pub struct Score {
    pub score: u32,
    pub previous: Option<u32>,
    pub fails: Vec<(String, String)>,
    /// Checks that couldn't run here, reported so they don't look like passes.
    pub unchecked: Vec<String>,
}

#[derive(Default)]
struct Card {
    got: u32,
    total: u32,
    fails: Vec<(String, String)>,
    sysctl_fix: Vec<String>,
    unchecked: Vec<String>,
}

impl Card {
    fn chk(&mut self, weight: u32, ok: bool, what: &str, how: &str) {
        self.total += weight;
        if ok {
            self.got += weight;
        } else {
            self.fails.push((what.into(), how.into()));
        }
    }

    /// A sysctl, counted only if this kernel has it.
    fn sysctl(&mut self, key: &str, want: i64, at_least: bool) {
        let Some(v) = sys::read(&format!("/proc/sys/{}", key.replace('.', "/")))
            .and_then(|v| v.trim().parse::<i64>().ok())
        else {
            return;
        };
        let ok = if at_least { v >= want } else { v == want };
        self.total += 1;
        if ok {
            self.got += 1;
        } else {
            self.fails.push((
                format!("kernel setting {key} is {v} (want {want})"),
                "see the kernel settings fix".into(),
            ));
            self.sysctl_fix.push(format!("{key} = {want}"));
        }
    }
}

fn active(unit: &str) -> bool {
    run("systemctl", &["is-active", "--quiet", unit], secs(10)).ok
}

pub(super) fn is_laptop() -> bool {
    std::fs::read_dir("/sys/class/power_supply").is_ok_and(|rd| {
        rd.flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with("BAT"))
    })
}

pub(super) fn check(ctx: &Ctx, r: &mut Report) {
    let mut c = Card::default();
    for (k, v, ge) in [
        ("kernel.kptr_restrict", 1, true),
        ("kernel.dmesg_restrict", 1, false),
        ("kernel.unprivileged_bpf_disabled", 1, true),
        ("kernel.yama.ptrace_scope", 1, true),
        ("kernel.randomize_va_space", 2, false),
        ("fs.protected_symlinks", 1, false),
        ("fs.protected_hardlinks", 1, false),
        ("fs.protected_regular", 1, true),
        ("fs.protected_fifos", 1, true),
        ("fs.suid_dumpable", 0, false),
        ("net.ipv4.tcp_syncookies", 1, false),
        ("net.ipv4.conf.all.rp_filter", 1, true),
        ("net.ipv4.conf.all.accept_redirects", 0, false),
        ("net.ipv4.conf.all.send_redirects", 0, false),
        ("net.ipv4.conf.all.accept_source_route", 0, false),
        ("net.ipv6.conf.all.accept_redirects", 0, false),
        ("kernel.kexec_load_disabled", 1, false),
        // 2 = off for everyone; with 1 root can still use it, and io_uring reads bypass the audit
        // rules (decoys)
        ("kernel.io_uring_disabled", 2, false),
        ("kernel.apparmor_restrict_unprivileged_userns", 1, false),
    ] {
        c.sysctl(k, v, ge);
    }

    // SSH
    if has("sshd") {
        let t = run("sshd", &["-T"], secs(10)).stdout;
        let get = |k: &str| {
            t.lines()
                .find_map(|l| l.strip_prefix(&format!("{k} ")))
                .unwrap_or("")
                .to_string()
        };
        if !t.is_empty() {
            c.chk(
                3,
                get("passwordauthentication") == "no",
                "SSH accepts passwords",
                "PasswordAuthentication no in /etc/ssh/sshd_config.d/90-hardening.conf",
            );
            c.chk(
                3,
                ["no", "prohibit-password", "without-password"]
                    .contains(&get("permitrootlogin").as_str()),
                "SSH allows root login with a password",
                "PermitRootLogin no",
            );
            c.chk(
                2,
                get("permitemptypasswords") == "no",
                "SSH allows empty passwords",
                "PermitEmptyPasswords no",
            );
            c.chk(
                1,
                get("maxauthtries").parse::<u32>().is_ok_and(|n| n <= 4),
                "SSH allows many password tries",
                "MaxAuthTries 3",
            );
            c.chk(
                1,
                get("x11forwarding") == "no",
                "SSH forwards X11",
                "X11Forwarding no",
            );
            c.chk(
                1,
                !get("allowusers").is_empty() || !get("allowgroups").is_empty(),
                "SSH lets every account log in",
                "AllowUsers <your user> (or AllowGroups)",
            );
            c.chk(
                1,
                get("logingracetime").parse::<u32>().is_ok_and(|n| n <= 60),
                "SSH waits long for a login",
                "LoginGraceTime 30",
            );
        }
    }
    // firewall, brute force, updates, MAC
    let ufw = has("ufw").then(|| run("ufw", &["status", "verbose"], secs(20)));
    if let Some(o) = ufw.as_ref().filter(|o| !o.ok) {
        c.unchecked.push(format!(
            "firewall (ufw status failed: {})",
            o.stderr.lines().last().unwrap_or("").trim()
        ));
    } else if let Some(o) = ufw {
        let s = o.stdout;
        c.chk(
            3,
            s.contains("Status: active") && s.contains("deny (incoming)"),
            "firewall off or lets everything in",
            "sudo ufw default deny incoming && sudo ufw enable",
        );
    } else if has("firewall-cmd") {
        c.chk(
            3,
            run("firewall-cmd", &["--state"], secs(20)).ok,
            "firewall off",
            "sudo systemctl enable --now firewalld",
        );
    } else {
        c.chk(3, false, "no firewall", "sudo apt install ufw && sudo ufw default deny incoming && sudo ufw allow OpenSSH && sudo ufw enable");
    }
    c.chk(
        2,
        active("fail2ban") || (ctx.cfg.autoban.enabled && active("pahara-analyzer")),
        "nothing stops password guessing",
        "keep pahara autoban on, or install fail2ban",
    );
    if has("apt-get") {
        let installed = run("dpkg", &["-s", "unattended-upgrades"], secs(20)).ok;
        let on = run("apt-config", &["dump"], secs(20))
            .stdout
            .contains("APT::Periodic::Unattended-Upgrade \"1\"");
        c.chk(3, installed && on, "security updates are not automatic", "sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades");
    } else if has("dnf") {
        let on = [
            "dnf-automatic-install.timer",
            "dnf-automatic.timer",
            "dnf5-automatic.timer",
        ]
        .iter()
        .any(|t| run("systemctl", &["is-enabled", "--quiet", t], secs(10)).ok);
        c.chk(3, on, "security updates are not automatic", "sudo dnf install dnf-automatic && sudo systemctl enable --now dnf-automatic-install.timer");
    }
    if has("aa-enabled") || has("getenforce") {
        let ok = run("aa-enabled", &[], secs(10)).stdout.trim() == "Yes"
            || run("getenforce", &[], secs(10)).stdout.trim() == "Enforcing";
        c.chk(
            2,
            ok,
            "AppArmor/SELinux not enforcing",
            "enable AppArmor (Debian/Ubuntu) or SELinux enforcing (Fedora/RHEL)",
        );
    }
    // accounts and permissions
    let sudoers: String = std::iter::once("/etc/sudoers".to_string())
        .chain(
            std::fs::read_dir("/etc/sudoers.d")
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path().display().to_string()),
        )
        .filter_map(|p| sys::read(&p))
        .collect();
    c.chk(
        2,
        !sudoers
            .lines()
            .any(|l| !l.trim_start().starts_with('#') && l.contains("NOPASSWD")),
        "sudo without a password is allowed",
        "remove NOPASSWD from /etc/sudoers.d/*",
    );
    if let Some(shadow) = sys::read("/etc/shadow") {
        c.chk(
            3,
            !shadow.lines().any(|l| l.split(':').nth(1) == Some("")),
            "an account has an empty password",
            "sudo passwd -l <user>",
        );
    }
    let uid0 = sys::read("/etc/passwd")
        .unwrap_or_default()
        .lines()
        .filter(|l| l.split(':').nth(2) == Some("0"))
        .count();
    c.chk(
        3,
        uid0 == 1,
        "more than one root account (uid 0)",
        "remove or renumber the extra uid 0 account",
    );
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &str| {
        std::fs::metadata(p)
            .map(|m| m.permissions().mode() & 0o777)
            .ok()
    };
    c.chk(
        2,
        mode("/etc/shadow").is_some_and(|m| m & 0o007 == 0),
        "/etc/shadow readable by everyone",
        "sudo chmod 640 /etc/shadow",
    );
    c.chk(
        2,
        world_writable(&["/etc", "/usr", "/boot"]).is_empty(),
        "system files anyone can change",
        "find /etc /usr /boot -xdev -type f -perm -0002, then chmod o-w them",
    );
    let open_homes = std::fs::read_dir("/home")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.metadata()
                .is_ok_and(|m| m.is_dir() && m.permissions().mode() & 0o004 != 0)
        })
        .count();
    c.chk(
        1,
        open_homes == 0,
        "home folders readable by everyone",
        "sudo chmod 750 /home/*",
    );
    c.chk(
        1,
        run(
            "timedatectl",
            &["show", "-p", "NTPSynchronized", "--value"],
            secs(10),
        )
        .stdout
        .trim()
            == "yes",
        "clock not synced",
        "sudo timedatectl set-ntp true",
    );
    c.chk(
        1,
        active("auditd"),
        "no audit log of commands (auditd)",
        "install auditd (the installer does)",
    );
    c.chk(
        2,
        newest_kernel().is_none_or(|n| n == running_kernel()),
        "running an old kernel",
        "sudo reboot",
    );
    if has("docker") {
        let members = sys::read("/etc/group")
            .unwrap_or_default()
            .lines()
            .find(|l| l.starts_with("docker:"))
            .and_then(|l| l.split(':').nth(3))
            .unwrap_or("")
            .to_string();
        c.chk(
            2,
            members.is_empty(),
            "users in the docker group (same as root)",
            "use rootless Docker, or remove them: sudo gpasswd -d <user> docker",
        );
        let dj = sys::read("/etc/docker/daemon.json").unwrap_or_default();
        let nnp = serde_json::from_str::<serde_json::Value>(&dj)
            .ok()
            .and_then(|v| v["no-new-privileges"].as_bool())
            == Some(true);
        c.chk(
            1,
            nnp,
            "containers may gain new privileges",
            "add \"no-new-privileges\": true to /etc/docker/daemon.json, restart docker",
        );
    }
    if is_laptop() || ctx.cfg.workstation() {
        laptop(&mut c);
    }
    if ctx.cfg.workstation() {
        workstation(&mut c);
    }
    let bad_path = path_dirs_others_can_change();
    c.chk(
        2,
        bad_path.is_empty(),
        &format!(
            "a folder in the system PATH can be changed by other accounts: {}",
            bad_path.join(", ")
        ),
        "sudo chown root:root DIR && sudo chmod 755 DIR",
    );
    below_os(ctx, r, &mut c);

    let score = (c.got * 100).checked_div(c.total).unwrap_or(100);
    let prev_path = ctx.state.join("hardening.score");
    let previous = sys::read_capped(&prev_path, 32).and_then(|s| s.trim().parse().ok());
    let names: BTreeSet<String> = c.fails.iter().map(|(n, _)| n.clone()).collect();
    let names = ctx.lists.put("hardening", &names);
    if ctx.mode == Mode::Run {
        for n in ctx.lists.added("hardening", &names) {
            r.warn(format!("hardening got worse: {n}"));
        }
        let _ = std::fs::copy(
            ctx.state.join("now/hardening"),
            ctx.state.join("base/hardening"),
        );
        let _ = crate::fsutil::write_atomic(&prev_path, format!("{score}\n").as_bytes(), 0o600);
    }
    if !c.sysctl_fix.is_empty() {
        r.fix(format!("Kernel settings: put these lines in /etc/sysctl.d/90-hardening.conf, then sudo sysctl --system: {}", c.sysctl_fix.join("; ")));
    }
    r.hardening = Some(Score {
        score,
        previous,
        fails: c.fails,
        unchecked: c.unchecked,
    });
}

fn world_writable(roots: &[&str]) -> Vec<String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mut out = vec![];
    for root in roots {
        let Ok(dev) = std::fs::metadata(root).map(|m| m.dev()) else {
            continue;
        };
        let mut stack = vec![std::path::PathBuf::from(root)];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let Ok(m) = std::fs::symlink_metadata(e.path()) else {
                    continue;
                };
                if m.dev() != dev {
                    continue;
                }
                if m.is_dir() {
                    stack.push(e.path());
                } else if m.is_file() && m.permissions().mode() & 0o002 != 0 {
                    out.push(e.path().display().to_string());
                    if out.len() > 20 {
                        return out;
                    }
                }
            }
        }
    }
    out
}

/// System PATH folders that someone other than root can write to: a program planted there runs
/// in place of the real one.
fn path_dirs_others_can_change() -> Vec<String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    [
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ]
    .iter()
    .filter(|d| {
        std::fs::metadata(d).is_ok_and(|m| {
            let mode = m.permissions().mode();
            m.uid() != 0 || mode & 0o002 != 0 || (mode & 0o020 != 0 && m.gid() != 0)
        })
    })
    .map(|d| d.to_string())
    .collect()
}

/// Private SSH keys in home folders that open without a passphrase: copied off the machine, they
/// work as they are.
fn keys_without_passphrase() -> Vec<String> {
    let mut out = vec![];
    for (_, _, home) in sys::all_accounts() {
        for e in std::fs::read_dir(std::path::Path::new(&home).join(".ssh"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let n = e.file_name().to_string_lossy().into_owned();
            if !n.starts_with("id_") || n.ends_with(".pub") || n.ends_with("-cert.pub") {
                continue;
            }
            let p = e.path().display().to_string();
            // a key with a passphrase can't be read with an empty one
            if run("ssh-keygen", &["-y", "-P", "", "-f", &p], secs(10)).ok {
                out.push(p);
            }
        }
    }
    out
}

/// The last `timestamp_timeout` in sudoers text (minutes; None: sudo's default of 15).
fn sudo_timeout(sudoers: &str) -> Option<f64> {
    sudoers
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| l.split("timestamp_timeout").nth(1))
        .filter_map(|v| {
            v.trim_start_matches([' ', '='])
                .split([',', ' '])
                .next()?
                .parse::<f64>()
                .ok()
        })
        .next_back()
}

/// A machine people work on: things that let a program running as you, an AI agent included, go
/// further than you meant.
fn workstation(c: &mut Card) {
    let keys = keys_without_passphrase();
    c.chk(
        2,
        keys.is_empty(),
        &format!("SSH keys with no passphrase: {}", keys.join(", ")),
        "add one: ssh-keygen -p -f KEY (ssh-agent then asks once per login)",
    );
    let sudoers: String = std::iter::once("/etc/sudoers".to_string())
        .chain(
            std::fs::read_dir("/etc/sudoers.d")
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path().display().to_string()),
        )
        .filter_map(|p| sys::read(&p))
        .collect::<Vec<_>>()
        .join("\n");
    let timeout = sudo_timeout(&sudoers);
    c.chk(
        1,
        timeout.is_some_and(|t| (0.0..=1.0).contains(&t)),
        "sudo remembers your password for minutes (anything running as you can use it)",
        "echo 'Defaults timestamp_timeout=0' | sudo tee /etc/sudoers.d/90-timeout (check with sudo visudo -c)",
    );
    let sshd_open = (active("ssh") || active("sshd"))
        && run("ss", &["-tlnH"], secs(10)).stdout.lines().any(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            w.get(3).is_some_and(|a| {
                let port = a.rsplit(':').next().unwrap_or("");
                crate::respond::ssh_ports()
                    .iter()
                    .any(|p| p.to_string() == port)
                    && !a.starts_with("127.")
                    && !a.starts_with("[::1]")
            })
        });
    c.chk(
        1,
        !sshd_open,
        "SSH server open to the network on a workstation",
        "if you don't log in to this machine remotely: sudo systemctl disable --now ssh",
    );
}

fn laptop(c: &mut Card) {
    let root_src = run("findmnt", &["-no", "SOURCE", "/"], secs(10))
        .stdout
        .trim()
        .to_string();
    let crypt = run("lsblk", &["-sno", "TYPE", &root_src], secs(10))
        .stdout
        .contains("crypt");
    c.chk(
        3,
        crypt,
        "disk not encrypted",
        "reinstall with full-disk encryption (LUKS); keep a backup first",
    );
    let sb = run("mokutil", &["--sb-state"], secs(10))
        .stdout
        .contains("SecureBoot enabled")
        || std::fs::read(
            "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
        )
        .is_ok_and(|b| b.last() == Some(&1));
    c.chk(
        2,
        sb,
        "Secure Boot off",
        "turn on Secure Boot in the firmware settings",
    );
    let auto = [
        "/etc/gdm3/custom.conf",
        "/etc/gdm/custom.conf",
        "/etc/lightdm/lightdm.conf",
        "/etc/sddm.conf",
    ]
    .iter()
    .filter_map(|p| sys::read(p))
    .any(|t| {
        t.lines().map(str::trim).any(|l| {
            let l = l.to_ascii_lowercase().replace(' ', "");
            l == "automaticloginenable=true"
                || (l.starts_with("autologin-user=") && l.len() > 15)
                || (l.starts_with("user=") && l.len() > 5)
        })
    });
    c.chk(
        2,
        !auto,
        "logs in without a password at start-up",
        "turn off automatic login (Settings > Users)",
    );
}

fn below_os(ctx: &Ctx, r: &mut Report, c: &mut Card) {
    let sig = sys::read("/sys/module/module/parameters/sig_enforce")
        .is_some_and(|s| s.trim() == "Y")
        || sys::read("/proc/sys/kernel/modules_disabled").is_some_and(|s| s.trim() == "1");
    c.chk(1, sig, "kernel modules don't have to be signed", "boot with module.sig_enforce=1 (GRUB_CMDLINE_LINUX in /etc/default/grub, then update-grub)");
    let lockdown = sys::read("/sys/kernel/security/lockdown");
    c.chk(
        1,
        lockdown.as_deref().is_some_and(|l| !l.contains("[none]")),
        "kernel lockdown off",
        "turn on Secure Boot (Ubuntu then locks the kernel) or boot with lockdown=integrity",
    );
    let cmdline = sys::read("/proc/cmdline").unwrap_or_default();
    let off: Vec<&str> = cmdline
        .split_whitespace()
        .filter(|w| {
            [
                "mitigations=off",
                "nospectre_v1",
                "nospectre_v2",
                "nopti",
                "nospec_store_bypass_disable",
                "noibrs",
                "noibpb",
            ]
            .contains(w)
                || (w.ends_with("=off")
                    && [
                        "mds",
                        "tsx_async_abort",
                        "retbleed",
                        "srbds",
                        "gather_data_sampling",
                    ]
                    .iter()
                    .any(|k| w.starts_with(k)))
        })
        .collect();
    if !off.is_empty() {
        r.warn(format!(
            "CPU attack protections are switched off on the kernel command line: {}",
            off.join(" ")
        ));
        r.fix("CPU protections: remove those options from GRUB_CMDLINE_LINUX in /etc/default/grub, run update-grub, reboot");
    }
    let virt = run("systemd-detect-virt", &[], secs(10))
        .stdout
        .trim()
        .to_string();
    if virt == "none" {
        let cpu = sys::read("/proc/cpuinfo").unwrap_or_default();
        let pkg = |names: &[&str]| {
            names.iter().any(|n| {
                run("dpkg", &["-s", n], secs(10)).ok
                    || run("rpm", &["-q", n], secs(10)).ok
                    || run("pacman", &["-Q", n], secs(10)).ok
            })
        };
        if cpu.contains("GenuineIntel") {
            c.chk(
                2,
                pkg(&["intel-microcode", "microcode_ctl", "intel-ucode"]),
                "no Intel microcode updates installed",
                "sudo apt install intel-microcode (Fedora: microcode_ctl), reboot",
            );
        } else if cpu.contains("AuthenticAMD") {
            c.chk(
                2,
                pkg(&["amd64-microcode", "linux-firmware", "amd-ucode"]),
                "no AMD microcode updates installed",
                "sudo apt install amd64-microcode (Fedora: linux-firmware), reboot",
            );
        }
        let edac = |f: &str| -> u64 {
            std::fs::read_dir("/sys/devices/system/edac/mc")
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| sys::read_capped(&e.path().join(f), 64))
                .filter_map(|s| s.trim().parse::<u64>().ok())
                .sum()
        };
        if edac("ue_count") > 0 {
            r.warn("memory has uncorrectable errors: failing RAM or a Rowhammer attack");
        }
        let ce = edac("ce_count");
        let ce_path = ctx.state.join("edac-ce");
        if let Some(before) =
            sys::read_capped(&ce_path, 32).and_then(|s| s.trim().parse::<u64>().ok())
            && ce > before
        {
            r.warn(format!("memory corrected {} errors since the last audit: failing RAM or a Rowhammer attack; test the RAM", ce - before));
        }
        let _ = crate::fsutil::write_atomic(&ce_path, format!("{ce}\n").as_bytes(), 0o600);
        c.chk(
            1,
            std::fs::read_dir("/sys/class/iommu").is_ok_and(|mut d| d.next().is_some()),
            "IOMMU off (devices could read memory directly)",
            "turn on VT-d / AMD-Vi in the firmware; boot with intel_iommu=on or amd_iommu=on",
        );
        for e in std::fs::read_dir("/sys/bus/thunderbolt/devices")
            .into_iter()
            .flatten()
            .flatten()
        {
            if let Some(sec) = sys::read_capped(&e.path().join("security"), 64) {
                c.chk(
                    1,
                    sec.trim() != "none",
                    "Thunderbolt lets any device in",
                    "set Thunderbolt security to 'user' or 'secure' in the firmware",
                );
            }
        }
        if has("fwupdmgr") {
            let s = run("fwupdmgr", &["security", "--force"], secs(120)).stdout;
            if let Some(hsi) = s.split_whitespace().find(|w| w.starts_with("HSI:")) {
                r.info(format!(
                    "firmware security level {hsi} (0 worst .. 5 best; fwupdmgr security shows why)"
                ));
            }
            let _ = run("fwupdmgr", &["refresh", "--force"], secs(120));
            let v: serde_json::Value = serde_json::from_str(
                &run("fwupdmgr", &["get-updates", "--json"], secs(120)).stdout,
            )
            .unwrap_or_default();
            let mut any = false;
            for d in v["Devices"].as_array().into_iter().flatten() {
                let name = d["Name"].as_str().unwrap_or("?");
                let to = d["Releases"][0]["Version"].as_str().unwrap_or("?");
                r.vuln(
                    format!("fw:{name}:{to}"),
                    format!(
                        "firmware update: {name} {} -> {to}",
                        d["Version"].as_str().unwrap_or("?")
                    ),
                );
                any = true;
            }
            if any {
                r.fix("Firmware: sudo fwupdmgr update (reboots into the update)");
            }
        }
    } else {
        let k = run("journalctl", &["-k", "-b", "-q"], secs(60)).stdout;
        if k.contains("SEV-SNP")
            || k.contains("Memory Encryption Features active")
            || k.contains("tdx: Guest")
        {
            r.info("this VM is a confidential VM (memory encrypted from the host)");
        }
    }

    // rootkit signs vs baseline
    let l = &ctx.lists;
    let modules: BTreeSet<String> = sys::read("/proc/modules")
        .unwrap_or_default()
        .lines()
        .filter_map(|x| x.split_whitespace().next())
        .map(String::from)
        .collect();
    let modules = l.put("modules", &modules);
    l.seed("modules");
    for m in l.added("modules", &modules) {
        let file = run("modinfo", &["-F", "filename", &m], secs(10))
            .stdout
            .trim()
            .to_string();
        r.warn(format!(
            "kernel module loaded since the baseline: {m} ({})",
            if file.is_empty() {
                "no file on disk"
            } else {
                &file
            }
        ));
    }
    let taint: BTreeSet<String> = [sys::read("/proc/sys/kernel/tainted")
        .unwrap_or_default()
        .trim()
        .to_string()]
    .into();
    let taint = l.put("tainted", &taint);
    l.seed("tainted");
    if let (Some(was), Some(now)) = (
        l.base("tainted").and_then(|b| b.into_iter().next()),
        taint.iter().next(),
    ) && &was != now
    {
        r.warn(format!(
            "kernel taint changed from {was} to {now} (unsigned/out-of-tree module or kernel error)"
        ));
    }
    if let Some(f) = sys::read("/sys/kernel/tracing/enabled_functions") {
        let n: BTreeSet<String> = [f.lines().count().to_string()].into();
        let n = l.put("ftrace", &n);
        l.seed("ftrace");
        if let (Some(was), Some(now)) = (
            l.base("ftrace").and_then(|b| b.into_iter().next()),
            n.iter().next(),
        ) && now.parse::<u64>().unwrap_or(0) > was.parse::<u64>().unwrap_or(0)
        {
            r.warn(format!(
                "more kernel functions are hooked (ftrace) than at the baseline: {was} -> {now}"
            ));
        }
    }
    if has("bpftool") {
        let v: serde_json::Value =
            serde_json::from_str(&run("bpftool", &["prog", "list", "-j"], secs(60)).stdout)
                .unwrap_or_default();
        let kinds: BTreeSet<String> = v
            .as_array()
            .into_iter()
            .flatten()
            .map(|p| {
                format!(
                    "{} {}",
                    p["type"].as_str().unwrap_or("?"),
                    p["name"].as_str().unwrap_or("-")
                )
            })
            .collect();
        let kinds = l.put("bpf", &kinds);
        l.seed("bpf");
        for k in l.added("bpf", &kinds) {
            r.warn(format!("new kind of eBPF program in the kernel: {k}"));
        }
    }
    for pid in hidden_processes() {
        r.crit(format!(
            "hidden process: {pid} (it exists but is left out of the /proc listing: a rootkit sign)"
        ));
    }
    for m in hidden_modules() {
        r.crit(format!(
            "hidden kernel module: {m} (loaded, in /sys/module, but left out of /proc/modules: a rootkit sign)"
        ));
    }
}

/// Every pid/tid in the /proc listing (what a rootkit filters).
fn proc_listing() -> BTreeSet<i32> {
    let mut out = BTreeSet::new();
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        out.insert(pid);
        for t in std::fs::read_dir(e.path().join("task"))
            .into_iter()
            .flatten()
            .flatten()
        {
            if let Ok(tid) = t.file_name().to_string_lossy().parse::<i32>() {
                out.insert(tid);
            }
        }
    }
    out
}

/// Ids that exist (kill -0 works or /proc/<id> resolves) but aren't listed. Common hiding filters
/// the listing but not lookups. Hits are re-checked against a fresh listing to skip processes that
/// just started.
fn hidden_processes() -> Vec<i32> {
    use rustix::process::{Pid, test_kill_process};
    let max: i32 = sys::read("/proc/sys/kernel/pid_max")
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(4_194_304)
        .min(4_194_304);
    let exists = |n: i32| {
        Pid::from_raw(n).is_some_and(|pid| match test_kill_process(pid) {
            Ok(()) => true,
            Err(e) => e == rustix::io::Errno::PERM,
        }) || std::fs::symlink_metadata(format!("/proc/{n}")).is_ok()
    };
    let listed = proc_listing();
    let mut maybe: Vec<i32> = (2..=max)
        .filter(|n| !listed.contains(n) && exists(*n))
        .take(1000)
        .collect();
    for _ in 0..2 {
        std::thread::sleep(std::time::Duration::from_millis(50));
        let fresh = proc_listing();
        maybe.retain(|n| !fresh.contains(n) && exists(*n));
    }
    maybe.truncate(20);
    maybe
}

/// Modules in /sys/module/*/initstate but missing from /proc/modules, checked twice.
fn hidden_modules() -> Vec<String> {
    let once = || -> Vec<String> {
        let listed: BTreeSet<String> = sys::read("/proc/modules")
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.split_whitespace().next().map(String::from))
            .collect();
        std::fs::read_dir("/sys/module")
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().join("initstate").exists())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|m| !listed.contains(m))
            .collect()
    };
    let first = once();
    if first.is_empty() {
        return first;
    }
    std::thread::sleep(std::time::Duration::from_millis(200));
    let second = once();
    first.into_iter().filter(|m| second.contains(m)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sudo_password_cache() {
        assert_eq!(sudo_timeout("Defaults env_reset\n"), None);
        assert_eq!(sudo_timeout("Defaults timestamp_timeout=0\n"), Some(0.0));
        assert_eq!(
            sudo_timeout(
                "Defaults timestamp_timeout = 30, !tty_tickets\n# Defaults timestamp_timeout=0\n"
            ),
            Some(30.0)
        );
    }
}
