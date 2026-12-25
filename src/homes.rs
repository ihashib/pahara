//! Audit watches on the files in home folders that matter most: credentials (who reads them) and
//! startup files (who writes them). Refreshed by setup and by every audit, as files come and go.

use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::sys::{self, run, secs};

pub const RULES: &str = "/etc/audit/rules.d/06-pahara-homes.rules";
/// key, uid, path per line; in the analyzer's own folder, so it can read each new copy.
pub const MAP: &str = "/var/lib/pahara/watch/homes.map";

/// Key prefixes: credential read, startup file write.
pub const CRED: &str = "pahara-hc-";
pub const START: &str = "pahara-hs-";

const CRED_FILES: &[&str] = &[
    ".aws/credentials",
    ".config/gh/hosts.yml",
    ".docker/config.json",
    ".kube/config",
    ".git-credentials",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".config/rclone/rclone.conf",
    ".gnupg/private-keys-v1.d",
];
const BROWSER_DIRS: &[&str] = &[
    ".config/google-chrome",
    ".config/chromium",
    ".config/BraveSoftware/Brave-Browser",
    ".config/microsoft-edge",
    ".mozilla/firefox",
];
const BROWSER_FILES: &[&str] = &[
    "Cookies",
    "Login Data",
    "cookies.sqlite",
    "logins.json",
    "key4.db",
];
const START_FILES: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".config/fish/config.fish",
    ".ssh/config",
    ".ssh/authorized_keys",
    ".ssh/rc",
    ".config/autostart",
    ".config/systemd/user",
];
const MAX: usize = 300;

/// Stable key for a path, so a refresh doesn't change what the analyzer knows.
fn key(prefix: &str, path: &Path) -> String {
    format!(
        "{prefix}{}",
        &sys::sha256_hex(path.as_os_str().as_encoded_bytes())[..16]
    )
}

/// Watches per home, so one account's files can't crowd out the others'.
const PER_HOME: usize = 40;

/// A path that can go on one line of an audit rules file as it is: file names are chosen by the
/// account that owns the home, and a newline would add a rule of theirs (`-D`, `-e 0`) that root
/// loads at boot.
fn rule_safe(p: &Path) -> bool {
    p.to_str().is_some_and(|s| {
        s.chars()
            .all(|c| !c.is_control() && !c.is_whitespace() && c != '"' && c != '\'' && c != '\\')
    })
}

/// (key, uid, path) of every file to watch: root's home first, credentials before startup files.
pub fn targets() -> Vec<(String, u32, PathBuf)> {
    let mut cred = vec![];
    let mut start = vec![];
    let mut accounts = sys::all_accounts();
    accounts.sort_by_key(|a| a.1 != 0);
    for (_, uid, home) in accounts {
        let home = PathBuf::from(&home);
        if home == Path::new("/") || !home.is_dir() || home.starts_with("/nonexistent") {
            continue;
        }
        let Ok(real_home) = std::fs::canonicalize(&home) else {
            continue;
        };
        let (c0, s0) = (cred.len(), start.len());
        // a real file inside this home (no symlinked folder leading elsewhere), safe to write down
        // the folder is resolved, not the file: resolving runs readlink on each part, which the
        // audit system logs as a read of a watched key (pahara alerting on itself every night)
        let exists = |p: &Path| {
            std::fs::symlink_metadata(p).is_ok_and(|m| !m.is_symlink())
                && p.parent()
                    .and_then(|d| std::fs::canonicalize(d).ok())
                    .is_some_and(|r| r.starts_with(&real_home))
                && rule_safe(p)
        };
        // private SSH keys: id_* without .pub
        for e in std::fs::read_dir(home.join(".ssh"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with("id_") && !n.ends_with(".pub") && exists(&e.path()) {
                cred.push((uid, e.path()));
            }
        }
        for f in CRED_FILES {
            let p = home.join(f);
            if exists(&p) {
                cred.push((uid, p));
            }
        }
        // browser profiles: one level of profile folders
        for d in BROWSER_DIRS {
            for prof in std::fs::read_dir(home.join(d))
                .into_iter()
                .flatten()
                .flatten()
            {
                for f in BROWSER_FILES {
                    let p = prof.path().join(f);
                    if exists(&p) {
                        cred.push((uid, p));
                    }
                }
            }
        }
        for f in START_FILES {
            let p = home.join(f);
            if exists(&p) {
                start.push((uid, p));
            }
        }
        cred.truncate(c0 + PER_HOME);
        start.truncate(s0 + START_FILES.len());
    }
    cred.into_iter()
        .map(|(u, p)| (key(CRED, &p), u, p))
        .chain(start.into_iter().map(|(u, p)| (key(START, &p), u, p)))
        .take(MAX)
        .collect()
}

pub fn read_map(path: &Path) -> Vec<(String, u32, String)> {
    sys::read_capped(path, 1 << 20)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut w = l.splitn(3, ' ');
            Some((
                w.next()?.to_string(),
                w.next()?.parse().ok()?,
                w.next()?.to_string(),
            ))
        })
        .collect()
}

fn rule(key: &str, path: &Path) -> Vec<String> {
    let perm = if key.starts_with(CRED) { "r" } else { "wa" };
    vec![
        "-w".into(),
        path.display().to_string(),
        "-p".into(),
        perm.into(),
        "-k".into(),
        key.into(),
    ]
}

/// (key, path) of pahara's home watches in `auditctl -l` output.
fn loaded(listing: &str) -> Vec<(String, String)> {
    listing
        .lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let path = w
                .iter()
                .position(|x| *x == "-w")
                .and_then(|i| w.get(i + 1))?;
            let key = w
                .iter()
                .position(|x| *x == "-k")
                .and_then(|i| w.get(i + 1))?;
            (key.starts_with(CRED) || key.starts_with(START))
                .then(|| (key.to_string(), path.to_string()))
        })
        .collect()
}

/// Write the rules and the map, and load the change into the running audit system. Returns how
/// many files are watched.
pub fn refresh() -> Result<usize> {
    let now = targets();
    // compare with what the kernel has loaded, not with the last map: deleting a watched file's
    // folder (a removed account, a recreated ~/.ssh) drops its watch without telling anyone
    let loaded = loaded(&run("auditctl", &["-l"], secs(10)).stdout);
    // unload watches that are gone; load missing ones (one bad path can't stop the rest)
    for (k, p) in &loaded {
        if !now.iter().any(|(nk, _, _)| nk == k) {
            let mut a = rule(k, Path::new(p));
            a[0] = "-W".into();
            let args: Vec<&str> = a.iter().map(String::as_str).collect();
            let _ = run("auditctl", &args, secs(10));
        }
    }
    for (k, _, p) in &now {
        if !loaded.iter().any(|(lk, _)| lk == k) {
            let a = rule(k, p);
            let args: Vec<&str> = a.iter().map(String::as_str).collect();
            let _ = run("auditctl", &args, secs(10));
        }
    }
    let rules: String = now
        .iter()
        .map(|(k, _, p)| format!("{}\n", rule(k, p).join(" ")))
        .collect();
    crate::fsutil::write_atomic(
        Path::new(RULES),
        format!("# pahara: credential reads and startup file writes in home folders (pahara refreshes this)\n{CONTINUE}{rules}").as_bytes(),
        0o640,
    )?;
    let map: String = now
        .iter()
        .map(|(k, u, p)| format!("{k} {u} {}\n", p.display()))
        .collect();
    crate::fsutil::write_atomic_group(
        Path::new(MAP),
        map.as_bytes(),
        0o640,
        crate::fsutil::gid_of("pahara"),
    )?;
    Ok(now.len())
}

/// First rule of pahara's generated rules files. `augenrules` loads all of rules.d as one batch and
/// stops at the first bad line: a watched file deleted since (a removed key or account) would leave
/// every rule after it unloaded, pahara's command rules included.
pub const CONTINUE: &str = "-c\n";

/// Load any rule of pahara's base rules (commands, kernel modules) the kernel doesn't have, one at a
/// time. Returns the rules loaded.
pub fn reload_base() -> Vec<String> {
    let Some(text) = sys::read_capped(Path::new(crate::setup::AUDIT_RULES), 1 << 20) else {
        return vec![];
    };
    let listing = run("auditctl", &["-l"], secs(10)).stdout;
    missing_base(&text, &listing)
        .into_iter()
        .filter(|l| {
            let a: Vec<&str> = l.split_whitespace().collect();
            run("auditctl", &a, secs(10)).ok
        })
        .collect()
}

/// Syscall rules in `text` with no loaded rule of the same key and arch in `listing`.
fn missing_base(text: &str, listing: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| l.starts_with("-a "))
        .filter(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let Some(key) = w.iter().position(|x| *x == "-k").and_then(|i| w.get(i + 1)) else {
                return false;
            };
            let arch = w.iter().find(|x| x.starts_with("arch="));
            !listing.lines().any(|x| {
                x.split_whitespace().any(|t| t == format!("key={key}"))
                    && arch.is_none_or(|a| x.split_whitespace().any(|t| t == *a))
            })
        })
        .map(String::from)
        .collect()
}

/// Programs whose job is to read this credential file.
pub fn expected_reader(path: &str, exe: &str) -> bool {
    let b = exe.rsplit('/').next().unwrap_or(exe);
    let any = |names: &[&str]| {
        names
            .iter()
            .any(|n| b == *n || b.starts_with(&format!("{n}-")))
    };
    if path.contains("/.ssh/id_") {
        return any(&[
            "ssh",
            "ssh-add",
            "ssh-agent",
            "ssh-keygen",
            "scp",
            "sftp",
            "gnome-keyring-daemon",
        ]);
    }
    if BROWSER_FILES
        .iter()
        .any(|f| path.ends_with(&format!("/{f}")))
    {
        return any(&[
            "chrome",
            "chromium",
            "brave",
            "msedge",
            "firefox",
            "firefox-bin",
            "opera",
            "vivaldi",
        ]);
    }
    let table: &[(&str, &[&str])] = &[
        (".aws/credentials", &["aws", "terraform", "tofu", "pulumi"]),
        (".config/gh/hosts.yml", &["gh"]),
        (
            ".docker/config.json",
            &["docker", "docker-compose", "docker-credential"],
        ),
        (
            ".kube/config",
            &["kubectl", "helm", "k9s", "minikube", "kind", "k3s"],
        ),
        (".git-credentials", &["git", "git-credential"]),
        (
            ".netrc",
            &["git", "git-remote-https", "curl", "wget", "ftp", "lftp"],
        ),
        (".npmrc", &["npm", "node", "pnpm", "yarn", "bun", "npx"]),
        (".pypirc", &["twine", "python3", "python"]),
        (".config/rclone/rclone.conf", &["rclone"]),
        (
            ".gnupg/private-keys-v1.d",
            &["gpg", "gpg-agent", "gpgsm", "scdaemon"],
        ),
    ];
    table
        .iter()
        .find(|(f, _)| path.ends_with(f) || path.contains(&format!("/{f}/")))
        .is_some_and(|(_, names)| any(names))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_base_rules_are_found_by_key_and_arch() {
        let base = include_str!("../packaging/audit/pahara.rules");
        let all = "-a always,exit -F arch=b64 -S execve,execveat -F key=exec\n-a always,exit -F arch=b32 -S execve,execveat -F key=exec\n-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -F key=kmod\n-a always,exit -F arch=b32 -S init_module,finit_module,delete_module -F key=kmod\n";
        assert!(missing_base(base, all).is_empty());
        // only home watches loaded (augenrules stopped early): all four come back
        let homes = "-w /home/a/.ssh/id_rsa -p r -k pahara-hc-0123456789abcdef\n";
        assert_eq!(missing_base(base, homes).len(), 4);
        // one arch missing
        let partial: String = all.lines().skip(1).map(|l| format!("{l}\n")).collect();
        let m = missing_base(base, &partial);
        assert_eq!(m.len(), 1);
        assert!(
            m[0].contains("arch=b64") && m[0].contains("-k exec"),
            "{m:?}"
        );
        // a key that merely starts the same doesn't count
        assert_eq!(
            missing_base(base, &all.replace("key=exec", "key=execx")).len(),
            2
        );
    }

    #[test]
    fn names_that_could_add_audit_rules_are_never_written() {
        assert!(rule_safe(Path::new("/home/a/.ssh/id_ed25519")));
        for bad in [
            "/home/a/.ssh/id_x\n-D",
            "/home/a/.ssh/id_x\r-e 0",
            "/home/a/.ssh/id x",
            "/home/a/.ssh/id_\"x",
            "/home/a/.ssh/id_\\x",
        ] {
            assert!(!rule_safe(Path::new(bad)), "{bad:?}");
        }
    }

    #[test]
    fn loaded_watches_are_read_from_auditctl() {
        let l = "-a always,exit -F arch=b64 -S execve -k exec\n-w /home/a/.ssh/id_rsa -p r -k pahara-hc-0123456789abcdef\n-w /home/a/.bashrc -p wa -k pahara-hs-fedcba9876543210\n-w /etc/passwd -p wa -k identity\n";
        assert_eq!(
            loaded(l),
            vec![
                (
                    "pahara-hc-0123456789abcdef".into(),
                    "/home/a/.ssh/id_rsa".into()
                ),
                (
                    "pahara-hs-fedcba9876543210".into(),
                    "/home/a/.bashrc".into()
                ),
            ]
        );
    }

    #[test]
    fn readers_and_keys() {
        assert!(expected_reader("/home/a/.ssh/id_ed25519", "/usr/bin/ssh"));
        assert!(!expected_reader(
            "/home/a/.ssh/id_ed25519",
            "/usr/bin/python3"
        ));
        assert!(!expected_reader("/home/a/.ssh/id_ed25519", "/usr/bin/cat"));
        assert!(expected_reader(
            "/home/a/.docker/config.json",
            "/usr/bin/docker-credential-pass"
        ));
        assert!(expected_reader(
            "/home/a/.config/google-chrome/Default/Cookies",
            "/opt/google/chrome/chrome"
        ));
        assert!(!expected_reader(
            "/home/a/.mozilla/firefox/x.default/logins.json",
            "/usr/bin/sqlite3"
        ));
        let k = key(CRED, Path::new("/home/a/.ssh/id_rsa"));
        assert!(k.starts_with(CRED) && k.len() <= 31, "{k}");
        assert_eq!(k, key(CRED, Path::new("/home/a/.ssh/id_rsa")));
        let r = rule(
            &key(START, Path::new("/home/a/.bashrc")),
            Path::new("/home/a/.bashrc"),
        );
        assert_eq!(r[3], "wa");
    }
}
