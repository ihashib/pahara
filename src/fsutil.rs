//! File helpers: atomic writes with exact modes, current uid, safe deletion.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use anyhow::{Context, Result};

/// Write a temp file next to `path`, fsync, rename over it. Created with `mode` from the start so
/// secrets are never briefly readable.
pub fn write_atomic(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    write_atomic_group(path, contents, mode, None)
}

/// gid for a group name, from /etc/group.
pub fn gid_of(group: &str) -> Option<u32> {
    fs::read_to_string("/etc/group")
        .ok()?
        .lines()
        .find_map(|l| {
            let mut f = l.split(':');
            (f.next()? == group).then(|| f.nth(1)?.parse().ok())?
        })
}

/// write_atomic plus a group (e.g. root:pahara for files the analyzer reads).
pub fn write_atomic_group(
    path: &Path,
    contents: &[u8],
    mode: u32,
    group: Option<u32>,
) -> Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().context("no file name")?.to_string_lossy();
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let write = || -> Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        // open()'s mode is masked by umask (077 on hardened hosts); set it explicitly
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        // only root can chown; tests running as a user keep their own group
        if let Some(gid) = group.filter(|_| running_as_root()) {
            std::os::unix::fs::fchown(&f, None, Some(gid))?;
        }
        f.write_all(contents)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    };
    write()
        .inspect_err(|_| {
            let _ = fs::remove_file(&tmp);
        })
        .with_context(|| format!("writing {}", path.display()))
}

/// Make an existing file root-owned with this group and mode.
pub fn fix_access(path: &Path, mode: u32, group: Option<u32>) -> Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {}", path.display()))?;
    std::os::unix::fs::chown(path, Some(0), group)
        .with_context(|| format!("chown {}", path.display()))?;
    Ok(())
}

/// Effective uid from /proc/self/status.
pub fn euid() -> Option<u32> {
    let s = fs::read_to_string("/proc/self/status").ok()?;
    s.lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

pub fn running_as_root() -> bool {
    euid() == Some(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn atomic_write_sets_the_mode_and_replaces() {
        let dir = std::env::temp_dir().join(format!("pahara-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("secret.toml");
        write_atomic(&p, b"one", 0o600).unwrap();
        write_atomic(&p, b"two", 0o600).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), "two");
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::read_dir(&dir).unwrap().count(),
            1,
            "no temp file left behind"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn knows_who_it_runs_as() {
        assert!(euid().is_some());
    }
}

/// Never deleted, nor anything containing them, regardless of what a list or state file says.
const NEVER_DELETE: [&str; 52] = [
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/media",
    "/mnt",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/snap",
    "/srv",
    "/sys",
    "/tmp",
    "/usr",
    "/var",
    "/etc/audit",
    "/etc/audit/rules.d",
    "/etc/cron.d",
    "/etc/default",
    "/etc/pam.d",
    "/etc/rsyslog.d",
    "/etc/security",
    "/etc/ssh",
    "/etc/ssl",
    "/etc/sudoers.d",
    "/etc/systemd",
    "/etc/systemd/system",
    "/root/.ssh",
    "/root/.gnupg",
    "/usr/bin",
    "/usr/lib",
    "/usr/lib/systemd",
    "/usr/lib/systemd/system",
    "/usr/lib/sysusers.d",
    "/usr/lib/tmpfiles.d",
    "/usr/local",
    "/usr/sbin",
    "/usr/share",
    "/usr/share/doc",
    "/var/backups",
    "/var/cache",
    "/var/lib",
    "/var/log",
    "/var/spool",
    "/var/tmp",
];

/// Never deleted (decoys are always new files, so none of these can be one).
const NEVER_DELETE_FILES: [&str; 12] = [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/fstab",
    "/etc/hosts",
    "/etc/hostname",
    "/etc/resolv.conf",
    "/etc/audit/auditd.conf",
    "/etc/audit/audit.rules",
    "/root/.ssh/authorized_keys",
];

/// Whether root may delete this path. Every root deletion outside pahara's own state goes through
/// this.
pub fn deletable(p: &Path) -> std::result::Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;
    let s = p.to_string_lossy();
    if !p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || s.contains("//")
        || s.ends_with('/')
        // Path::components drops a "." in the middle, so check the string
        || s.contains("/./")
        || s.ends_with("/.")
        || s.contains("/../")
        || s.ends_with("/..")
    {
        return Err(format!("{s}: not a plain full path"));
    }
    if p.components().count() < 3 {
        return Err(format!("{s}: a top-level path"));
    }
    if NEVER_DELETE.iter().any(|n| Path::new(n).starts_with(p))
        || NEVER_DELETE_FILES.contains(&s.as_ref())
    {
        return Err(format!("{s}: a system path"));
    }
    let m = fs::symlink_metadata(p).map_err(|e| format!("{s}: {e}"))?;
    if m.file_type().is_symlink() {
        return Err(format!("{s}: a symbolic link"));
    }
    if m.uid() != 0 && running_as_root() {
        return Err(format!("{s}: not owned by root"));
    }
    Ok(())
}

/// Delete a file or directory if `deletable` allows it. Ok(false) if it doesn't exist.
pub fn delete(p: &Path) -> std::result::Result<bool, String> {
    if fs::symlink_metadata(p).is_err() {
        return Ok(false);
    }
    deletable(p)?;
    let r = if fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()) {
        fs::remove_dir_all(p)
    } else {
        fs::remove_file(p)
    };
    r.map(|()| true)
        .map_err(|e| format!("{}: {e}", p.display()))
}

#[cfg(test)]
mod delete_tests {
    use super::*;

    #[test]
    fn system_paths_are_never_deletable() {
        for p in [
            "/",
            "/etc",
            "/etc/",
            "/usr",
            "/usr/lib",
            "/var/lib",
            "/root",
            "/root/.ssh",
            "/home",
            "/etc/passwd",
            "/etc/shadow",
            "/etc/sudoers",
            "/etc/audit/auditd.conf",
            "/root/.ssh/authorized_keys",
            "relative/path",
            "/var/lib/pahara/../../etc",
            "/etc/./pahara",
            "//etc/pahara",
            "/usr/lib/systemd/system",
            "/var",
        ] {
            assert!(
                deletable(Path::new(p)).is_err(),
                "{p} must never be deletable"
            );
        }
    }

    #[test]
    fn own_paths_are_deletable_but_not_through_a_link() {
        let base = std::env::temp_dir().join(format!("pahara-del-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("own")).unwrap();
        fs::write(base.join("own/f"), "x").unwrap();
        std::os::unix::fs::symlink(base.join("own"), base.join("link")).unwrap();
        assert!(deletable(&base.join("link")).is_err(), "a link is refused");
        assert!(delete(&base.join("link")).is_err());
        assert!(
            base.join("own/f").exists(),
            "nothing behind the link touched"
        );
        assert_eq!(delete(&base.join("own")), Ok(true));
        assert_eq!(delete(&base.join("own")), Ok(false), "already gone");
        fs::remove_dir_all(&base).unwrap();
    }
}
