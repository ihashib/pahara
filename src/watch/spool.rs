//! Hand-off from the audit (root) to the analyzer, which sends the report and pings the audit
//! heartbeat, so root never reads a mail server's reply. The spool dir belongs to the analyzer's
//! user, so root opens it without following links and writes new files exclusively.

use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

pub const DIR: &str = "/var/lib/pahara/watch/spool";

#[derive(Serialize, Deserialize, Debug, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Handoff {
    /// None: nothing to email (heartbeat still pinged).
    pub mail: Option<(String, String)>,
    /// `pahara ack ID`: hold back that alert's repeats for a day.
    #[serde(default)]
    pub ack: Option<String>,
    /// `pahara test-notify`: test every channel and log the result.
    #[serde(default)]
    pub test_notify: bool,
}

/// Hand the report to a running analyzer. Err if none is running or the spool isn't safe to write.
pub fn hand_over(mail: Option<&(String, String)>) -> Result<()> {
    hand(&Handoff {
        mail: mail.cloned(),
        ..Default::default()
    })
}

pub fn hand(h: &Handoff) -> Result<()> {
    if !crate::sys::run(
        "systemctl",
        &["is-active", "--quiet", "pahara-analyzer.service"],
        crate::sys::secs(10),
    )
    .ok
    {
        bail!("the analyzer is not running");
    }
    write_into(Path::new(DIR), h)
}

fn write_into(dir: &Path, h: &Handoff) -> Result<()> {
    use rustix::fs::{CWD, Mode, OFlags, openat};
    use std::io::Write;
    let d = openat(
        CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {}", dir.display()))?;
    let name = format!(
        "{}-{}.json",
        jiff::Timestamp::now().as_second(),
        std::process::id()
    );
    let fd = openat(
        &d,
        name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o640),
    )?;
    // only root can chown; the analyzer reads it through the group
    if let Some(g) = crate::fsutil::gid_of("pahara").filter(|_| crate::fsutil::running_as_root()) {
        rustix::fs::fchown(&fd, None, Some(rustix::fs::Gid::from_raw(g)))?;
    }
    let mut f = std::fs::File::from(fd);
    f.write_all(&serde_json::to_vec(h)?)?;
    f.sync_all()?;
    Ok(())
}

/// Audit side: hand-offs the analyzer hasn't taken within `age`, so the audit can send them itself.
/// Only regular root-owned files, opened without following links through a no-follow dir handle.
pub fn stale(dir: &Path, age: std::time::Duration) -> Vec<Handoff> {
    use rustix::fs::{CWD, Mode, OFlags, openat};
    use std::io::Read;
    let Ok(d) = openat(
        CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return vec![];
    };
    let mut out = vec![];
    for e in std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .take(200)
    {
        let name = e.file_name();
        let Ok(fd) = openat(
            &d,
            name.as_os_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            continue;
        };
        let f = std::fs::File::from(fd);
        let Ok(m) = f.metadata() else { continue };
        use std::os::unix::fs::MetadataExt;
        let old = m
            .modified()
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|e| e > age);
        if !m.is_file() || m.uid() != 0 || m.len() > 8 << 20 || !old {
            continue;
        }
        let mut b = Vec::new();
        if f.take(8 << 20).read_to_end(&mut b).is_ok()
            && let Ok(h) = serde_json::from_slice::<Handoff>(&b)
        {
            let _ = rustix::fs::unlinkat(&d, name.as_os_str(), rustix::fs::AtFlags::empty());
            out.push(h);
        }
    }
    out
}

/// Analyzer side: all waiting hand-offs, oldest first; each file is removed once read.
pub fn take_all(dir: &Path) -> Vec<Handoff> {
    let mut names: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    names.sort();
    names
        .into_iter()
        .take(50)
        .filter_map(|p| {
            let h =
                crate::sys::read_capped(&p, 8 << 20).and_then(|t| serde_json::from_str(&t).ok());
            let _ = std::fs::remove_file(&p);
            h
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handoffs_go_through_and_never_through_a_link() {
        let base = std::env::temp_dir().join(format!("pahara-spool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("spool")).unwrap();
        let h = Handoff {
            mail: Some(("[x] CRITICAL security finding".into(), "report".into())),
            ..Default::default()
        };
        write_into(&base.join("spool"), &h).unwrap();
        assert_eq!(take_all(&base.join("spool")), vec![h]);
        assert!(take_all(&base.join("spool")).is_empty(), "taken once");
        // spool replaced with a symlink: refused
        std::fs::remove_dir(base.join("spool")).unwrap();
        std::fs::create_dir_all(base.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(base.join("elsewhere"), base.join("spool")).unwrap();
        assert!(write_into(&base.join("spool"), &Handoff::default()).is_err());
        assert_eq!(
            std::fs::read_dir(base.join("elsewhere")).unwrap().count(),
            0
        );
        std::fs::remove_dir_all(&base).unwrap();
    }
}
