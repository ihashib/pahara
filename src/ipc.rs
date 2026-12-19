//! Collector -> analyzer messages over a Unix socket: 4-byte big-endian length + JSON. Size-capped,
//! strictly parsed, and the analyzer only accepts a root peer.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

pub const VERSION: u32 = 1;
pub const MAX_MSG: usize = 1 << 20;
pub const SOCKET: &str = "/run/pahara/collector.sock";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum Msg {
    Hello {
        version: u32,
    },

    /// `journalctl -o json` line (auth programs).
    Journal {
        line: String,
    },

    /// `journalctl -k -o json` line.
    Kernel {
        line: String,
    },

    /// auditd line (SYSCALL, EXECVE, CWD, EOE).
    Audit {
        line: String,
    },

    /// Package manager log line.
    Package {
        line: String,
    },

    /// Web access log line (autoban.web_logs).
    Web {
        line: String,
    },

    /// `docker events` JSON line.
    Docker {
        line: String,
    },

    /// A watched file was created, changed or removed. No diff for secret files.
    FileChanged {
        path: String,
        change: Change,
        diff: Vec<String>,
        secret: bool,
    },

    /// Every minute; `state` every five.
    Facts {
        minute: Box<Minute>,
        state: Option<Box<State>>,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    New,
    Changed,
    Removed,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Minute {
    /// Messages dropped since start (queue full or too large).
    pub dropped: u64,
    /// (interface, rx bytes, tx bytes) since boot.
    pub net: Vec<(String, u64, u64)>,
    pub load1: f64,
    pub cores: u32,
    pub mem_total_kb: u64,
    pub mem_avail_kb: u64,
    pub disk_pct: u8,
    pub disk_used_gb: u64,
    /// Programs averaging over 80% CPU for more than 30 minutes.
    pub hot: Vec<Proc>,
    /// Established TCP: (local, remote ip, remote port, program).
    pub conns: Vec<(String, String, u16, String)>,
    /// Programs whose binary is in a temp dir.
    pub temp_exes: Vec<Proc>,
    /// Temp-dir programs beyond the listed ones (the list is capped).
    #[serde(default)]
    pub temp_more: u32,
    /// Connections beyond the listed ones.
    #[serde(default)]
    pub conns_more: u32,
    /// Processes whose exe couldn't be read (missing CAP_SYS_PTRACE); not checked.
    #[serde(default)]
    pub exe_unreadable: u32,
    /// Programs with no file: run from memory (memfd) or from a file deleted for good.
    #[serde(default)]
    pub fileless: Vec<Proc>,
    /// Shells whose input or output is a TCP connection: (shell, remote address, outbound).
    #[serde(default)]
    pub socket_shells: Vec<(Proc, String, bool)>,
    /// Reads of process memory (command lines, environments) are being skipped: some never
    /// returned.
    #[serde(default)]
    pub proc_reads_stuck: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Proc {
    /// Container id or name; empty for host processes.
    #[serde(default)]
    pub container: String,
    pub pid: u32,
    pub user: String,
    pub pcpu: f32,
    pub minutes: u64,
    pub exe: String,
    pub cmd: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct State {
    /// "proto address program" on public addresses.
    pub ports: Vec<String>,
    /// Listening on Tailscale addresses.
    pub tailnet_ports: Vec<String>,
    /// "host (os)".
    pub tailnet: Vec<String>,
    pub tailscale_serve: String,
    pub firewall: String,
    pub modules: Vec<String>,
    pub tainted: String,
    /// fail2ban running (SSH guessing is left to it).
    pub fail2ban: bool,
    /// pahara units and auditd that systemd reports as failed.
    pub failed_units: Vec<String>,
    /// SSH key fingerprint -> comment.
    pub key_names: BTreeMap<String, String>,
    /// (path, inode, size) of login records; same inode but smaller means it was truncated.
    #[serde(default)]
    pub logs: Vec<(String, u64, u64)>,
}

/// Small enough to send.
pub fn fits(m: &Msg) -> bool {
    serde_json::to_vec(m).is_ok_and(|b| b.len() <= MAX_MSG)
}

pub fn write(s: &mut UnixStream, m: &Msg) -> Result<()> {
    let body = serde_json::to_vec(m)?;
    if body.len() > MAX_MSG {
        bail!("message too large ({} bytes)", body.len());
    }
    s.write_all(&(body.len() as u32).to_be_bytes())?;
    s.write_all(&body)?;
    Ok(())
}

/// Ok(None) on clean EOF.
pub fn read(s: &mut UnixStream) -> Result<Option<Msg>> {
    let mut len = [0u8; 4];
    match s.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let n = u32::from_be_bytes(len) as usize;
    if n > MAX_MSG {
        bail!("message too large ({n} bytes)");
    }
    let mut body = vec![0u8; n];
    s.read_exact(&mut body)?;
    Ok(Some(serde_json::from_slice(&body).context("bad message")?))
}

/// Peer uid via SO_PEERCRED (can't be faked).
pub fn peer_uid(s: &UnixStream) -> Result<u32> {
    let cred = rustix::net::sockopt::socket_peercred(s)?;
    Ok(cred.uid.as_raw())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_peer() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let m = Msg::FileChanged {
            path: "/etc/passwd".into(),
            change: Change::Changed,
            diff: vec!["+x".into()],
            secret: false,
        };
        write(&mut a, &m).unwrap();
        write(&mut a, &Msg::Hello { version: VERSION }).unwrap();
        drop(a);
        assert_eq!(read(&mut b).unwrap(), Some(m));
        assert_eq!(read(&mut b).unwrap(), Some(Msg::Hello { version: VERSION }));
        assert_eq!(read(&mut b).unwrap(), None);
        assert_eq!(peer_uid(&b).unwrap(), crate::fsutil::euid().unwrap());
    }

    #[test]
    fn oversized_and_unknown_messages_are_refused() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        a.write_all(&(u32::MAX).to_be_bytes()).unwrap();
        assert!(read(&mut b).is_err());
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let body = br#"{"t":"hello","version":1,"extra":true}"#;
        a.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
        a.write_all(body).unwrap();
        assert!(read(&mut b).is_err());
    }
}
