//! In-process sandboxing on top of systemd's.
//!
//! - seccomp: syscalls no pahara process needs (module loading, mount, ptrace, kexec, bpf, uid
//!   changes, io_uring) fail with EPERM. The analyzer also loses execve.
//! - Landlock (analyzer): read the system, write only its own dirs.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};

/// Not needed by any pahara process.
const ALWAYS_DENIED: &[libc::c_long] = &[
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_kexec_load,
    libc::SYS_kexec_file_load,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_userfaultfd,
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_open_by_handle_at,
    libc::SYS_name_to_handle_at,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_reboot,
    libc::SYS_acct,
    libc::SYS_quotactl,
    libc::SYS_personality,
    libc::SYS_fanotify_init,
    libc::SYS_syslog,
];

/// The analyzer never execs or changes uid. Root processes keep these: tools they run (crontab)
/// switch uids, and filters are inherited.
const NO_EXEC: &[libc::c_long] = &[
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_setuid,
    libc::SYS_setgid,
    libc::SYS_setreuid,
    libc::SYS_setregid,
    libc::SYS_setresuid,
    libc::SYS_setresgid,
    libc::SYS_setgroups,
];

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("pahara's seccomp filter is written for x86_64 and aarch64 only");

fn arch() -> TargetArch {
    #[cfg(target_arch = "aarch64")]
    {
        TargetArch::aarch64
    }

    #[cfg(target_arch = "x86_64")]
    {
        TargetArch::x86_64
    }
}

/// x86_64: x32 syscalls use the same numbers with bit 0x40000000 set and would slip past a
/// number-based deny list. Nothing here uses x32, so refuse all of it.
#[cfg(target_arch = "x86_64")]
fn x32_guard() -> BpfProgram {
    use seccompiler::sock_filter;
    const LD_W_ABS: u16 = 0x20;
    const JEQ_K: u16 = 0x15;
    const JGE_K: u16 = 0x35;
    const RET_K: u16 = 0x06;
    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    const X32_BIT: u32 = 0x4000_0000;
    const RET_ERRNO: u32 = 0x0005_0000;
    const RET_ALLOW: u32 = 0x7fff_0000;
    let f = |code, jt, jf, k| sock_filter { code, jt, jf, k };
    vec![
        f(LD_W_ABS, 0, 0, 4),              // seccomp_data.arch
        f(JEQ_K, 0, 3, AUDIT_ARCH_X86_64), // not x86_64: allow (the main filter judges)
        f(LD_W_ABS, 0, 0, 0),              // seccomp_data.nr
        f(JGE_K, 0, 1, X32_BIT),           // x32 call?
        f(RET_K, 0, 0, RET_ERRNO | libc::EPERM as u32),
        f(RET_K, 0, 0, RET_ALLOW),
    ]
}

/// Deny the dangerous syscalls (and execve if `no_exec`) for every thread.
pub fn seccomp(no_exec: bool) -> Result<()> {
    let mut rules: BTreeMap<i64, Vec<seccompiler::SeccompRule>> = BTreeMap::new();
    for nr in ALWAYS_DENIED
        .iter()
        .chain(if no_exec { NO_EXEC } else { &[] })
    {
        rules.insert(*nr, vec![]); // c_long is i64 on the 64-bit targets we support
    }
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        arch(),
    )
    .context("building the seccomp filter")?;
    let prog: BpfProgram = filter.try_into().context("compiling the seccomp filter")?;
    rustix::thread::set_no_new_privs(true).context("no_new_privs")?;
    #[cfg(target_arch = "x86_64")]
    seccompiler::apply_filter_all_threads(&x32_guard()).context("applying the x32 guard")?;
    seccompiler::apply_filter_all_threads(&prog).context("applying the seccomp filter")?;
    Ok(())
}

/// Files name resolution reads. /etc/resolv.conf is usually a symlink into /run and Landlock checks
/// the target, so its directory must be readable.
fn resolver_paths() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = [
        "/run/systemd/resolve",
        "/run/NetworkManager",
        "/run/resolvconf",
        "/run/netconfig",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    if let Ok(real) = std::fs::canonicalize("/etc/resolv.conf")
        && let Some(dir) = real.parent()
    {
        v.push(dir.to_path_buf());
    }
    v
}

/// Landlock for the analyzer: read the system, write only `rw`. Returns how much is enforced.
pub fn landlock(rw: &[PathBuf], ro_files: &[PathBuf]) -> Result<&'static str> {
    use landlock::{
        ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
        path_beneath_rules,
    };
    let abi = ABI::V3;
    let read: Vec<PathBuf> = [
        "/etc",
        "/usr",
        "/lib",
        "/lib64",
        "/dev/null",
        "/dev/urandom",
        "/proc/self",
    ]
    .iter()
    .map(PathBuf::from)
    .chain(ro_files.iter().cloned())
    .chain(resolver_paths())
    .filter(|p| p.exists())
    .collect();
    let write: Vec<&PathBuf> = rw.iter().filter(|p| p.exists()).collect();
    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))?
        .create()?
        .add_rules(path_beneath_rules(&read, AccessFs::from_read(abi)))?
        .add_rules(path_beneath_rules(&write, AccessFs::from_all(abi)))?
        .restrict_self()?;
    Ok(match status.ruleset {
        RulesetStatus::FullyEnforced => "fully enforced",
        RulesetStatus::PartiallyEnforced => "partly enforced (older kernel)",
        RulesetStatus::NotEnforced => "not available on this kernel",
    })
}

/// Analyzer sandbox. Not fatal on older kernels; reports what's enforced.
pub fn analyzer_with(rw: &[PathBuf], decoys: &Path) -> String {
    let ll = match landlock(rw, &[decoys.to_path_buf()]) {
        Ok(s) => s.to_string(),
        Err(e) => format!("failed ({e})"),
    };
    let sc = match seccomp(true) {
        Ok(()) => "on".to_string(),
        Err(e) => format!("failed ({e:#})"),
    };
    format!("sandbox: landlock {ll}, seccomp {sc}")
}

/// Root processes: seccomp only (they run programs and read widely; systemd restricts them too).
pub fn root_process() -> String {
    match seccomp(false) {
        Ok(()) => "sandbox: seccomp on".into(),
        Err(e) => format!("sandbox: seccomp failed ({e:#})"),
    }
}

/// `pahara sandbox-selftest STATE`: apply the analyzer sandbox and test what it must allow and
/// deny.
pub fn selftest(state: &Path) -> Vec<(String, bool)> {
    let _ = std::fs::create_dir_all(state);
    let head = analyzer_with(&[state.to_path_buf()], Path::new("/nonexistent"));
    let mut r = vec![(head.clone(), true)];
    let exec = std::process::Command::new("/bin/true").status();
    r.push(("starting a program is refused".into(), exec.is_err()));
    // TLS for mail and the heartbeat runs here, so randomness, digests and settings must work
    let mut rnd = [0u8; 32];
    r.push((
        "crypto works (random numbers, SHA-256, TLS settings)".into(),
        aws_lc_rs::rand::fill(&mut rnd).is_ok()
            && rnd != [0u8; 32]
            && crate::sys::sha256_hex(b"abc").starts_with("ba7816bf")
            && crate::tls::init().is_ok()
            && !rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth()
                .crypto_provider()
                .cipher_suites
                .is_empty(),
    ));
    r.push((
        "reading /etc/passwd works".into(),
        std::fs::read_to_string("/etc/passwd").is_ok(),
    ));
    if std::path::Path::new("/etc/resolv.conf").exists() {
        r.push((
            "name resolution settings are readable (mail, heartbeat)".into(),
            std::fs::read_to_string("/etc/resolv.conf").is_ok(),
        ));
    }
    r.push((
        "writing in its own state folder works".into(),
        std::fs::write(state.join("probe"), b"x").is_ok(),
    ));
    let outside = std::env::temp_dir().join(format!("pahara-escape-{}", std::process::id()));
    let wrote = std::fs::write(&outside, b"x").is_ok();
    let _ = std::fs::remove_file(&outside);
    if head.contains("landlock fully") || head.contains("landlock partly") {
        r.push(("writing outside it is refused".into(), !wrote));
    }
    let home = std::fs::read_dir("/root").is_ok()
        || std::fs::read_dir("/home")
            .map(|mut d| d.next().is_some())
            .unwrap_or(false);
    if head.contains("landlock fully") {
        r.push(("home folders are out of reach".into(), !home));
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run the x32 guard on (arch, nr) with a tiny interpreter for its four instructions.
    #[cfg(target_arch = "x86_64")]
    fn guard_says(arch: u32, nr: u32) -> u32 {
        let prog = x32_guard();
        let (mut pc, mut acc) = (0usize, 0u32);
        loop {
            let i = &prog[pc];
            match i.code {
                0x20 => acc = if i.k == 4 { arch } else { nr },
                0x15 | 0x35 => {
                    let hit = if i.code == 0x15 {
                        acc == i.k
                    } else {
                        acc >= i.k
                    };
                    pc += usize::from(if hit { i.jt } else { i.jf });
                }
                0x06 => return i.k,
                c => panic!("unexpected instruction {c:#x}"),
            }
            pc += 1;
        }
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn x32_calls_are_refused_and_nothing_else() {
        let errno = 0x0005_0000 | libc::EPERM as u32;
        assert_eq!(guard_says(0xc000_003e, 0x4000_0000 | 59), errno); // execve via x32
        assert_eq!(guard_says(0xc000_003e, 0x4000_0000 | 39), errno);
        assert_eq!(guard_says(0xc000_003e, 59), 0x7fff_0000); // plain execve: left to the main filter
        assert_eq!(guard_says(0x4000_0003, 0x4000_0000 | 11), 0x7fff_0000); // i386: the main filter's arch check
    }
}
