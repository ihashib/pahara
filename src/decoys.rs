//! Decoy files: fake secrets nobody should open. Picked at random per machine from a large pool,
//! created only where no file exists, watched by auditd. Removal deletes only files that are
//! exactly as created.

use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::config::Config;
use crate::sys::{self, run, secs};

/// Loaded early (05-) so a broader distro rule can't claim the event first.
pub const RULES: &str = "/etc/audit/rules.d/05-pahara-decoys.rules";
const OLD_RULES: &str = "/etc/audit/rules.d/pahara-decoys.rules";
/// Audit key prefix.
pub const KEY_PREFIX: &str = "pahara-decoy";

const SYSTEM_POOL: [&str; 16] = [
    "/root/.aws/credentials.bak",
    "/root/.ssh/id_rsa.old",
    "/root/.ssh/deploy_key_backup",
    "/root/backup/db-credentials.txt",
    "/root/.kube/config.bak",
    "/root/.docker/config.json.bak",
    "/root/notes/passwords.txt",
    "/root/.config/rclone/rclone.conf.bak",
    "/var/backups/.env.production",
    "/var/backups/mysql-root.cnf",
    "/opt/backup/.vault-token",
    "/srv/.env.bak",
    "/var/backups/.pgpass.old",
    "/root/.my.cnf.bak",
    "/root/.git-credentials.old",
    "/opt/.secrets/api-keys.env",
];
const HOME_POOL: [&str; 10] = [
    ".aws/credentials.old",
    ".ssh/id_ed25519.bak",
    ".config/.env.backup",
    ".git-credentials.bak",
    ".npmrc.bak",
    ".ssh/server_root_key",
    ".config/gh/hosts.yml.bak",
    ".docker/config.json.old",
    ".kube/config.old",
    ".pgpass.bak",
];

fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut b);
    }
    b
}

fn rnd(n: usize) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    random_bytes(n)
        .iter()
        .map(|b| A[*b as usize % A.len()] as char)
        .collect()
}

/// A made-up account name for the decoys: plausible, random per machine, and no account here, so
/// any login attempt with it comes from someone who read a decoy.
fn login_name() -> String {
    const PREFIX: [&str; 5] = ["deploy", "backup", "ci", "ops", "sync"];
    const A: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let taken: Vec<String> = sys::read_capped(Path::new("/etc/passwd"), 4 << 20)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split(':').next().map(String::from))
        .collect();
    loop {
        let r = random_bytes(5);
        let name = format!(
            "{}{}",
            PREFIX[r[0] as usize % PREFIX.len()],
            r[1..]
                .iter()
                .map(|b| A[*b as usize % A.len()] as char)
                .collect::<String>()
        );
        if !taken.contains(&name) {
            return name;
        }
    }
}

fn shuffle<T>(v: &mut [T]) {
    let r = random_bytes(v.len() * 4);
    for i in (1..v.len()).rev() {
        let x = u32::from_le_bytes([r[i * 4], r[i * 4 + 1], r[i * 4 + 2], r[i * 4 + 3]]) as usize;
        v.swap(i, x % (i + 1));
    }
}

/// Plausible fake content based on the file name; `login` is the decoy account name.
pub fn fake(path: &str, login: &str) -> String {
    let f = path.rsplit('/').next().unwrap_or(path);
    if f.contains("id_") || f.contains("key") {
        let mut s = "-----BEGIN OPENSSH PRIVATE KEY-----\n".to_string();
        for _ in 0..7 {
            s += &rnd(70);
            s.push('\n');
        }
        return s + "-----END OPENSSH PRIVATE KEY-----\n";
    }
    if f.contains("json") {
        return format!(
            "{{\"auths\":{{\"registry.internal:5000\":{{\"auth\":\"{}\"}}}},\"token\":\"{}\"}}\n",
            rnd(40),
            rnd(32)
        );
    }
    if f.contains("cnf") {
        return format!(
            "[client]\nuser={login}\npassword={}\nhost=db-backup.internal\n",
            rnd(20)
        );
    }
    if f.contains("pgpass") {
        return format!("db-backup.internal:5432:*:{login}:{}\n", rnd(22));
    }
    if path.contains("kube") {
        return format!(
            "apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    server: https://10.0.12.4:6443\n  name: prod\nusers:\n- name: admin\n  user:\n    token: {}\n",
            rnd(60)
        );
    }
    if f.contains("git-credentials") {
        return format!("https://deploy:ghp_{}@github.com\n", rnd(36));
    }
    if f.contains("npmrc") {
        return format!("//registry.npmjs.org/:_authToken=npm_{}\n", rnd(36));
    }
    if f.contains("vault-token") {
        return format!("hvs.{}\n", rnd(90));
    }
    if f.contains("hosts.yml") {
        return format!(
            "github.com:\n    oauth_token: gho_{}\n    user: deploy\n",
            rnd(36)
        );
    }
    format!(
        "AWS_ACCESS_KEY_ID=AKIA{}\nAWS_SECRET_ACCESS_KEY={}\nDATABASE_URL=postgres://admin:{}@db-backup.internal:5432/prod\nSTRIPE_SECRET_KEY=sk_live_{}\nDEPLOY_SSH_USER={login}\nDEPLOY_SSH_PASSWORD={}\n",
        rnd(16).to_uppercase(),
        rnd(40),
        rnd(18),
        rnd(32),
        rnd(16)
    )
}

/// Paths to use: from settings, or random.
pub fn choose(cfg: &Config) -> Vec<(String, u32)> {
    let homes: Vec<(String, u32)> = sys::login_users()
        .into_iter()
        .filter(|u| u.1 >= 1000)
        .map(|u| (u.2, u.1))
        .collect();
    let expand = |p: &str| -> Vec<(String, u32)> {
        match p.strip_prefix("~/") {
            Some(rest) => homes
                .iter()
                .map(|(h, uid)| (format!("{h}/{rest}"), *uid))
                .collect(),
            None => vec![(p.to_string(), 0)],
        }
    };
    if !cfg.decoys.files.is_empty() {
        return cfg.decoys.files.iter().flat_map(|p| expand(p)).collect();
    }
    let mut pool = SYSTEM_POOL.to_vec();
    shuffle(&mut pool);
    let mut out: Vec<(String, u32)> = pool
        .into_iter()
        .take(cfg.decoys.count as usize)
        .map(|p| (p.to_string(), 0))
        .collect();
    if cfg.decoys.in_homes {
        let mut hp = HOME_POOL.to_vec();
        shuffle(&mut hp);
        for (h, uid) in &homes {
            out.push((format!("{h}/{}", hp[0]), *uid));
        }
    }
    out
}

/// Max decoy size; anything bigger at a decoy path isn't ours.
const MAX_DECOY: u64 = 64 << 10;

fn hex_sha256(b: &[u8]) -> String {
    sys::sha256_hex(b)
}

/// Create a new file (never existing, never through a symlink) with this content, backdated `days`.
fn write_new(path: &Path, body: &[u8], days: u32) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    f.write_all(body)?;
    let t = std::time::SystemTime::now() - std::time::Duration::from_secs(u64::from(days) * 86_400);
    f.set_times(std::fs::FileTimes::new().set_accessed(t).set_modified(t))?;
    f.sync_all()
}

/// Inode and ctime at creation. Together with the hash this pins the exact file, so a wrong or
/// damaged list can't hit another file with the same content.
fn identity(m: &std::fs::Metadata) -> String {
    use std::os::unix::fs::MetadataExt;
    format!("{}:{}.{}", m.ino(), m.ctime(), m.ctime_nsec())
}

/// Delete the file if it's still the decoy we made. `expected` is "sha256@inode:ctime"; records
/// without the identity are refused. Opened no-follow and non-blocking (a FIFO can't hang this).
fn remove_if_same(path: &Path, expected: &str) -> std::io::Result<bool> {
    let Some((hash, id)) = expected.split_once('@') else {
        return Ok(false);
    };
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(false),
        Err(e) => return Err(e),
    };
    let m = f.metadata()?;
    if !m.is_file() || m.len() > MAX_DECOY || identity(&m) != id {
        return Ok(false);
    }
    let mut b = Vec::new();
    f.take(MAX_DECOY + 1).read_to_end(&mut b)?;
    if hex_sha256(&b) != hash {
        return Ok(false);
    }
    // the saved list is only trusted as far as `deletable` allows
    if crate::fsutil::deletable(path).is_err() {
        return Ok(false);
    }
    std::fs::remove_file(path)?;
    Ok(true)
}

/// True if only root can modify `dir` and every parent, so nobody can swap in a symlink.
fn root_only(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(real) = std::fs::canonicalize(dir) else {
        return false;
    };
    real.ancestors().all(|d| {
        std::fs::symlink_metadata(d)
            .is_ok_and(|m| m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)
    })
}

/// Create a decoy as root, only below root-only dirs; missing dirs are created 0700. Returns the
/// dirs it created (top first) so removal can clean them up.
fn make_system(path: &Path, body: &[u8], days: u32) -> Result<Vec<PathBuf>> {
    use std::os::unix::fs::DirBuilderExt;
    let parent = path.parent().context("a decoy needs a folder")?;
    let existing = parent
        .ancestors()
        .find(|d| d.exists())
        .context("no existing folder above")?;
    if !root_only(existing) {
        bail!(
            "{} can be changed by someone other than root",
            existing.display()
        );
    }
    let mut made: Vec<PathBuf> = parent
        .ancestors()
        .take_while(|d| !d.exists())
        .map(Path::to_path_buf)
        .collect();
    made.reverse();
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)?;
    if !root_only(parent) {
        bail!(
            "{} can be changed by someone other than root",
            parent.display()
        );
    }
    write_new(path, body, days)?;
    Ok(made)
}

/// Primary gid of a user, from /etc/passwd.
fn primary_gid(uid: u32) -> Option<u32> {
    sys::read_capped(Path::new("/etc/passwd"), 4 << 20)?
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .find(|f| f.len() >= 4 && f[2].parse() == Ok(uid))
        .and_then(|f| f[3].parse().ok())
}

/// Run `pahara decoy-file ...` as this user with root's groups dropped, so a home decoy is created
/// or removed with the user's own rights only.
fn as_user(uid: u32, args: &[&str], input: &[u8]) -> Result<std::process::ExitStatus> {
    use std::io::Write;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    if uid == 0 {
        bail!("not for root");
    }
    let gid = primary_gid(uid).context("user not in /etc/passwd")?;
    let mut child = Command::new(std::env::current_exe()?)
        .arg("decoy-file")
        .args(args)
        .uid(uid)
        .gid(gid)
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut i) = child.stdin.take() {
        let _ = i.write_all(input);
    }
    let start = std::time::Instant::now();
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok(st);
        }
        if start.elapsed() > std::time::Duration::from_secs(20) {
            let _ = child.kill();
            let _ = child.wait();
            bail!("timed out");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Hidden `decoy-file` command, run as the home's owner: create (content on stdin) or remove one
/// decoy.
pub fn decoy_file(make: bool, path: &Path, days: u32, hash: &str) -> Result<bool> {
    use std::io::Read;
    use std::os::unix::fs::DirBuilderExt;
    if make {
        let mut body = Vec::new();
        std::io::stdin().take(MAX_DECOY).read_to_end(&mut body)?;
        let parent = path.parent().context("a decoy needs a folder")?;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
        write_new(path, &body, days)?;
        Ok(true)
    } else {
        Ok(remove_if_same(path, hash)?)
    }
}

pub fn install(cfg: &Config, state: &Path) -> Result<Vec<String>> {
    remove(state)?;
    let mut made = vec![];
    let mut sums = String::new();
    let mut dirs = String::new();
    let login = login_name();
    for (path, uid) in choose(cfg) {
        let p = PathBuf::from(&path);
        let body = fake(&path, &login);
        // backdate 60..360 days
        let days = 60 + u32::from(random_bytes(1)[0]) % 300;
        // Ok(true) created, Ok(false) something already there (never overwritten)
        let res: Result<bool> = if uid == 0 {
            match make_system(&p, body.as_bytes(), days) {
                Ok(made) => {
                    for d in made {
                        dirs += &format!("{}\n", d.display());
                    }
                    Ok(true)
                }
                Err(e)
                    if e.downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::AlreadyExists) =>
                {
                    Ok(false)
                }
                Err(e) => Err(e),
            }
        } else {
            as_user(
                uid,
                &["make", "--days", &days.to_string(), &path],
                body.as_bytes(),
            )
            .and_then(|st| match st.code() {
                Some(0) => Ok(true),
                Some(3) => Ok(false),
                _ => bail!("could not be made as uid {uid}"),
            })
        };
        match res {
            Ok(true) => {
                let id = std::fs::symlink_metadata(&p)
                    .map(|m| identity(&m))
                    .unwrap_or_default();
                sums += &format!("{}@{id} {path}\n", hex_sha256(body.as_bytes()));
                made.push((path, uid));
            }
            Ok(false) => {}
            Err(e) => eprintln!("decoy skipped: {path}: {e:#}"),
        }
    }
    let map: String = format!("{LOGIN_LINE}{login}\n")
        + &made
            .iter()
            .enumerate()
            .map(|(i, (p, uid))| format!("{KEY_PREFIX}{} {uid} {p}\n", i + 1))
            .collect::<String>();
    crate::fsutil::write_atomic_group(
        &state.join("decoys"),
        map.as_bytes(),
        0o640,
        crate::fsutil::gid_of("pahara"),
    )?;
    crate::fsutil::write_atomic(&state.join("decoys.sums"), sums.as_bytes(), 0o600)?;
    crate::fsutil::write_atomic(&state.join("decoys.dirs"), dirs.as_bytes(), 0o600)?;
    let rules: String = made
        .iter()
        .enumerate()
        .map(|(i, (p, _))| format!("-w {p} -p r -k {KEY_PREFIX}{}\n", i + 1))
        .collect();
    if Path::new("/etc/audit/rules.d").is_dir() {
        crate::fsutil::write_atomic(
            Path::new(RULES),
            format!(
                "# pahara decoy files (pahara decoys install)\n{}{rules}",
                crate::homes::CONTINUE
            )
            .as_bytes(),
            0o640,
        )?;
        let _ = run("augenrules", &["--load"], secs(60));
        crate::homes::reload_base();
    }
    Ok(made.into_iter().map(|(p, _)| p).collect())
}

/// Delete decoys that are still unchanged; remove the rules and the map. Home decoys are removed as
/// their owner.
pub fn remove(state: &Path) -> Result<Vec<String>> {
    use std::os::unix::fs::MetadataExt;
    let mut gone = vec![];
    let map = read_map(&state.join("decoys"));
    // unwatch first so checking a decoy doesn't look like an intrusion
    for (key, _, path) in &map {
        let _ = run("auditctl", &["-W", path, "-p", "r", "-k", key], secs(10));
    }
    for f in [RULES, OLD_RULES] {
        if Path::new(f).exists() {
            let _ = crate::fsutil::delete(Path::new(f));
        }
    }
    let _ = run("augenrules", &["--load"], secs(60));
    crate::homes::reload_base();
    for l in sys::read_capped(&state.join("decoys.sums"), 1 << 20)
        .unwrap_or_default()
        .lines()
    {
        let Some((hash, path)) = l.split_once(' ') else {
            continue;
        };
        let p = Path::new(path);
        let Some(dir) = p.parent() else { continue };
        let owner = map
            .iter()
            .find(|(_, _, q)| q == path)
            .map(|(_, uid, _)| *uid)
            .unwrap_or(0);
        let removed = if owner == 0 && root_only(dir) {
            remove_if_same(p, hash).with_context(|| format!("removing {path}"))?
        } else {
            // home decoy or old map without owners: act as the folder's owner, never root
            let uid = if owner != 0 {
                owner
            } else {
                std::fs::symlink_metadata(dir).map(|m| m.uid()).unwrap_or(0)
            };
            uid != 0
                && as_user(uid, &["remove", "--sha256", hash, path], b"")
                    .is_ok_and(|st| st.success())
        };
        if removed {
            gone.push(path.to_string());
        } else if std::fs::symlink_metadata(p).is_ok() {
            eprintln!(
                "decoy kept: {path} is not exactly the file pahara made (changed, replaced or not on the list as made); check it and delete it yourself if it is a decoy"
            );
        }
    }
    // remove the dirs created for them, deepest first, only if empty
    for d in sys::read_capped(&state.join("decoys.dirs"), 1 << 20)
        .unwrap_or_default()
        .lines()
        .rev()
        .filter(|d| d.starts_with('/'))
    {
        if root_only(Path::new(d)) && crate::fsutil::deletable(Path::new(d)).is_ok() {
            let _ = std::fs::remove_dir(d);
        }
    }
    for f in ["decoys", "decoys.sums", "decoys.dirs"] {
        let _ = std::fs::remove_file(state.join(f));
    }
    Ok(gone)
}

/// First line of the decoy map: the decoy login name.
const LOGIN_LINE: &str = "# login name in the decoys: ";

/// The decoy login name from the map (none in maps made before it existed).
pub fn read_login(path: &Path) -> Option<String> {
    sys::read_capped(path, 1 << 20)?
        .lines()
        .find_map(|l| l.strip_prefix(LOGIN_LINE))
        .filter(|n| {
            (2..=32).contains(&n.len())
                && n.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        .map(String::from)
}

/// Decoy map: "key uid path" lines (old maps: "key path", owner root); '#' lines are not decoys.
pub fn read_map(path: &Path) -> Vec<(String, u32, String)> {
    sys::read_capped(path, 1 << 20)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let (key, rest) = l.split_once(' ')?;
            match rest.split_once(' ') {
                Some((uid, p)) if uid.chars().all(|c| c.is_ascii_digit()) && p.starts_with('/') => {
                    Some((key.to_string(), uid.parse().ok()?, p.to_string()))
                }
                _ => Some((key.to_string(), 0, rest.to_string())),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fakes_look_like_their_names() {
        let fake = |p: &str| super::fake(p, "deployk3x9");
        assert!(fake("/root/.ssh/id_rsa.old").starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(fake("/var/backups/mysql-root.cnf").contains("[client]"));
        assert!(fake("/var/backups/.env.production").contains("AWS_ACCESS_KEY_ID=AKIA"));
        assert_ne!(fake("/x/.env"), fake("/x/.env"), "random each time");
        // the decoy login name is planted where a login would be
        for p in [
            "/var/backups/mysql-root.cnf",
            "/var/backups/.pgpass.old",
            "/srv/.env.bak",
            "/root/notes/passwords.txt",
        ] {
            assert!(fake(p).contains("deployk3x9"), "{p}");
        }
    }

    #[test]
    fn the_login_name_is_random_and_kept_out_of_the_map() {
        let a = login_name();
        assert_ne!(a, login_name());
        assert!(
            a.len() >= 6
                && a.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        );
        let f = std::env::temp_dir().join(format!("pahara-decoymap-{}", std::process::id()));
        std::fs::write(
            &f,
            format!("{LOGIN_LINE}{a}\n{KEY_PREFIX}1 0 /srv/.env.bak\n"),
        )
        .unwrap();
        assert_eq!(read_login(&f).as_deref(), Some(a.as_str()));
        assert_eq!(read_map(&f).len(), 1);
        // a map from before the name existed, or a bad name
        std::fs::write(&f, format!("{KEY_PREFIX}1 0 /srv/.env.bak\n")).unwrap();
        assert_eq!(read_login(&f), None);
        std::fs::write(&f, format!("{LOGIN_LINE}Root x\n")).unwrap();
        assert_eq!(read_login(&f), None);
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn choices_differ_between_machines() {
        let cfg = Config::default();
        let a: Vec<_> = (0..8).map(|_| choose(&cfg)).collect();
        assert!(a.iter().all(|c| c.len() == 4));
        assert!(a.windows(2).any(|w| w[0] != w[1]), "random picks");
    }
}
