//! `pahara owners`: the people who work on this machine, known by SSH key and Tailscale login.

use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::config::{Config, Owner};
use crate::sys::{self, secs};

/// (fingerprint, comment) of the keys in a user's authorized_keys.
pub fn keys_of(user: &str) -> Result<Vec<(String, String)>> {
    let (_, uid, home, _) = sys::login_users()
        .into_iter()
        .find(|u| u.0 == user)
        .with_context(|| format!("no login account '{user}'"))?;
    let mut keys = vec![];
    for f in [".ssh/authorized_keys", ".ssh/authorized_keys2"] {
        let Some(text) = sys::read_in_home(Path::new(&home), f, uid, 1 << 20) else {
            continue;
        };
        for l in sys::run_input("ssh-keygen", &["-lf", "-"], &text, secs(10))
            .stdout
            .lines()
        {
            let w: Vec<&str> = l.split_whitespace().collect();
            if w.len() >= 2 && w[1].starts_with("SHA256:") {
                let comment = w[2..w.len().saturating_sub(1).max(2)].join(" ");
                keys.push((w[1].to_string(), comment));
            }
        }
    }
    Ok(keys)
}

pub fn list(cfg: &Config) -> String {
    if cfg.owners.is_empty() {
        return "No owners set: logins are learned as they come. Add one: sudo pahara owners add USER\n"
            .into();
    }
    let mut o = String::new();
    for w in &cfg.owners {
        o += &format!("{}\n", w.user);
        for k in &w.keys {
            o += &format!("  key        {k}\n");
        }
        if w.keys.is_empty() {
            o += "  key        none (local logins only)\n";
        }
        if !w.tailscale.is_empty() {
            o += &format!("  tailscale  {}\n", w.tailscale);
        }
    }
    o
}

/// Add an owner, or add keys and a Tailscale login to one. No keys given: the account's current
/// authorized_keys. Returns what was found, to show.
pub fn add(cfg: &mut Config, user: &str, keys: &[String], tailscale: &str) -> Result<Vec<String>> {
    if !keys.is_empty() {
        add_exact(cfg, user, keys, tailscale)?;
        return Ok(vec![]);
    }
    let found = keys_of(user)?;
    let mut said: Vec<String> = found.iter().map(|(k, c)| format!("key {k} {c}")).collect();
    if found.is_empty() {
        said.push(format!(
            "{user} has no SSH keys: only local logins count as theirs"
        ));
    }
    let keys: Vec<String> = found.into_iter().map(|k| k.0).collect();
    add_exact(cfg, user, &keys, tailscale)?;
    Ok(said)
}

/// Add an owner with exactly these keys (none: local logins only), merging with an existing entry.
pub fn add_exact(cfg: &mut Config, user: &str, keys: &[String], tailscale: &str) -> Result<()> {
    // work on a copy: nothing changes unless the result is valid
    let mut next = cfg.clone();
    let i = match next.owners.iter().position(|o| o.user == user) {
        Some(i) => i,
        None => {
            next.owners.push(Owner {
                user: user.into(),
                ..Default::default()
            });
            next.owners.len() - 1
        }
    };
    let o = &mut next.owners[i];
    for k in keys {
        if !o.keys.contains(k) {
            o.keys.push(k.clone());
        }
    }
    if !tailscale.is_empty() {
        o.tailscale = tailscale.into();
    }
    if let Some(p) = next.problems().into_iter().find(|p| p.starts_with("owner")) {
        bail!("{p}");
    }
    *cfg = next;
    Ok(())
}

/// Remove an owner, or only the given keys from one.
pub fn remove(cfg: &mut Config, user: &str, keys: &[String]) -> Result<()> {
    let Some(o) = cfg.owners.iter_mut().find(|o| o.user == user) else {
        bail!("{user} is not an owner");
    };
    if keys.is_empty() {
        cfg.owners.retain(|o| o.user != user);
        return Ok(());
    }
    for k in keys {
        let n = o.keys.len();
        o.keys.retain(|x| x != k);
        if o.keys.len() == n {
            bail!("{k} is not one of {user}'s keys");
        }
    }
    Ok(())
}

/// Write the settings and restart the analyzer so it uses them.
pub fn save(path: &Path, cfg: &Config) -> Result<()> {
    crate::fsutil::write_atomic_group(
        path,
        format!(
            "# pahara settings (pahara setup). Check: sudo pahara check-config\n\n{}",
            cfg.to_toml()
        )
        .as_bytes(),
        0o640,
        crate::fsutil::gid_of("pahara"),
    )?;
    // our own restart: no "pahara was stopped" alert
    crate::guard::approve()?;
    sys::run(
        "systemctl",
        &["try-restart", "pahara-analyzer.service"],
        secs(60),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_merges_and_remove_drops() {
        let k1 = format!("SHA256:{}", "a".repeat(43));
        let k2 = format!("SHA256:{}", "b".repeat(43));
        let mut c = Config::default();
        add(&mut c, "hash", std::slice::from_ref(&k1), "").unwrap();
        add(
            &mut c,
            "hash",
            &[k1.clone(), k2.clone()],
            "hash@example.com",
        )
        .unwrap();
        assert_eq!(c.owners.len(), 1);
        assert_eq!(c.owners[0].keys, vec![k1, k2.clone()]);
        assert!(list(&c).contains("tailscale  hash@example.com"));
        assert!(add(&mut c, "ann", &["SHA256:short".into()], "").is_err());
        remove(&mut c, "hash", std::slice::from_ref(&k2)).unwrap();
        assert_eq!(c.owners[0].keys.len(), 1);
        assert!(remove(&mut c, "hash", std::slice::from_ref(&k2)).is_err());
        remove(&mut c, "hash", &[]).unwrap();
        assert!(remove(&mut c, "hash", &[]).is_err());
        // round trip as [[owner]]
        add(&mut c, "ann", &[format!("SHA256:{}", "c".repeat(43))], "").unwrap();
        let t = c.to_toml();
        assert!(t.contains("[[owner]]"), "{t}");
        assert_eq!(Config::parse(&t).unwrap().owners, c.owners);
    }
}
