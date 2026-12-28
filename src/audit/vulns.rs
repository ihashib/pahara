//! Vulnerabilities that have a fix: OS updates, Ubuntu Pro, pending kernel reboot, CPU flaws,
//! programs on outdated libraries, and container images / app libraries via trivy. New ones are
//! warnings; the rest are listed as still open.

use std::collections::BTreeSet;

use super::{Ctx, Mode, Report};
use crate::sys::{self, has, run, run_env, secs};

pub(super) fn check(ctx: &Ctx, r: &mut Report) {
    let start = r.vulns.len();
    os_packages(r);
    kernel_and_cpu(r);
    old_libraries(r);
    trivy(ctx, r);

    // new since the last run?
    let last_path = ctx.state.join("vulns.last");
    let last = sys::read_capped(&last_path, 16 << 20).map(|t| sys::lines(&t));
    let now: Vec<(String, String)> = r.vulns[start..].to_vec();
    match &last {
        Some(known) => {
            let new: Vec<&(String, String)> =
                now.iter().filter(|(id, _)| !known.contains(id)).collect();
            for (_, t) in new.iter().take(40) {
                r.warn(format!("NEW vulnerability: {t}"));
            }
            if new.len() > 40 {
                r.warn(format!(
                    "... and {} more new vulnerabilities",
                    new.len() - 40
                ));
            }
        }
        None if !now.is_empty() => r.warn(format!(
            "{} open vulnerabilities found (first scan); list below",
            now.len()
        )),
        None => {}
    }
    let all: String = now.iter().map(|(_, t)| format!("{t}\n")).collect();
    let _ = crate::fsutil::write_atomic(&ctx.state.join("vulns.txt"), all.as_bytes(), 0o600);
    if ctx.mode == Mode::Run {
        let ids: BTreeSet<&str> = now.iter().map(|(id, _)| id.as_str()).collect();
        let text: String = ids.iter().map(|i| format!("{i}\n")).collect();
        let _ = crate::fsutil::write_atomic(&last_path, text.as_bytes(), 0o600);
    }
}

fn os_packages(r: &mut Report) {
    if has("apt-get") {
        if !run("apt-get", &["update", "-qq"], secs(600)).ok {
            r.info("apt-get update failed; package results may be old");
        }
        let sim = run(
            "apt-get",
            &["-s", "-o", "Debug::NoLocking=1", "dist-upgrade"],
            secs(600),
        );
        let mut any = false;
        for l in sim
            .stdout
            .lines()
            .filter(|l| l.starts_with("Inst ") && l.contains("-security"))
        {
            let w: Vec<&str> = l.split_whitespace().collect();
            let pkg = w.get(1).copied().unwrap_or("?");
            let (old, new) = if w.get(2).is_some_and(|x| x.starts_with('[')) {
                (
                    w[2].trim_matches(['[', ']']),
                    w.get(3).map(|x| x.trim_start_matches('(')).unwrap_or("?"),
                )
            } else {
                (
                    "(new)",
                    w.get(2).map(|x| x.trim_start_matches('(')).unwrap_or("?"),
                )
            };
            r.vuln(
                format!("pkg:{pkg}:{new}"),
                format!("security update for {pkg}: {old} -> {new}"),
            );
            any = true;
        }
        if any {
            r.fix("OS packages: sudo apt update && sudo apt upgrade   (unattended-upgrades also installs them within a day)");
        }
        if has("pro") {
            let s = run("pro", &["security-status", "--format", "json"], secs(120)).stdout;
            let v: serde_json::Value = serde_json::from_str(&s).unwrap_or_default();
            let n = v["summary"]["num_esm_apps_updates"].as_u64().unwrap_or(0)
                + v["summary"]["num_esm_infra_updates"].as_u64().unwrap_or(0);
            if n > 0 {
                r.vuln(
                    "esm",
                    format!(
                        "{n} security fixes are waiting that need Ubuntu Pro (pro security-status)"
                    ),
                );
                r.fix("Ubuntu Pro is free for 5 machines: sudo pro attach <token from ubuntu.com/pro>, then sudo apt upgrade");
            }
        }
    } else if has("dnf") {
        let s = run(
            "dnf",
            &["-q", "updateinfo", "list", "--security"],
            secs(600),
        )
        .stdout;
        let mut any = false;
        for l in s.lines() {
            let w: Vec<&str> = l.split_whitespace().collect();
            if w.len() >= 3 {
                r.vuln(
                    format!("adv:{}:{}", w[0], w[2]),
                    format!("{} {}: {}", w[1], w[0], w[2]),
                );
                any = true;
            }
        }
        if any {
            r.fix("OS packages: sudo dnf upgrade --security");
        }
    } else if has("arch-audit") {
        let s = run("arch-audit", &["-u"], secs(300)).stdout;
        for l in s.lines().filter(|l| !l.trim().is_empty()) {
            r.vuln(
                format!("arch:{}", l.split_whitespace().next().unwrap_or(l)),
                l.to_string(),
            );
        }
        if !s.trim().is_empty() {
            r.fix("OS packages: sudo pacman -Syu");
        }
    }
}

/// Compare versions by numeric parts: "6.8.0-155-generic" > "6.8.0-151-generic".
pub(super) fn version_key(v: &str) -> Vec<u64> {
    v.split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .map(|p| p.parse().unwrap_or(0))
        .collect()
}

pub(super) fn newest_kernel() -> Option<String> {
    let rd = std::fs::read_dir("/boot").ok()?;
    rd.flatten()
        .filter_map(|e| {
            e.file_name()
                .to_string_lossy()
                .strip_prefix("vmlinuz-")
                .map(String::from)
        })
        .max_by_key(|v| version_key(v))
}

pub(super) fn running_kernel() -> String {
    sys::read("/proc/sys/kernel/osrelease")
        .unwrap_or_default()
        .trim()
        .to_string()
}

fn kernel_and_cpu(r: &mut Report) {
    let running = running_kernel();
    if let Some(newest) = newest_kernel()
        && newest != running
        && version_key(&newest) > version_key(&running)
    {
        r.vuln(format!("kernel:{newest}"), format!("the running kernel is {running}; {newest} is installed, its fixes only apply after a reboot"));
        r.fix("Kernel: sudo reboot   (a quiet hour; services with restart policies come back)");
    }
    if let Ok(rd) = std::fs::read_dir("/sys/devices/system/cpu/vulnerabilities") {
        let mut names: Vec<_> = rd.flatten().collect();
        names.sort_by_key(|e| e.file_name());
        for e in names {
            let state = sys::read_capped(&e.path(), 4096).unwrap_or_default();
            if state.starts_with("Vulnerable") {
                let n = e.file_name().to_string_lossy().into_owned();
                r.vuln(
                    format!("cpu:{n}"),
                    format!("CPU flaw {n}: {}", state.trim()),
                );
                r.fix("CPU flaws: keep the kernel and the intel-microcode/amd64-microcode packages updated, then reboot (on a VPS the host must fix some)");
            }
        }
    }
}

/// Programs still running a library that was replaced on disk. One entry for all of them: they share
/// one cause (an update) and one fix, and after a libc update that is every program there is.
fn old_libraries(r: &mut Report) {
    let mut names = BTreeSet::new();
    if has("needrestart") {
        let o = run("needrestart", &["-b", "-r", "l"], secs(300));
        names.extend(
            o.stdout
                .lines()
                .filter_map(|l| l.strip_prefix("NEEDRESTART-SVC: "))
                .map(|s| super::line_safe(s.trim())),
        );
    } else if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().parse::<u32>().is_err() {
                continue;
            }
            let maps = sys::read_capped(&e.path().join("maps"), 8 << 20).unwrap_or_default();
            if maps
                .lines()
                .any(|l| l.contains(".so") && l.ends_with("(deleted)"))
            {
                let comm = sys::read_capped(&e.path().join("comm"), 64).unwrap_or_default();
                names.insert(super::line_safe(comm.trim()));
            }
        }
    }
    if let Some((text, fix)) = old_library_lines(&names) {
        r.vuln("restart:old-libraries", text);
        r.fix(fix);
    }
}

/// The finding and its fix: names while they are few, a restart of the machine when they are not.
fn old_library_lines(names: &BTreeSet<String>) -> Option<(String, String)> {
    if names.is_empty() {
        return None;
    }
    if names.len() > 10 {
        return Some((
            format!(
                "{} programs still run old library code from before an update: restart the machine",
                names.len()
            ),
            "Programs on old libraries: sudo reboot   (a quiet hour; services with restart policies come back)".into(),
        ));
    }
    let list = |sep: &str, services: bool| {
        names
            .iter()
            .filter(|n| !services || n.ends_with(".service"))
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(sep)
    };
    let services = list(" ", true);
    Some((
        format!(
            "still running old library code from before an update: {}",
            list(", ", false)
        ),
        if services.is_empty() {
            "Programs on old libraries: restart them (or reboot)".into()
        } else {
            format!("Programs on old libraries: sudo systemctl restart {services}   (or reboot)")
        },
    ))
}

fn trivy(ctx: &Ctx, r: &mut Report) {
    if !has("trivy") {
        r.info("container images and app libraries not scanned: install trivy");
        return;
    }
    let env = [("TRIVY_CACHE_DIR", "/var/cache/trivy")];
    if !run_env(
        "trivy",
        &["image", "--download-db-only", "-q"],
        &env,
        secs(900),
    )
    .ok
    {
        r.info("trivy could not download its vulnerability database; images and app libraries not scanned");
        return;
    }
    let common = [
        "--skip-db-update",
        "--scanners",
        "vuln",
        "--severity",
        "HIGH,CRITICAL",
        "--ignore-unfixed",
        "-q",
        "-f",
        "json",
    ];
    if has("docker") {
        let ps = run("docker", &["ps", "--format", "{{.Image}}"], secs(30)).stdout;
        let images: BTreeSet<&str> = ps
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let mut any = false;
        for img in images {
            let mut args = vec!["image"];
            args.extend(common);
            args.push(img);
            for (id, pkg, have, fixed, sev, _) in
                trivy_findings(&run_env("trivy", &args, &env, secs(1200)).stdout)
            {
                r.vuln(
                    format!("img:{img}:{id}:{pkg}"),
                    format!("{sev} {id} in image {img}: {pkg} {have} -> {fixed}"),
                );
                any = true;
            }
        }
        if any {
            r.fix("Container images: pull a newer tag (docker compose pull && docker compose up -d) or rebuild your own images with the fixed library versions");
        }
    }
    let mut any = false;
    for path in &ctx.cfg.scan.vuln_paths {
        if !std::path::Path::new(path).is_dir() {
            continue;
        }
        let mut args = vec!["fs"];
        args.extend(common);
        args.extend(["--skip-dirs", "**/node_modules", path.as_str()]);
        for (id, pkg, have, fixed, sev, target) in
            trivy_findings(&run_env("trivy", &args, &env, secs(1200)).stdout)
        {
            r.vuln(
                format!("app:{path}/{target}:{id}:{pkg}"),
                format!("{sev} {id} in {path}/{target}: {pkg} {have} -> {fixed}"),
            );
            any = true;
        }
    }
    if any {
        r.fix("App libraries: raise each listed library to its fixed version in that project (npm/pnpm update <lib>, or the version in pom.xml / build.gradle), then rebuild and redeploy");
    }
}

/// (id, package, installed, fixed, severity, target) from trivy JSON.
pub(super) fn trivy_findings(json: &str) -> Vec<(String, String, String, String, String, String)> {
    let v: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    let mut out = BTreeSet::new();
    for res in v["Results"].as_array().into_iter().flatten() {
        let target = res["Target"].as_str().unwrap_or("").to_string();
        for x in res["Vulnerabilities"].as_array().into_iter().flatten() {
            let g = |k: &str| x[k].as_str().unwrap_or("?").to_string();
            out.insert((
                g("VulnerabilityID"),
                g("PkgName"),
                g("InstalledVersion"),
                g("FixedVersion"),
                g("Severity"),
                target.clone(),
            ));
        }
    }
    out.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_libraries_are_one_finding() {
        let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        assert!(old_library_lines(&names(&[])).is_none());
        let (text, fix) = old_library_lines(&names(&["ssh.service", "cron.service"])).unwrap();
        assert!(text.ends_with(": cron.service, ssh.service"), "{text}");
        assert!(
            fix.contains("sudo systemctl restart cron.service ssh.service "),
            "{fix}"
        );
        let (text, fix) = old_library_lines(&names(&["Xorg", "sddm"])).unwrap();
        assert!(text.ends_with(": Xorg, sddm"), "{text}");
        assert!(fix.contains("restart them (or reboot)"), "{fix}");
        // a libc update: every program there is
        let many: BTreeSet<String> = (0..107).map(|i| format!("p{i}")).collect();
        let (text, fix) = old_library_lines(&many).unwrap();
        assert!(text.starts_with("107 programs") && text.ends_with("restart the machine"));
        assert!(fix.contains("sudo reboot"), "{fix}");
    }

    #[test]
    fn kernel_versions_compare_numerically() {
        assert!(version_key("6.8.0-155-generic") > version_key("6.8.0-151-generic"));
        assert!(version_key("6.10.1") > version_key("6.9.12"));
    }

    #[test]
    fn trivy_json_is_read() {
        let j = r#"{"Results":[{"Target":"app/package-lock.json","Vulnerabilities":[
            {"VulnerabilityID":"CVE-2026-1","PkgName":"lodash","InstalledVersion":"4.17.20","FixedVersion":"4.17.21","Severity":"HIGH"}]}]}"#;
        let f = trivy_findings(j);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].0, "CVE-2026-1");
        assert_eq!(f[0].5, "app/package-lock.json");
        assert!(trivy_findings("not json").is_empty());
    }
}
