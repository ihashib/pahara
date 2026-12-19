//! End-to-end: run the real binary against files in a temporary folder.

use std::path::PathBuf;
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pahara"))
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pahara-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

const SHELL_CONF: &str = r#"SMTP_URL="smtps://smtp.gmail.com:465"
SMTP_USER='me@example.com'
SMTP_PASS='s3cret'
MAIL_TO="me@example.com"
AUDIT_HOUR=01
AUDIT_TZ="Asia/Dhaka"
ISOLATE_ALLOW_SSH_FROM="203.0.113.5"
APP_USER=hash
"#;

#[test]
fn migrate_writes_both_files_with_safe_modes_then_check_config_passes() {
    use std::os::unix::fs::PermissionsExt;
    let d = tmp("migrate");
    std::fs::write(d.join("server-audit.conf"), SHELL_CONF).unwrap();
    let out = bin()
        .args(["migrate", "--from"])
        .arg(d.join("server-audit.conf"))
        .arg("--to")
        .arg(d.join("etc"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("APP_USER: not used"), "{stdout}");
    let mode = |f: &str| {
        std::fs::metadata(d.join("etc").join(f))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode("config.toml"), 0o640);
    assert_eq!(mode("secrets.toml"), 0o600);
    assert!(
        !std::fs::read_to_string(d.join("etc/config.toml"))
            .unwrap()
            .contains("s3cret"),
        "password must not land in config.toml"
    );

    let out = bin()
        .arg("--config")
        .arg(d.join("etc/config.toml"))
        .arg("--secrets")
        .arg(d.join("etc/secrets.toml"))
        .arg("check-config")
        .output()
        .unwrap();
    // the settings must be clean; what this machine lacks (nftables, Tailscale on a CI runner) may be listed
    let stdout = String::from_utf8_lossy(&out.stdout);
    let settings_problems: Vec<&str> = stdout
        .lines()
        .filter(|l| l.trim_start().starts_with("- "))
        .filter(|l| {
            !l.contains("is not installed")
                && !l.contains("no way back in")
                && !l.contains("older shell tool")
        })
        .collect();
    assert!(
        out.status.success() || settings_problems.is_empty(),
        "{stdout}"
    );

    // A second run must not overwrite without --force.
    let out = bin()
        .args(["migrate", "--from"])
        .arg(d.join("server-audit.conf"))
        .arg("--to")
        .arg(d.join("etc"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn dry_run_hides_the_password_and_writes_nothing() {
    let d = tmp("dry");
    std::fs::write(d.join("c.conf"), SHELL_CONF).unwrap();
    let out = bin()
        .args(["migrate", "--dry-run", "--from"])
        .arg(d.join("c.conf"))
        .arg("--to")
        .arg(d.join("etc"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("********") && !stdout.contains("s3cret"),
        "{stdout}"
    );
    assert!(!d.join("etc").exists());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn check_config_names_each_problem_and_refuses_open_secrets() {
    use std::os::unix::fs::PermissionsExt;
    let d = tmp("bad");
    std::fs::write(
        d.join("config.toml"),
        "[schedule]\nhour = 30\ntimezone = \"Nowhere/Land\"\n",
    )
    .unwrap();
    std::fs::write(d.join("secrets.toml"), "smtp_password = \"x\"\n").unwrap();
    std::fs::set_permissions(
        d.join("secrets.toml"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let out = bin()
        .arg("--config")
        .arg(d.join("config.toml"))
        .arg("--secrets")
        .arg(d.join("secrets.toml"))
        .arg("check-config")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    for want in ["schedule.hour", "schedule.timezone", "mail.to", "mode 644"] {
        assert!(stdout.contains(want), "missing {want}:\n{stdout}");
    }
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_typo_in_a_setting_is_an_error_not_silence() {
    let d = tmp("typo");
    std::fs::write(d.join("config.toml"), "[autoban]\nenabeld = false\n").unwrap();
    let out = bin()
        .arg("--config")
        .arg(d.join("config.toml"))
        .arg("check-config")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("enabeld"));
    std::fs::remove_dir_all(&d).unwrap();
}
