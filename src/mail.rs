//! SMTP, always encrypted: `smtps://` (implicit TLS) or `smtp://` with required STARTTLS. Subjects
//! are stripped of control characters since they can contain log text.

use std::time::Duration;

use anyhow::{Context, Result};
use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Message, SmtpTransport, Transport};

use crate::config::{Mail, Secrets, host_port};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    /// true: smtps; false: smtp + STARTTLS
    pub implicit_tls: bool,
}

impl Endpoint {
    pub fn parse(url: &str) -> Result<Self, String> {
        let (implicit_tls, rest, default_port) = if let Some(r) = url.strip_prefix("smtps://") {
            (true, r, 465)
        } else if let Some(r) = url.strip_prefix("smtp://") {
            (false, r, 587)
        } else {
            return Err(format!("'{url}' must start with smtps:// or smtp://"));
        };
        let rest = rest.trim_end_matches('/');
        let (host, port) = match host_port(rest) {
            Some((h, p)) => (h.to_string(), p),
            None if !rest.is_empty() && !rest.contains([':', '/', ' ']) => {
                (rest.to_string(), default_port)
            }
            None => return Err(format!("'{url}' has no usable host and port")),
        };
        Ok(Self {
            host,
            port,
            implicit_tls,
        })
    }
}

/// Single line, no control characters, max 200 chars.
pub fn clean_subject(s: &str) -> String {
    let one: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let one = one.split_whitespace().collect::<Vec<_>>().join(" ");
    match one.char_indices().nth(200) {
        Some((i, _)) => format!("{}…", &one[..i]),
        None => one,
    }
}

/// SMTP transport with the configured login.
fn transport(
    mail: &Mail,
    secrets: &Secrets,
    timeout: Duration,
) -> Result<(SmtpTransport, Endpoint)> {
    let ep = Endpoint::parse(&mail.smtp_url).map_err(anyhow::Error::msg)?;
    let builder = if ep.implicit_tls {
        SmtpTransport::relay(&ep.host)
    } else {
        SmtpTransport::starttls_relay(&ep.host)
    }
    .with_context(|| format!("SMTP server {}", ep.host))?;
    let transport = builder
        .port(ep.port)
        .hello_name(lettre::transport::smtp::extension::ClientId::Domain(
            crate::sys::hostname(),
        ))
        .credentials(Credentials::new(
            mail.username.clone(),
            secrets.smtp_password.clone(),
        ))
        .timeout(Some(timeout))
        .build();
    Ok((transport, ep))
}

/// Result of a login check.
#[derive(Debug, PartialEq)]
pub enum Login {
    Ok,
    /// Server refused (bad login, app password required). Sending won't work.
    Refused(String),
    /// No answer (network, DNS, firewall, timeout). Login not checked.
    Unreachable(String),
}

/// Log in without sending, so a bad password shows up at setup rather than as a missing alert
/// later.
pub fn check_login(mail: &Mail, secrets: &Secrets) -> Login {
    if secrets.smtp_password.is_empty() {
        return Login::Refused("no SMTP password is set".into());
    }
    let (t, ep) = match transport(mail, secrets, Duration::from_secs(20)) {
        Ok(x) => x,
        Err(e) => return Login::Unreachable(format!("{e:#}")),
    };
    match t.test_connection() {
        Ok(true) => Login::Ok,
        Ok(false) => Login::Unreachable(format!("{}:{} closed the connection", ep.host, ep.port)),
        Err(e) if e.is_permanent() => {
            Login::Refused(login_hint(&e.to_string(), &ep.host, &mail.username))
        }
        Err(e) => Login::Unreachable(format!("{}:{}: {e}", ep.host, ep.port)),
    }
}

/// The server's refusal plus a hint on how to fix it.
pub fn login_hint(err: &str, host: &str, user: &str) -> String {
    let auth = [
        "535",
        "534",
        "530",
        "Username and Password not accepted",
        "Application-specific password",
        "authentication",
    ]
    .iter()
    .any(|w| err.to_ascii_lowercase().contains(&w.to_ascii_lowercase()));
    if !auth {
        return err.to_string();
    }
    let what = if host.ends_with("gmail.com") || host.ends_with("googlemail.com") {
        // Google's enhanced status codes need different fixes; a correct password can still be
        // refused
        if err.contains("5.7.14") || err.to_ascii_lowercase().contains("web browser") {
            "Google wants to confirm this sign-in (the password itself may be right): sign in to that Gmail account \
             in a browser, open the security alert (\"Sign-in attempt was blocked\" / \"Was it you?\", also at \
             https://myaccount.google.com/notifications) and confirm it was you, then try again in a few minutes"
                .to_string()
        } else if err.contains("5.7.9") || err.contains("Application-specific password") {
            "Gmail needs an app password here, not the account password: turn on 2-Step Verification, make one at \
             https://myaccount.google.com/apppasswords and give its 16 letters (spaces don't matter)"
                .to_string()
        } else {
            "Gmail did not accept this login and app password: check the login is the full Gmail address the app \
             password was made in, and the 16 letters (an app password stops working if it is deleted or the \
             account password changes; make a new one at https://myaccount.google.com/apppasswords). If Gmail \
             emailed you about a blocked sign-in, confirm it was you"
                .to_string()
        }
    } else if host.contains("office365") || host.contains("outlook") {
        "Microsoft 365 needs SMTP AUTH allowed for this mailbox, and an app password if the account has MFA".to_string()
    } else {
        "check the login name and password, and whether the provider wants an app password"
            .to_string()
    };
    format!(
        "the server refused the login for '{user}' ({}). {what}",
        err.trim()
    )
}

pub fn send(mail: &Mail, secrets: &Secrets, subject: &str, body: &str) -> Result<()> {
    let (transport, ep) = transport(mail, secrets, Duration::from_secs(60))?;
    let from = if mail.from.is_empty() {
        &mail.username
    } else {
        &mail.from
    };
    let from: Mailbox = from
        .parse()
        .with_context(|| format!("sender address '{from}'"))?;
    let mut msg = Message::builder()
        .from(from)
        .subject(clean_subject(subject))
        .header(ContentType::TEXT_PLAIN);
    for to in &mail.to {
        msg = msg.to(to
            .parse::<Mailbox>()
            .with_context(|| format!("recipient '{to}'"))?);
    }
    let msg = msg.body(body.to_string()).context("building the message")?;
    transport.send(&msg).map_err(|e| {
        let why = if e.is_permanent() {
            login_hint(&e.to_string(), &ep.host, &mail.username)
        } else {
            e.to_string()
        };
        anyhow::anyhow!("sending through {}:{}: {why}", ep.host, ep.port)
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_login_says_what_to_do() {
        let g = login_hint(
            "permanent error (535): 5.7.8 Username and Password not accepted",
            "smtp.gmail.com",
            "me@gmail.com",
        );
        assert!(
            g.contains("app password") && g.contains("apppasswords") && g.contains("me@gmail.com"),
            "{g}"
        );
        // Google wants to confirm a sign-in from a new location: not a wrong password
        let v = login_hint(
            "permanent error (534): 5.7.14 Please log in with your web browser and then try again",
            "smtp.gmail.com",
            "me@gmail.com",
        );
        assert!(
            v.contains("confirm this sign-in") && v.contains("may be right"),
            "{v}"
        );
        let a = login_hint(
            "permanent error (534): 5.7.9 Application-specific password required",
            "smtp.gmail.com",
            "me@gmail.com",
        );
        assert!(a.contains("needs an app password"), "{a}");
        let o = login_hint(
            "permanent error (535): 5.7.139 Authentication unsuccessful",
            "smtp.office365.com",
            "a@b.c",
        );
        assert!(o.contains("SMTP AUTH"), "{o}");
        // not login related: passed through
        assert_eq!(
            login_hint(
                "permanent error (550): mailbox unavailable",
                "smtp.example.com",
                "a"
            ),
            "permanent error (550): mailbox unavailable"
        );
    }

    #[test]
    fn a_login_with_no_password_or_no_server_is_reported() {
        let m = Mail {
            smtp_url: "smtps://smtp.invalid:465".into(),
            username: "a@b.c".into(),
            ..Default::default()
        };
        assert!(
            matches!(check_login(&m, &Secrets::default()), Login::Refused(w) if w.contains("no SMTP password"))
        );
        let s = Secrets {
            smtp_password: "x".into(),
            ..Default::default()
        };
        assert!(
            matches!(check_login(&m, &s), Login::Unreachable(_)),
            "no answer is not a refusal"
        );
    }

    #[test]
    fn endpoints() {
        assert_eq!(
            Endpoint::parse("smtps://smtp.gmail.com:465").unwrap(),
            Endpoint {
                host: "smtp.gmail.com".into(),
                port: 465,
                implicit_tls: true
            }
        );
        assert_eq!(
            Endpoint::parse("smtp://smtp.office365.com").unwrap(),
            Endpoint {
                host: "smtp.office365.com".into(),
                port: 587,
                implicit_tls: false
            }
        );
        assert!(Endpoint::parse("http://x:25").is_err());
        assert!(Endpoint::parse("smtps://").is_err());
        assert!(Endpoint::parse("smtps://host:99999").is_err());
    }

    #[test]
    fn subjects_cannot_inject_headers() {
        assert_eq!(
            clean_subject("login\r\nBcc: evil@example.com"),
            "login Bcc: evil@example.com"
        );
        assert_eq!(clean_subject("a\tb\u{7}c"), "a b c");
        let long = "x".repeat(500);
        assert_eq!(clean_subject(&long).chars().count(), 201);
        assert_eq!(clean_subject(&"é".repeat(300)).chars().count(), 201);
    }
}
