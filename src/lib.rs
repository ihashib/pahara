//! pahara: security monitor for a single Linux machine. main.rs is a thin CLI over these modules.

pub mod audit;
pub mod config;
pub mod decoys;
pub mod fortify;
pub mod fsutil;
pub mod guard;
pub mod homes;
pub mod ipc;
pub mod lockdown;
pub mod mail;
pub mod migrate;
pub mod owners;
pub mod respond;
pub mod sandbox;
pub mod setup;
pub mod status;
pub mod sys;
pub mod tls;
pub mod watch;

/// OnCalendar for the configured schedule, with time zone.
pub fn on_calendar(c: &config::Config) -> String {
    let s = &c.schedule;
    let day = match s.every {
        config::Every::Daily => "*-*-*".to_string(),
        config::Every::Weekly => {
            let names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
            format!(
                "{} *-*-*",
                names[config::weekday(&s.day).unwrap_or(0) as usize]
            )
        }
        config::Every::Monthly => format!("*-*-{:02}", s.day.parse::<u8>().unwrap_or(1)),
    };
    let tz = if s.timezone.is_empty() {
        String::new()
    } else {
        format!(" {}", s.timezone)
    };
    format!("{day} {:02}:00:00{tz}", s.hour)
}

/// Drop-in replacing the default pahara-audit.timer schedule.
pub fn schedule_dropin(c: &config::Config) -> String {
    format!(
        "# Written by pahara setup from {}\n[Timer]\nOnCalendar=\nOnCalendar={}\n",
        config::CONFIG_PATH,
        on_calendar(c)
    )
}
