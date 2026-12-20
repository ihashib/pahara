//! `pahara alerts`: the events log as a short list (one entry per alert, repeats folded), or one
//! alert in full.

use super::explain::{explain, marker, wrap};

/// One ALERT line of events.log.
struct Entry {
    date: String,
    time: String,
    zone: String,
    cat: String,
    text: String,
    id: String,
}

fn parse(line: &str) -> Option<Entry> {
    // "2026-12-18 11:45:41+06:00  ALERT     cat: text [id 451d2a58]"
    let mut w = line.splitn(3, ' ');
    let date = w.next()?.to_string();
    let stamp = w.next()?;
    let rest = w.next()?.trim_start();
    let rest = rest.strip_prefix("ALERT")?.trim_start();
    // HH:MM:SS then the offset; split on a char boundary so a corrupt line can't panic
    let cut = stamp.char_indices().nth(8).map_or(stamp.len(), |(i, _)| i);
    let (time, zone) = stamp.split_at(cut);
    let (body, id) = match rest.rsplit_once(" [id ") {
        Some((b, i)) => (b, i.trim_end_matches(']').to_string()),
        None => (rest, String::new()),
    };
    let (cat, text) = body.split_once(": ").unwrap_or(("", body));
    Some(Entry {
        date,
        time: time.get(..5).unwrap_or(time).to_string(),
        zone: zone.to_string(),
        cat: cat.to_string(),
        text: text.replace(" | ", "\n"),
        id,
    })
}

/// The part worth a glance: for a command, who ran what; otherwise the alert text on one line.
fn detail(e: &Entry) -> String {
    let t = &e.text;
    if let Some((_, body)) = t.split_once("COMMAND: ") {
        let body = body.rsplit_once("   [").map_or(body, |(b, _)| b);
        if let Some((who, cmd)) = body.split_once(": ") {
            let who = who.split(" in ").next().unwrap_or(who);
            let who = who
                .replace("a service or timer", "service")
                .replace(" inside container ", ", container ");
            return format!("{who}: {cmd}");
        }
    }
    t.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn cut(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!(
            "{}…",
            s.chars().take(n.saturating_sub(1)).collect::<String>()
        )
    }
}

fn minutes(t: &str) -> i32 {
    let (h, m) = t.split_once(':').unwrap_or(("0", "0"));
    h.parse::<i32>().unwrap_or(0) * 60 + m.parse::<i32>().unwrap_or(0)
}

/// The last `n` alerts (repeats count once), grouped by day.
pub fn list(log: &str, n: usize, width: usize) -> String {
    let entries: Vec<Entry> = log.lines().filter_map(parse).collect();
    // fold a run of the same kind of alert within 10 minutes into one row
    let mut rows: Vec<(usize, Vec<&Entry>)> = vec![];
    let mut keys: Vec<String> = vec![];
    for (i, e) in entries.iter().enumerate() {
        let key = explain(&e.cat, &e.text).key;
        if let Some((_, run)) = rows.last_mut()
            && keys.last() == Some(&key)
            && run[0].date == e.date
            && minutes(&e.time) - minutes(&run[run.len() - 1].time) <= 10
        {
            run.push(e);
            continue;
        }
        rows.push((i, vec![e]));
        keys.push(key);
    }
    let rows = &rows[rows.len().saturating_sub(n)..];
    if rows.is_empty() {
        return "No alerts.\n".into();
    }
    let zone = &rows[0].1[0].zone;
    let mut o =
        format!("Alerts, newest last (machine time {zone}). One in full: sudo pahara alerts ID\n");
    let mut day = String::new();
    for (_, run) in rows {
        let e = run[0];
        if e.date != day {
            day = e.date.clone();
            let label = day
                .parse::<jiff::civil::Date>()
                .map(|d| d.strftime("%a %d %b").to_string())
                .unwrap_or_else(|_| day.clone());
            o += &format!("\n{label}\n");
        }
        let p = explain(&e.cat, &e.text);
        let times = if run.len() > 1 {
            format!("  ×{}", run.len())
        } else {
            String::new()
        };
        o += &format!(
            "  {}  {} {}{times}   id {}\n",
            e.time,
            marker(p.rank),
            p.title,
            e.id
        );
        let mut d = detail(e);
        let others = run.iter().filter(|x| detail(x) != d).count();
        if others > 0 {
            d = format!("{d}  (+{others} similar)");
        }
        o += &format!("         {}\n", cut(&d, width.saturating_sub(9).max(40)));
    }
    o
}

/// One alert in full, with what it means and what to do.
pub fn one(log: &str, id: &str) -> Option<String> {
    let e = log
        .lines()
        .rev()
        .filter_map(parse)
        .find(|e| e.id.eq_ignore_ascii_case(id))?;
    let p = explain(&e.cat, &e.text);
    let ind = "  ";
    Some(format!(
        "{} {}\n{ind}{} {}{}, id {}\n\n{ind}{}\n{ind}{}\n{ind}{}\n\n{ind}Alert text:\n{}\n",
        marker(p.rank),
        p.title,
        e.date,
        e.time,
        e.zone,
        e.id,
        wrap(&format!("What happened: {}", p.what), 76, ind),
        wrap(&format!("Is it a problem? {}", p.problem), 76, ind),
        wrap(&format!("What to do: {}", p.todo), 76, ind),
        e.text
            .lines()
            .map(|l| format!("{ind}  {}", wrap(l.trim(), 74, "    ")))
            .collect::<Vec<_>>()
            .join("\n")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "\
2026-12-18 11:45:41+06:00  ALERT     attack: SUSPICIOUS COMMAND: a service or timer (as 1001) in /: truncate -s 20G /var/log/www/access.log   [wiping logs] [id a18ef79d]
2026-12-18 11:45:44+06:00  ALERT     attack: SUSPICIOUS COMMAND: a service or timer (as 1001) in /: bash -c truncate -s 20G /var/log/www/access.log   [wiping logs] [id 460a326f]
2026-12-18 11:46:00+06:00  note      kernel: kernel module loaded: veth
2026-12-18 15:08:42+06:00  ALERT     change: removed: /etc/cron.d/server-audit [id fa6baef6]
";

    #[test]
    fn repeats_fold_into_one_row_and_notes_are_left_out() {
        let l = list(LOG, 30, 100);
        assert!(l.contains("Fri 18 Dec"), "{l}");
        assert!(
            l.contains("11:45") && l.contains("×2") && l.contains("id a18ef79d"),
            "{l}"
        );
        assert!(
            l.contains("service (as 1001): truncate -s 20G /var/log/www/access.log  (+1 similar)"),
            "{l}"
        );
        assert!(l.contains("15:08") && l.contains("id fa6baef6"), "{l}");
        assert!(!l.contains("veth"), "{l}");
        assert_eq!(list(LOG, 1, 100).matches(" id ").count(), 1);
    }

    #[test]
    fn a_corrupt_line_cannot_panic_the_parser() {
        // a stamp whose byte 8 is inside a multibyte char (found by fuzzing), and other junk
        for bad in [
            "777/ ?\u{fffd}x ALERT attack: x [id 00000000]",
            "d t ALERT",
            "x",
            "\u{fffd}\u{fffd}\u{fffd} \u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd} ALERT c: \u{fffd} [id zzzz]",
            "2026-12-18 01:01:35+06:00  ALERT     attack: rm   [x]",
        ] {
            let _ = list(bad, 30, 100);
            let _ = list(bad, 1, 40);
            let _ = one(bad, "00000000");
            let _ = one(bad, "\u{fffd}");
        }
    }

    #[test]
    fn one_alert_in_full() {
        let o = one(LOG, "FA6BAEF6").unwrap();
        assert!(
            o.contains("What to do:") && o.contains("removed: /etc/cron.d/server-audit"),
            "{o}"
        );
        assert!(one(LOG, "00000000").is_none());
    }
}
