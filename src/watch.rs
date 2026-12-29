use std::io::{self, BufRead, Read, Write};
use std::net::IpAddr;
use std::time::Instant;

use crate::alert::{Alert, Notifier, Source};
use crate::clients::{ClientId, Clients, Enter, Limits};
use crate::route::{Layout, Route};

const MAX_LINE: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub address: IpAddr,
    pub method: String,
    pub target: String,
}

pub enum Parsed {
    Request(Line),
    NoRequest,
}

pub fn parse_line(line: &str) -> Option<Parsed> {
    let mut words = line.split_ascii_whitespace();
    let first = words.next()?;
    let address = first.parse::<IpAddr>().ok().or_else(|| {
        let second = words.next()?;
        first
            .contains(':')
            .then(|| second.parse::<IpAddr>().ok())
            .flatten()
    })?;
    let open = line.find('"')?;
    let rest = &line[open + 1..];
    let mut end = None;
    let mut escaped = false;
    for (index, character) in rest.char_indices() {
        match character {
            '\\' if !escaped => escaped = true,
            '"' if !escaped => {
                end = Some(index);
                break;
            }
            _ => escaped = false,
        }
    }
    let request = &rest[..end?];
    if request == "-" || request.is_empty() {
        return Some(Parsed::NoRequest);
    }
    let mut parts = request.split(' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let proper =
        (1..=16).contains(&method.len()) && method.bytes().all(|byte| byte.is_ascii_uppercase());
    proper.then(|| {
        Parsed::Request(Line {
            address,
            method: method.to_owned(),
            target: target.to_owned(),
        })
    })
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub lines: u64,
    pub not_understood: u64,
    pub caught: Vec<IpAddr>,
    pub stopped: Vec<ClientId>,
}

pub struct Options {
    pub all: bool,
    pub json: bool,
}

fn skip_line(reader: &mut impl BufRead) -> io::Result<()> {
    loop {
        let (used, found) = {
            let buffer = reader.fill_buf()?;
            if buffer.is_empty() {
                return Ok(());
            }
            buffer
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or((buffer.len(), false), |at| (at + 1, true))
        };
        reader.consume(used);
        if found {
            return Ok(());
        }
    }
}

pub fn watch(
    mut reader: impl BufRead,
    layout: &Layout,
    notifier: &Notifier,
    out: &mut impl Write,
    options: &Options,
) -> io::Result<Summary> {
    let limits = Limits {
        requests: u32::MAX,
        bytes: u64::MAX,
        time: std::time::Duration::MAX,
        connections: u32::MAX,
        trap_connections: usize::MAX,
        table: 50_000,
    };
    let clients = Clients::new(limits);
    let now = Instant::now();
    let mut summary = Summary::default();
    let mut buffer = Vec::new();
    loop {
        buffer.clear();
        let read = (&mut reader)
            .take(MAX_LINE as u64)
            .read_until(b'\n', &mut buffer)?;
        if read == 0 {
            break;
        }
        summary.lines += 1;
        if buffer.last() != Some(&b'\n') && read == MAX_LINE {
            skip_line(&mut reader)?;
            summary.not_understood += 1;
            continue;
        }
        let text = String::from_utf8_lossy(&buffer);
        let line = match parse_line(text.trim_end()) {
            Some(Parsed::Request(line)) => line,
            Some(Parsed::NoRequest) => continue,
            None => {
                if !text.trim().is_empty() {
                    summary.not_understood += 1;
                }
                continue;
            }
        };
        if !matches!(line.method.as_str(), "GET" | "HEAD") {
            continue;
        }
        let id = ClientId::new(line.address);
        match layout.classify(&line.target) {
            Route::Bait => {
                clients.bait(id, now);
            }
            Route::Note { ref token, .. }
                if line.method == "GET" && token == layout.static_token() =>
            {
                if let Enter::Caught { first: true, .. } | Enter::Busy(true) =
                    clients.enter(id, now)
                {
                    let alert = Alert {
                        time: std::time::SystemTime::now(),
                        address: line.address,
                        source: Source::Log,
                        warning: None,
                    };
                    notifier.caught(&alert);
                    if options.json {
                        writeln!(out, "{}", alert.json())?;
                    } else {
                        writeln!(out, "{}", alert.line())?;
                    }
                    out.flush()?;
                    summary.caught.push(line.address);
                }
            }
            Route::Other | Route::TooLong | Route::Note { .. } => {}
        }
    }
    summary.stopped = clients.baited_only();
    if options.all {
        for id in &summary.stopped {
            let address = id.address();
            let shown = if address.is_ipv6() {
                format!("{address}/64")
            } else {
                address.to_string()
            };
            if options.json {
                writeln!(
                    out,
                    "{}",
                    serde_json::json!({"event": "gluepit.stopped", "address": shown})
                )?;
            } else {
                writeln!(
                    out,
                    "stopped {shown}: asked for the hidden path and went no further"
                )?;
            }
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::{Capture, Log};
    use crate::key::Key;

    fn layout() -> Layout {
        Layout::new("backup-archive", &Key::from_bytes([4; 32])).unwrap()
    }

    fn log_line(ip: &str, target: &str, status: u16) -> String {
        format!(
            "{ip} - - [29/Dec/2026:10:00:00 +0000] \"GET {target} HTTP/1.1\" {status} 512 \"-\" \"agent/1.0\"\n"
        )
    }

    fn run(text: &str, all: bool) -> (Summary, String, String) {
        let lines = Capture::default();
        let notifier = Notifier::new(Some(Log::new(lines.clone())), None);
        let mut out = Vec::new();
        let summary = watch(
            text.as_bytes(),
            &layout(),
            &notifier,
            &mut out,
            &Options { all, json: false },
        )
        .unwrap();
        (summary, String::from_utf8(out).unwrap(), lines.text())
    }

    #[test]
    fn parses_the_common_and_the_combined_format() {
        let Some(Parsed::Request(line)) = parse_line(
            &log_line("203.0.113.7", "/a?b=\"c", 200)
                .trim_end()
                .replace("a?b=\"c", "a"),
        ) else {
            panic!("not parsed");
        };
        assert_eq!(
            (line.address, line.method.as_str(), line.target.as_str()),
            ("203.0.113.7".parse().unwrap(), "GET", "/a")
        );
        let common = "2001:db8::1 - bob [29/Dec/2026:10:00:00 +0000] \"HEAD /x HTTP/1.0\" 200 -";
        assert!(matches!(parse_line(common), Some(Parsed::Request(line)) if line.method == "HEAD"));
        let vhost = "example.org:443 203.0.113.7 - - [x] \"GET /x HTTP/1.1\" 200 1";
        assert!(
            matches!(parse_line(vhost), Some(Parsed::Request(line)) if line.address.to_string() == "203.0.113.7")
        );
        assert!(matches!(
            parse_line("203.0.113.7 - - [x] \"-\" 408 0"),
            Some(Parsed::NoRequest)
        ));
        for bad in [
            "",
            "garbage",
            "203.0.113.7 no quotes here",
            "203.0.113.7 - - [x] \"GET\" 200 1",
            "203.0.113.7 \"lowercase /x\" 1",
            "not-an-ip - - [x] \"GET / HTTP/1.1\" 200 1",
        ] {
            assert!(parse_line(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn the_bait_and_then_the_note_catch_and_only_that() {
        let note = layout().note().to_owned();
        let log = [
            log_line("198.51.100.1", "/", 200),
            log_line("198.51.100.1", "/backup-archive/", 403),
            log_line("198.51.100.1", &format!("{note}a/"), 200),
            log_line("198.51.100.1", &format!("{note}a/b/"), 200),
        ]
        .concat();
        let (summary, out, log_text) = run(&log, true);
        assert_eq!(summary.caught.len(), 1);
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(out.starts_with("caught 198.51.100.1 (log address)"));
        assert_eq!(log_text.matches("caught ").count(), 1);
        assert_eq!(summary.not_understood, 0);
    }

    #[test]
    fn an_honest_scanner_that_stops_at_the_403_is_listed_as_stopped_and_not_caught() {
        let log = [
            log_line("198.51.100.2", "/backup-archive/", 403),
            log_line("198.51.100.2", "/backup-archive/", 403),
        ]
        .concat();
        let (summary, out, _) = run(&log, false);
        assert!(summary.caught.is_empty() && out.is_empty());
        assert_eq!(summary.stopped.len(), 1);
        let (_, out, _) = run(&log, true);
        assert_eq!(
            out,
            "stopped 198.51.100.2: asked for the hidden path and went no further\n"
        );
    }

    #[test]
    fn the_note_before_the_bait_or_from_another_address_catches_nobody() {
        let note = layout().note().to_owned();
        let log = [
            log_line("198.51.100.3", &note, 200),
            log_line("198.51.100.4", "/backup-archive/", 403),
            log_line("198.51.100.5", &note, 200),
            log_line("198.51.100.3", "/backup-archive/", 403),
        ]
        .concat();
        let (summary, out, _) = run(&log, false);
        assert!(summary.caught.is_empty(), "{out}");
    }

    #[test]
    fn a_post_or_head_of_the_note_is_not_following_it() {
        let note = layout().note().to_owned();
        let log = format!(
            "{}198.51.100.6 - - [x] \"POST {note} HTTP/1.1\" 200 1\n198.51.100.6 - - [x] \"HEAD {note} HTTP/1.1\" 200 1\n",
            log_line("198.51.100.6", "/backup-archive/", 403)
        );
        assert_eq!(run(&log, false).0.caught, Vec::<IpAddr>::new());
    }

    #[test]
    fn lines_that_are_not_understood_are_counted_and_a_huge_line_is_skipped() {
        let huge = format!("{}\n", "a".repeat(40_000));
        let log = format!("garbage\n\n{huge}{}", log_line("198.51.100.7", "/", 200));
        let (summary, _, _) = run(&log, false);
        assert_eq!((summary.lines, summary.not_understood), (4, 2));
    }

    #[test]
    fn a_note_with_another_token_is_not_the_note() {
        let log = [
            log_line("198.51.100.9", "/backup-archive/", 403),
            log_line("198.51.100.9", "/backup-archive/0123456789ab/x/", 200),
        ]
        .concat();
        assert_eq!(run(&log, false).0.caught, Vec::<IpAddr>::new());
    }

    #[test]
    fn a_line_of_millions_of_bytes_is_skipped_without_being_kept() {
        let huge = "0".repeat(3_000_000);
        let log = format!("{huge}\n{}", log_line("198.51.100.8", "/", 200));
        let (summary, _, _) = run(&log, false);
        assert_eq!((summary.lines, summary.not_understood), (2, 1));
    }

    #[test]
    fn json_output_is_one_object_per_line() {
        let note = layout().note().to_owned();
        let log = [
            log_line("198.51.100.8", "/backup-archive/", 403),
            log_line("198.51.100.8", &note, 200),
            log_line("198.51.100.9", "/backup-archive/", 403),
        ]
        .concat();
        let notifier = Notifier::new(None, None);
        let mut out = Vec::new();
        watch(
            log.as_bytes(),
            &layout(),
            &notifier,
            &mut out,
            &Options {
                all: true,
                json: true,
            },
        )
        .unwrap();
        let values: Vec<serde_json::Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(values[0]["event"], "gluepit.caught");
        assert_eq!(values[0]["address_source"], "log");
        assert_eq!(values[1]["event"], "gluepit.stopped");
    }
}
