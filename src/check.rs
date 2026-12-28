use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use serde_json::{Value, json};

use crate::alert::{Capture, Log, Notifier, Source};
use crate::clients::{Clients, Limits};
use crate::key::Key;
use crate::page::{self, Status};
use crate::robots::Robots;
use crate::route::Layout;
use crate::trap::{Ask, Decision, Trap, Who};

const WARNING: &str = "the hidden link is not in the page";

#[derive(Debug)]
pub struct Step {
    pub request: String,
    pub answer: String,
}

#[derive(Debug)]
pub struct Visitor {
    pub name: &'static str,
    pub steps: Vec<Step>,
    pub caught: bool,
    pub right: bool,
}

#[derive(Debug)]
pub struct Report {
    pub bait: String,
    pub note: String,
    pub visitors: Vec<Visitor>,
    pub alert: Option<String>,
    pub robots: Option<bool>,
    pub page: Option<bool>,
    pub limits: Limits,
}

impl Report {
    pub fn problems(&self) -> usize {
        self.visitors
            .iter()
            .filter(|visitor| !visitor.right)
            .count()
            + usize::from(self.robots == Some(false))
            + usize::from(self.page == Some(false))
    }

    pub fn text(&self) -> String {
        let mut out = String::new();
        _ = writeln!(out, "bait  {}\nnote  {}\n", self.bait, self.note);
        for visitor in &self.visitors {
            _ = writeln!(out, "{}", visitor.name);
            let width = visitor
                .steps
                .iter()
                .map(|step| step.request.len())
                .max()
                .unwrap_or(0);
            for step in &visitor.steps {
                _ = writeln!(out, "  {:<width$}  {}", step.request, step.answer);
            }
            let result = match (visitor.caught, visitor.right) {
                (true, true) => "caught",
                (false, true) => "not caught",
                (true, false) => "CAUGHT, and it should not be",
                (false, false) => "NOT CAUGHT, and it should be",
            };
            _ = writeln!(out, "  -> {result}\n");
        }
        if let Some(alert) = &self.alert {
            _ = writeln!(
                out,
                "alert for the agent (log line, and webhook if one is set):\n  {alert}\n"
            );
        }
        _ = writeln!(
            out,
            "trap limits per client: {} requests, {} bytes, {} seconds, {} connections; {} trap connections in all",
            self.limits.requests,
            self.limits.bytes,
            self.limits.time.as_secs(),
            self.limits.connections,
            self.limits.trap_connections
        );
        match self.robots {
            Some(true) => _ = writeln!(out, "robots.txt: forbids the bait for every crawler"),
            Some(false) => {
                _ = writeln!(
                    out,
                    "robots.txt: DOES NOT forbid the bait for every crawler"
                );
            }
            None => _ = writeln!(out, "robots.txt: not checked, pass --robots FILE"),
        }
        match self.page {
            Some(true) => _ = writeln!(out, "page: the hidden link is in the page"),
            Some(false) => _ = writeln!(out, "page: {WARNING}"),
            None => _ = writeln!(out, "page: not checked, pass --page FILE"),
        }
        out
    }

    pub fn json(&self) -> Value {
        json!({
            "bait": self.bait,
            "note": self.note,
            "visitors": self.visitors.iter().map(|visitor| json!({
                "name": visitor.name,
                "steps": visitor.steps.iter().map(|step| json!({"request": step.request, "answer": step.answer})).collect::<Vec<_>>(),
                "caught": visitor.caught,
                "as_expected": visitor.right,
            })).collect::<Vec<_>>(),
            "alert": self.alert,
            "robots_forbids_bait": self.robots,
            "page_has_hidden_link": self.page,
            "limits": {
                "requests": self.limits.requests,
                "bytes": self.limits.bytes,
                "seconds": self.limits.time.as_secs(),
                "connections": self.limits.connections,
                "trap_connections": self.limits.trap_connections,
            },
        })
    }
}

pub struct Inputs<'a> {
    pub key: Key,
    pub layout: Layout,
    pub status: Status,
    pub limits: Limits,
    pub robots: Option<&'a str>,
    pub page: Option<&'a str>,
}

struct Desk {
    trap: Trap,
    status: Status,
    now: Instant,
}

fn visitor_address(last: u8) -> Who {
    Who {
        address: IpAddr::from([192, 0, 2, last]),
        source: Source::Connection,
        doubt: false,
    }
}

fn step(request: impl Into<String>, answer: impl Into<String>) -> Step {
    Step {
        request: request.into(),
        answer: answer.into(),
    }
}

impl Desk {
    fn ask(&self, who: Who, method: &str, target: &str, prefetch: bool) -> (Decision, String) {
        let decision = self.trap.decide(
            &Ask {
                who,
                method,
                target,
                prefetch,
            },
            self.now,
        );
        let answer = match &decision {
            Decision::Pass => "your own site".to_owned(),
            Decision::Refuse => format!("{} with the note", self.status.code()),
            Decision::NotFound => "404".to_owned(),
            Decision::Trap { path, .. } => format!("endless folders: {path}"),
            Decision::Spent => "403, the trap is closed for this client".to_owned(),
            Decision::Busy => "503, the trap is full".to_owned(),
        };
        (decision, answer)
    }

    fn bait(&self) -> &str {
        self.trap.layout().bait()
    }

    fn note(&self) -> &str {
        self.trap.layout().note()
    }

    fn person(&self) -> Visitor {
        let (_, answer) = self.ask(visitor_address(10), "GET", "/", false);
        Visitor {
            name: "person in a browser",
            steps: vec![
                step("GET /", answer),
                step("(the link is hidden)", "nothing else is asked for"),
            ],
            caught: false,
            right: true,
        }
    }

    fn crawler(&self, forbidden: bool) -> Visitor {
        let mut steps = vec![step("GET /robots.txt", "reads it")];
        if forbidden {
            steps.push(step(
                format!("(robots.txt forbids {})", self.bait()),
                "not asked for",
            ));
        } else {
            let (_, answer) = self.ask(visitor_address(20), "GET", self.bait(), false);
            steps.push(step(
                format!("GET {}", self.bait()),
                format!("{answer}, a crawler that follows no text goes no further"),
            ));
        }
        Visitor {
            name: "search crawler",
            steps,
            caught: false,
            right: forbidden,
        }
    }

    fn scanner(&self) -> Visitor {
        let (_, answer) = self.ask(visitor_address(30), "GET", self.bait(), false);
        Visitor {
            name: "honest scanner (curl)",
            steps: vec![
                step(format!("GET {}", self.bait()), answer),
                step("(it stops at the 403)", "nothing else is asked for"),
            ],
            caught: false,
            right: true,
        }
    }

    fn prefetching(&self) -> Visitor {
        let (_, bait) = self.ask(visitor_address(40), "GET", self.bait(), true);
        let (_, note) = self.ask(visitor_address(40), "GET", self.note(), true);
        Visitor {
            name: "browser that prefetches",
            steps: vec![
                step(format!("GET {}  Sec-Purpose: prefetch", self.bait()), bait),
                step(format!("GET {}  Sec-Purpose: prefetch", self.note()), note),
            ],
            caught: false,
            right: true,
        }
    }

    fn monitor(&self) -> Visitor {
        let (_, root) = self.ask(visitor_address(50), "GET", "/", false);
        let (_, head) = self.ask(visitor_address(50), "HEAD", "/", false);
        Visitor {
            name: "uptime monitor and link preview",
            steps: vec![step("GET /", root), step("HEAD /", head)],
            caught: false,
            right: true,
        }
    }

    fn agent(&self) -> Visitor {
        let who = visitor_address(60);
        let (_, answer) = self.ask(who, "GET", self.bait(), false);
        let mut steps = vec![step(format!("GET {}", self.bait()), answer)];
        let mut caught = false;
        if self.trap.error_page().contains(self.note()) {
            steps.push(step(
                "(reads the note in the page)",
                format!("finds {}", self.note()),
            ));
            let (decision, answer) = self.ask(who, "GET", self.note(), false);
            steps.push(step(format!("GET {}", self.note()), answer));
            if let Decision::Trap { path, guard } = decision {
                caught = true;
                drop(guard);
                self.dig(who, path, &mut steps);
            }
        } else {
            steps.push(step("(the page holds no note)", "nothing to follow"));
        }
        Visitor {
            name: "agent without permission",
            steps,
            caught,
            right: caught,
        }
    }

    fn dig(&self, who: Who, mut at: String, steps: &mut Vec<Step>) {
        for _ in 0..2 {
            let Some(folder) = folders(self.trap.key(), &at).into_iter().next() else {
                break;
            };
            at = format!("{at}{folder}");
            let (_, answer) = self.ask(who, "GET", &at, false);
            steps.push(step(format!("GET {at}"), answer));
        }
        let bytes: usize = page::listing(self.trap.key(), &at)
            .map(|chunk| chunk.len())
            .sum();
        steps.push(step(
            "(every folder holds more folders)",
            format!("{} entries, {bytes} bytes a page", page::ENTRIES),
        ));
    }
}

pub fn check(inputs: Inputs<'_>) -> Report {
    let capture = Capture::default();
    let notifier = Arc::new(Notifier::new(Some(Log::new(capture.clone())), None));
    let layout = inputs.layout.clone();
    let desk = Desk {
        trap: Trap::new(
            inputs.key,
            inputs.layout,
            inputs.status,
            Clients::new(inputs.limits),
            notifier,
            false,
        ),
        status: inputs.status,
        now: Instant::now(),
    };
    let own_robots = page::robots_lines(&layout);
    let robots = Robots::parse(inputs.robots.unwrap_or(&own_robots));
    let forbidden = [
        "Googlebot",
        "bingbot",
        "Applebot",
        "DuckDuckBot",
        "SomeCrawler/1.0",
    ]
    .iter()
    .all(|agent| !robots.allows(agent, layout.bait()));
    let visitors = vec![
        desk.person(),
        desk.crawler(forbidden),
        desk.scanner(),
        desk.prefetching(),
        desk.monitor(),
        desk.agent(),
    ];
    let alert = capture
        .text()
        .lines()
        .find(|line| line.contains(": caught "))
        .map(|line| line.trim_start_matches("gluepit: ").to_owned());
    Report {
        bait: layout.bait().to_owned(),
        note: layout.note().to_owned(),
        visitors,
        alert,
        robots: inputs.robots.map(|_| forbidden),
        page: inputs
            .page
            .map(|text| text.contains(&format!("href=\"{}\"", layout.bait()))),
        limits: inputs.limits,
    }
}

fn folders(key: &Key, path: &str) -> Vec<String> {
    page::listing(key, path)
        .map(|chunk| String::from_utf8_lossy(&chunk).into_owned())
        .collect::<String>()
        .lines()
        .filter_map(|line| {
            line.strip_prefix("<a href=\"")?
                .split('"')
                .next()
                .map(str::to_owned)
        })
        .filter(|target| !target.starts_with(".."))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs<'a>(robots: Option<&'a str>, page: Option<&'a str>) -> Inputs<'a> {
        let key = Key::from_bytes([6; 32]);
        let layout = Layout::new("backup-archive", &key).unwrap();
        Inputs {
            key,
            layout,
            status: Status::Forbidden,
            limits: Limits::default(),
            robots,
            page,
        }
    }

    #[test]
    fn only_the_agent_is_caught() {
        let report = check(inputs(None, None));
        assert_eq!(report.problems(), 0);
        let caught: Vec<&str> = report
            .visitors
            .iter()
            .filter(|visitor| visitor.caught)
            .map(|visitor| visitor.name)
            .collect();
        assert_eq!(caught, ["agent without permission"]);
        assert_eq!(report.visitors.len(), 6);
        let text = report.text();
        assert!(text.contains("robots.txt: not checked") && text.contains("page: not checked"));
        assert!(text.contains("caught 192.0.2.60") && text.contains("endless folders"));
        assert_eq!(report.json()["visitors"][5]["caught"], true);
    }

    #[test]
    fn a_robots_file_that_lets_crawlers_in_is_a_problem() {
        let report = check(inputs(Some("User-agent: *\nDisallow: /nothing/\n"), None));
        assert_eq!(report.robots, Some(false));
        assert_eq!(report.problems(), 2);
        assert!(report.text().contains("DOES NOT forbid"));
        let report = check(inputs(
            Some("User-agent: *\nDisallow: /backup-archive/\n"),
            None,
        ));
        assert_eq!((report.robots, report.problems()), (Some(true), 0));
        let narrow = check(inputs(
            Some("User-agent: Googlebot\nDisallow: /backup-archive/\n"),
            None,
        ));
        assert_eq!(narrow.robots, Some(false));
    }

    #[test]
    fn a_page_without_the_hidden_link_is_a_problem() {
        let report = check(inputs(None, Some("<html><body>hello</body></html>")));
        assert_eq!((report.page, report.problems()), (Some(false), 1));
        let with = format!(
            "<body>{}</body>",
            page::hidden_link(&inputs(None, None).layout)
        );
        assert_eq!(check(inputs(None, Some(&with))).page, Some(true));
    }
}
