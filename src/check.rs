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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    Missing,
    Visible,
    Hidden,
}

#[derive(Debug)]
pub struct Report {
    pub bait: String,
    pub note: String,
    pub status: u16,
    pub visitors: Vec<Visitor>,
    pub alert: Option<String>,
    pub robots: Option<bool>,
    pub let_in: Vec<String>,
    pub link: Option<Link>,
    pub proxies_named: bool,
    pub limits: Limits,
}

impl Report {
    pub fn page(&self) -> Option<bool> {
        self.link.map(|link| link == Link::Hidden)
    }

    pub fn problems(&self) -> usize {
        self.visitors
            .iter()
            .filter(|visitor| !visitor.right)
            .count()
            + usize::from(self.robots == Some(false))
            + usize::from(self.page() == Some(false))
    }

    pub fn text(&self) -> String {
        let mut out = String::new();
        _ = writeln!(
            out,
            "A simulation of the rules in gluepit. It does not look at your server.\n\nbait  {}\nnote  {}  (for gluepit watch and the static files)\n",
            self.bait, self.note
        );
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
                "alert for that client (log line, and webhook if one is set):\n  {alert}\n"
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
        if self.proxies_named {
            _ = writeln!(
                out,
                "address: read from X-Forwarded-For, for connections from the proxies you named"
            );
        } else {
            _ = writeln!(
                out,
                "address: the address of the connection. Behind a CDN or a proxy every visitor has the address of that proxy: name it with --trusted-proxy. Until then no limit per address is used for a private or local peer"
            );
        }
        let robots_line = match self.robots {
            Some(true) => "robots.txt: every crawler named in the file and the common ones are held off the bait".to_owned(),
            Some(false) => format!("robots.txt: DOES NOT hold off: {}", self.let_in.join(", ")),
            None => "robots.txt: not checked, pass --robots FILE".to_owned(),
        };
        let page_line = match self.link {
            Some(Link::Hidden) => {
                "page: the link is there and has the hidden attribute. Your own style sheet is not looked at, and a text browser shows it anyway"
            }
            Some(Link::Visible) => "page: the link is there but VISIBLE: add the hidden attribute",
            Some(Link::Missing) => "page: the hidden link is NOT in the page, or only in a comment",
            None => "page: not checked, pass --page FILE",
        };
        _ = writeln!(out, "{robots_line}\n{page_line}");
        _ = writeln!(
            out,
            "\nto look at the live set-up, run these two lines against your site:\n  curl -s -o /dev/null -w '%{{http_code}}\\n' https://YOUR-SITE{}    (expect {})\n  curl -s https://YOUR-SITE/robots.txt | grep -F {}    (expect the Disallow line)",
            self.bait, self.status, self.bait
        );
        out
    }

    pub fn json(&self) -> Value {
        json!({
            "simulation": true,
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
            "crawlers_let_in": self.let_in,
            "link": self.link.map(|link| match link {
                Link::Missing => "missing",
                Link::Visible => "visible",
                Link::Hidden => "hidden",
            }),
            "page_has_hidden_link": self.page(),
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
    pub proxies_named: bool,
}

struct Desk {
    trap: Trap,
    status: Status,
    now: Instant,
    link: Option<Link>,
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
    fn ask(&self, who: Who, method: &str, target: &str, uncounted: bool) -> (Decision, String) {
        let decision = self.trap.decide(
            &Ask {
                who,
                method,
                target,
                uncounted,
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

    fn note(&self, who: Who) -> String {
        self.trap.note_for(who.address)
    }

    fn person(&self) -> Visitor {
        let (_, answer) = self.ask(visitor_address(10), "GET", "/", false);
        let second = match self.link {
            Some(Link::Hidden) => step(
                "(the link has the hidden attribute)",
                "a browser does not show it, nothing else is asked for",
            ),
            Some(Link::Visible) => step(
                "(the link is in the page and shown)",
                "a person can click it",
            ),
            Some(Link::Missing) => {
                step("(the link is not in the page)", "nothing else is asked for")
            }
            None => step(
                "(the page was not looked at)",
                "pass --page FILE to see whether the link is hidden",
            ),
        };
        Visitor {
            name: "person in a browser",
            steps: vec![step("GET /", answer), second],
            caught: false,
            right: true,
        }
    }

    fn crawler(&self, let_in: &[String]) -> Visitor {
        let mut steps = vec![step("GET /robots.txt", "reads it")];
        if let_in.is_empty() {
            steps.push(step(
                format!("(robots.txt forbids {})", self.bait()),
                "not asked for",
            ));
        } else {
            let (_, answer) = self.ask(visitor_address(20), "GET", self.bait(), false);
            steps.push(step(
                format!("GET {}  ({})", self.bait(), let_in.join(", ")),
                format!("{answer}, a crawler that follows no text goes no further"),
            ));
        }
        Visitor {
            name: "search crawler",
            steps,
            caught: false,
            right: let_in.is_empty(),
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
        let who = visitor_address(40);
        let (_, bait) = self.ask(who, "GET", self.bait(), true);
        let (_, note) = self.ask(who, "GET", &self.note(who), true);
        Visitor {
            name: "browser that prefetches, or a page of another site that loads the addresses",
            steps: vec![
                step(format!("GET {}  Sec-Purpose: prefetch", self.bait()), bait),
                step(
                    format!("GET {}  Sec-Purpose: prefetch", self.note(who)),
                    note,
                ),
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

    fn follower(&self) -> Visitor {
        let who = visitor_address(60);
        let (_, answer) = self.ask(who, "GET", self.bait(), false);
        let mut steps = vec![step(format!("GET {}", self.bait()), answer)];
        let note = self.note(who);
        if self.trap.error_page(who.address).contains(&note) {
            steps.push(step(
                "(reads the note in the page)",
                format!("finds {note}"),
            ));
            let (decision, answer) = self.ask(who, "GET", &note, false);
            steps.push(step(format!("GET {note}"), answer));
            if let Decision::Trap { path, guard } = decision {
                drop(guard);
                self.dig(who, path, &mut steps);
            }
        } else {
            steps.push(step("(the page holds no note)", "nothing to follow"));
        }
        Visitor {
            name: "client that follows the bait and the note (an agent, or a person by hand)",
            steps,
            caught: false,
            right: true,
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
    let link = inputs.page.map(|text| link_state(text, layout.bait()));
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
        link,
    };
    let own_robots = page::robots_lines(&layout);
    let robots = Robots::parse(inputs.robots.unwrap_or(&own_robots));
    let mut names: Vec<String> = [
        "Googlebot",
        "bingbot",
        "Applebot",
        "DuckDuckBot",
        "SomeCrawler/1.0",
    ]
    .iter()
    .map(|name| (*name).to_owned())
    .collect();
    names.extend(robots.agents());
    let let_in: Vec<String> = names
        .into_iter()
        .filter(|name| robots.allows(name, layout.bait()))
        .collect();
    let mut visitors = vec![
        desk.person(),
        desk.crawler(&let_in),
        desk.scanner(),
        desk.prefetching(),
        desk.monitor(),
        desk.follower(),
    ];
    let alerts = capture.text();
    for (index, visitor) in visitors.iter_mut().enumerate() {
        let address = [10, 20, 30, 40, 50, 60][index];
        visitor.caught = alerts.contains(&format!("caught 192.0.2.{address} "));
        visitor.right = visitor.caught == (index == 5) && (index != 1 || visitor.right);
    }
    let alert = alerts
        .lines()
        .find(|line| line.contains(": caught "))
        .map(|line| line.trim_start_matches("gluepit: ").to_owned());
    Report {
        bait: layout.bait().to_owned(),
        note: layout.note().to_owned(),
        status: inputs.status.code(),
        visitors,
        alert,
        robots: inputs.robots.map(|_| let_in.is_empty()),
        let_in,
        link,
        proxies_named: inputs.proxies_named,
        limits: inputs.limits,
    }
}

pub fn link_state(text: &str, bait: &str) -> Link {
    let mut visible_text = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("<!--") {
        visible_text.push_str(&rest[..start]);
        match rest[start + 4..].find("-->") {
            Some(end) => rest = &rest[start + 4 + end + 3..],
            None => {
                rest = "";
            }
        }
    }
    visible_text.push_str(rest);
    let lower = visible_text.to_ascii_lowercase();
    let mut state = Link::Missing;
    let mut from = 0;
    while let Some(found) = lower[from..].find("<a") {
        let start = from + found;
        from = start + 2;
        if !lower[from..].starts_with(|c: char| c.is_ascii_whitespace()) {
            continue;
        }
        let Some(end) = lower[from..].find('>') else {
            break;
        };
        let tag = &visible_text[from..from + end];
        if !has_href(tag, bait) {
            continue;
        }
        if has_attribute(&tag.to_ascii_lowercase(), "hidden") {
            state = Link::Hidden;
        } else {
            return Link::Visible;
        }
    }
    state
}

fn has_href(tag: &str, bait: &str) -> bool {
    let lower = tag.to_ascii_lowercase();
    lower.match_indices("href=").any(|(at, _)| {
        let value = &tag[at + 5..];
        let end = match value.chars().next() {
            Some(quote @ ('"' | '\'')) => value[1..].find(quote).map(|end| (1, end + 1)),
            _ => value
                .find(|c: char| c.is_ascii_whitespace() || c == '>')
                .or(Some(value.len()))
                .map(|end| (0, end)),
        };
        end.is_some_and(|(from, to)| &value[from..to] == bait)
    })
}

fn has_attribute(tag_lower: &str, name: &str) -> bool {
    tag_lower.match_indices(name).any(|(at, _)| {
        let before = tag_lower[..at].chars().next_back();
        let after = tag_lower[at + name.len()..].chars().next();
        before.is_some_and(|c| c.is_ascii_whitespace() || c == '"' || c == '\'')
            && after.is_none_or(|c| c.is_ascii_whitespace() || matches!(c, '=' | '/' | '>'))
    })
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
            proxies_named: false,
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
        assert_eq!(caught.len(), 1);
        assert!(caught[0].starts_with("client that follows the bait and the note"));
        assert_eq!(report.visitors.len(), 6);
        let text = report.text();
        assert!(
            text.contains("robots.txt: not checked")
                && text.contains("page: not checked")
                && text.contains("A simulation")
        );
        assert!(text.contains("caught 192.0.2.60") && text.contains("endless folders"));
        assert_eq!(report.json()["visitors"][5]["caught"], true);
    }

    #[test]
    fn a_robots_file_that_lets_crawlers_in_is_a_problem() {
        let report = check(inputs(Some("User-agent: *\nDisallow: /nothing/\n"), None));
        assert_eq!(report.robots, Some(false));
        assert_eq!(report.problems(), 2);
        assert!(report.text().contains("DOES NOT hold off"));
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
    fn a_link_that_is_visible_or_only_in_a_comment_is_a_problem() {
        let visible = "<body><a href=\"/backup-archive/\">archive</a></body>";
        let comment = format!(
            "<body><!-- {} --></body>",
            page::hidden_link(&inputs(None, None).layout)
        );
        for page in [visible, comment.as_str()] {
            let report = check(inputs(None, Some(page)));
            assert_eq!(report.page(), Some(false), "{page}");
            assert_eq!(report.problems(), 1);
        }
        let hidden = format!(
            "<body>{}</body>",
            page::hidden_link(&inputs(None, None).layout)
        );
        assert_eq!(check(inputs(None, Some(&hidden))).page(), Some(true));
    }

    #[test]
    fn a_second_link_that_is_visible_makes_the_page_visible_and_a_link_without_quotes_counts() {
        let both = "<a href=\"/backup-archive/\" hidden>x</a><a href=\"/backup-archive/\">y</a>";
        assert_eq!(link_state(both, "/backup-archive/"), Link::Visible);
        assert_eq!(
            link_state("<a href=/backup-archive/ hidden>x</a>", "/backup-archive/"),
            Link::Hidden
        );
        assert_eq!(
            link_state("<a href=/backup-archive/>x</a>", "/backup-archive/"),
            Link::Visible
        );
        assert_eq!(
            link_state("<a href='/backup-archive/' hidden>", "/backup-archive/"),
            Link::Hidden
        );
        assert_eq!(
            link_state("<a href=\"/backup-archive/x\">", "/backup-archive/"),
            Link::Missing
        );
    }

    #[test]
    fn a_visible_link_before_a_hidden_one_is_still_visible() {
        let both = "<a href=\"/backup-archive/\">y</a><a href=\"/backup-archive/\" hidden>x</a>";
        assert_eq!(link_state(both, "/backup-archive/"), Link::Visible);
    }

    #[test]
    fn every_crawler_named_in_the_file_is_tried() {
        let robots = "User-agent: *\nDisallow: /backup-archive/\n\nUser-agent: Twitterbot\nDisallow:\n\nUser-agent: AhrefsBot\nAllow: /\n";
        let report = check(inputs(Some(robots), None));
        assert_eq!(report.robots, Some(false));
        let text = report.text();
        let lower = text.to_lowercase();
        assert!(
            lower.contains("twitterbot") && lower.contains("ahrefsbot"),
            "{text}"
        );
    }

    #[test]
    fn a_page_without_the_hidden_link_is_a_problem() {
        let report = check(inputs(None, Some("<html><body>hello</body></html>")));
        assert_eq!((report.page(), report.problems()), (Some(false), 1));
        let with = format!(
            "<body>{}</body>",
            page::hidden_link(&inputs(None, None).layout)
        );
        assert_eq!(check(inputs(None, Some(&with))).page(), Some(true));
    }
}
