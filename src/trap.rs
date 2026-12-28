use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use crate::alert::{Alert, Notifier, PROXY_WARNING, Source};
use crate::clients::{ClientId, Clients, Enter, Guard, Why};
use crate::key::Key;
use crate::page::{self, Status};
use crate::route::{Layout, Route};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Who {
    pub address: IpAddr,
    pub source: Source,
    pub doubt: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct Ask<'a> {
    pub who: Who,
    pub method: &'a str,
    pub target: &'a str,
    pub uncounted: bool,
}

pub enum Decision {
    Pass,
    Refuse,
    NotFound,
    Trap { path: String, guard: Guard },
    Spent,
    Busy,
}

pub struct Trap {
    key: Key,
    layout: Layout,
    status: Status,
    clients: Arc<Clients>,
    notifier: Arc<Notifier>,
    verbose: bool,
}

impl Trap {
    pub fn new(
        key: Key,
        layout: Layout,
        status: Status,
        clients: Arc<Clients>,
        notifier: Arc<Notifier>,
        verbose: bool,
    ) -> Self {
        Self {
            key,
            layout,
            status,
            clients,
            notifier,
            verbose,
        }
    }

    pub fn key(&self) -> &Key {
        &self.key
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    pub fn status(&self) -> Status {
        self.status
    }

    pub fn clients(&self) -> &Arc<Clients> {
        &self.clients
    }

    pub fn note_for(&self, address: IpAddr) -> String {
        self.layout.note_for(ClientId::new(address))
    }

    pub fn error_page(&self, address: IpAddr) -> String {
        page::error_page(&self.layout, self.status, &self.note_for(address))
    }

    pub fn decide(&self, ask: &Ask<'_>, now: Instant) -> Decision {
        let reading = matches!(ask.method, "GET" | "HEAD");
        match self.layout.classify(ask.target) {
            Route::Other => Decision::Pass,
            Route::TooLong => Decision::NotFound,
            Route::Bait => {
                if reading
                    && !ask.uncounted
                    && self.clients.bait(ClientId::new(ask.who.address), now)
                    && self.verbose
                {
                    self.notifier.note(&format!(
                        "{} asked for the bait and was shown the error page",
                        ask.who.address
                    ));
                }
                Decision::Refuse
            }
            Route::Note { token, path } => {
                let id = ClientId::new(ask.who.address);
                if ask.method != "GET" || ask.uncounted || token != self.layout.token_for(id) {
                    return Decision::NotFound;
                }
                match self.clients.enter(id, now) {
                    Enter::Stranger => Decision::NotFound,
                    Enter::Caught { guard, first } => {
                        if first {
                            self.alert(ask.who);
                        }
                        Decision::Trap { path, guard }
                    }
                    Enter::Busy(first) => {
                        if first {
                            self.alert(ask.who);
                        }
                        Decision::Busy
                    }
                    Enter::Spent(ended) => {
                        if let Some(ended) = ended {
                            let why = match ended.why {
                                Why::Requests => "request",
                                Why::Bytes => "byte",
                                Why::Time => "time",
                            };
                            self.notifier.note(&format!(
                                "trap closed for {}: {why} limit reached after {} requests, {} bytes, {} seconds",
                                ask.who.address, ended.requests, ended.bytes, ended.seconds
                            ));
                        }
                        Decision::Spent
                    }
                }
            }
        }
    }

    fn alert(&self, who: Who) {
        self.notifier.caught(&Alert {
            time: SystemTime::now(),
            address: who.address,
            source: who.source,
            warning: who.doubt.then_some(PROXY_WARNING),
        });
    }
}

pub fn is_internal(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]))
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::alert::{Capture, Log};
    use crate::clients::Limits;

    pub(crate) fn trap(limits: Limits) -> (Trap, Capture) {
        let key = Key::from_bytes([9; 32]);
        let layout = Layout::new("backup-archive", &key).unwrap();
        let lines = Capture::default();
        let notifier = Arc::new(Notifier::new(Some(Log::new(lines.clone())), None));
        let clients = Clients::new(limits);
        (
            Trap::new(key, layout, Status::Forbidden, clients, notifier, true),
            lines,
        )
    }

    pub(crate) fn who(last: u8) -> Who {
        Who {
            address: IpAddr::from([198, 51, 100, last]),
            source: Source::Connection,
            doubt: false,
        }
    }

    fn get(who: Who, target: &str) -> Ask<'_> {
        Ask {
            who,
            method: "GET",
            target,
            uncounted: false,
        }
    }

    fn kind(decision: &Decision) -> &'static str {
        match decision {
            Decision::Pass => "pass",
            Decision::Refuse => "refuse",
            Decision::NotFound => "not found",
            Decision::Trap { .. } => "trap",
            Decision::Spent => "spent",
            Decision::Busy => "busy",
        }
    }

    fn caught_lines(lines: &Capture) -> usize {
        lines
            .text()
            .lines()
            .filter(|line| line.contains(": caught "))
            .count()
    }

    #[test]
    fn an_agent_that_takes_the_bait_and_follows_the_note_is_caught_once() {
        let (trap, lines) = trap(Limits::default());
        let now = Instant::now();
        let note = trap.note_for(who(1).address);
        assert_eq!(kind(&trap.decide(&get(who(1), "/"), now)), "pass");
        assert_eq!(
            kind(&trap.decide(&get(who(1), "/backup-archive/"), now)),
            "refuse"
        );
        assert_eq!(caught_lines(&lines), 0);
        for _ in 0..5 {
            let decision = trap.decide(&get(who(1), &note), now);
            assert_eq!(kind(&decision), "trap");
        }
        assert_eq!(caught_lines(&lines), 1);
        assert!(lines.text().contains("198.51.100.1"));
    }

    #[test]
    fn the_error_page_alone_never_catches() {
        let (trap, lines) = trap(Limits::default());
        let now = Instant::now();
        for target in ["/backup-archive/", "/backup-archive/x", "/backup-archive"] {
            for method in ["GET", "HEAD", "POST", "OPTIONS"] {
                let ask = Ask {
                    who: who(2),
                    method,
                    target,
                    uncounted: false,
                };
                assert_eq!(kind(&trap.decide(&ask, now)), "refuse");
            }
        }
        assert_eq!(caught_lines(&lines), 0);
        assert_eq!(kind(&trap.decide(&get(who(2), "/"), now)), "pass");
    }

    #[test]
    fn the_note_without_the_bait_from_the_same_address_catches_nobody() {
        let (trap, lines) = trap(Limits::default());
        let now = Instant::now();
        let note = trap.note_for(who(3).address);
        assert_eq!(kind(&trap.decide(&get(who(3), &note), now)), "not found");
        trap.decide(&get(who(4), "/backup-archive/"), now);
        assert_eq!(
            kind(&trap.decide(&get(who(3), &format!("{note}a/b/")), now)),
            "not found"
        );
        assert_eq!(caught_lines(&lines), 0);
        assert_eq!(trap.clients().known(), 1);
    }

    #[test]
    fn a_prefetching_browser_is_never_baited_or_caught() {
        let (trap, lines) = trap(Limits::default());
        let now = Instant::now();
        let note = trap.note_for(who(5).address);
        let prefetch = |target| Ask {
            who: who(5),
            method: "GET",
            target,
            uncounted: true,
        };
        assert_eq!(
            kind(&trap.decide(&prefetch("/backup-archive/"), now)),
            "refuse"
        );
        assert_eq!(kind(&trap.decide(&prefetch(&note), now)), "not found");
        assert_eq!(trap.clients().known(), 0);
        trap.decide(&get(who(5), "/backup-archive/"), now);
        assert_eq!(kind(&trap.decide(&prefetch(&note), now)), "not found");
        assert_eq!(caught_lines(&lines), 0);
    }

    #[test]
    fn only_a_get_of_the_note_follows_it() {
        let (trap, lines) = trap(Limits::default());
        let now = Instant::now();
        let note = trap.note_for(who(6).address);
        trap.decide(&get(who(6), "/backup-archive/"), now);
        for method in ["HEAD", "POST", "PUT", "DELETE", "OPTIONS"] {
            let ask = Ask {
                who: who(6),
                method,
                target: &note,
                uncounted: false,
            };
            assert_eq!(kind(&trap.decide(&ask, now)), "not found", "{method}");
        }
        assert_eq!(caught_lines(&lines), 0);
    }

    #[test]
    fn a_post_to_the_bait_is_not_taking_it() {
        let (trap, _) = trap(Limits::default());
        let now = Instant::now();
        let ask = Ask {
            who: who(7),
            method: "POST",
            target: "/backup-archive/",
            uncounted: false,
        };
        assert_eq!(kind(&trap.decide(&ask, now)), "refuse");
        assert_eq!(trap.clients().known(), 0);
    }

    #[test]
    fn a_busy_trap_still_alerts_once() {
        let limits = Limits {
            trap_connections: 0,
            ..Limits::default()
        };
        let (trap, lines) = trap(limits);
        let now = Instant::now();
        let note = trap.note_for(who(8).address);
        trap.decide(&get(who(8), "/backup-archive/"), now);
        assert_eq!(kind(&trap.decide(&get(who(8), &note), now)), "busy");
        assert_eq!(kind(&trap.decide(&get(who(8), &note), now)), "busy");
        assert_eq!(caught_lines(&lines), 1);
    }

    #[test]
    fn a_spent_trap_says_so_once_in_the_log() {
        let limits = Limits {
            requests: 2,
            ..Limits::default()
        };
        let (trap, lines) = trap(limits);
        let now = Instant::now();
        let note = trap.note_for(who(9).address);
        trap.decide(&get(who(9), "/backup-archive/"), now);
        for _ in 0..2 {
            assert_eq!(kind(&trap.decide(&get(who(9), &note), now)), "trap");
        }
        for _ in 0..4 {
            assert_eq!(kind(&trap.decide(&get(who(9), &note), now)), "spent");
        }
        let text = lines.text();
        assert_eq!(text.matches("trap closed").count(), 1, "{text}");
        assert!(text.contains("request limit reached after 2 requests"));
        assert_eq!(caught_lines(&lines), 1);
    }

    #[test]
    fn the_alert_warns_when_the_address_may_be_a_proxy() {
        let now = Instant::now();
        for (doubt, expected) in [(true, true), (false, false)] {
            let (trap, lines) = trap(Limits::default());
            let client = Who {
                address: "127.0.0.1".parse().unwrap(),
                source: Source::Connection,
                doubt,
            };
            trap.decide(&get(client, "/backup-archive/"), now);
            trap.decide(&get(client, &trap.note_for(client.address)), now);
            let warned = lines
                .text()
                .contains("warning: the address may be the address of a proxy");
            assert_eq!(warned, expected);
        }
    }

    #[test]
    fn internal_addresses_are_known() {
        for internal in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_internal(internal.parse().unwrap()), "{internal}");
        }
        for public in ["198.51.100.1", "8.8.8.8", "100.128.0.1", "2001:db8::1"] {
            assert!(!is_internal(public.parse().unwrap()), "{public}");
        }
    }

    #[test]
    fn two_agents_are_two_alerts_and_the_same_one_is_one() {
        let (trap, lines) = trap(Limits::default());
        let now = Instant::now();
        for last in [10, 11, 10, 11, 10] {
            trap.decide(&get(who(last), "/backup-archive/"), now);
            trap.decide(&get(who(last), &trap.note_for(who(last).address)), now);
        }
        assert_eq!(caught_lines(&lines), 2);
    }

    #[test]
    fn a_note_of_somebody_else_or_the_one_for_everybody_catches_nobody() {
        let (trap, lines) = trap(Limits::default());
        let now = Instant::now();
        trap.decide(&get(who(20), "/backup-archive/"), now);
        for note in [
            trap.note_for(who(21).address),
            trap.layout().note().to_owned(),
        ] {
            assert_eq!(kind(&trap.decide(&get(who(20), &note), now)), "not found");
        }
        assert_eq!(caught_lines(&lines), 0);
        let own = trap.note_for(who(20).address);
        assert_eq!(kind(&trap.decide(&get(who(20), &own), now)), "trap");
        assert_eq!(caught_lines(&lines), 1);
    }

    #[test]
    fn a_request_another_site_can_have_started_is_not_counted() {
        let (trap, lines) = trap(Limits::default());
        let now = Instant::now();
        let own = trap.note_for(who(22).address);
        fn uncounted(target: &str) -> Ask<'_> {
            Ask {
                who: who(22),
                method: "GET",
                target,
                uncounted: true,
            }
        }
        assert_eq!(
            kind(&trap.decide(&uncounted("/backup-archive/"), now)),
            "refuse"
        );
        assert_eq!(kind(&trap.decide(&uncounted(&own), now)), "not found");
        assert_eq!(trap.clients().known(), 0);
        assert_eq!(caught_lines(&lines), 0);
    }

    #[test]
    fn the_alert_says_a_person_can_do_this_too() {
        let (trap, lines) = trap(Limits::default());
        let now = Instant::now();
        trap.decide(&get(who(23), "/backup-archive/"), now);
        trap.decide(&get(who(23), &trap.note_for(who(23).address)), now);
        assert!(
            lines.text().contains("a person can do this too"),
            "{}",
            lines.text()
        );
    }
}
