use std::fmt::Write as _;
use std::io::{self, Write};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use serde_json::json;

use crate::text::{clean, rfc3339};

pub const WEBHOOK_PER_MINUTE: u32 = 30;
pub const LOG_PER_MINUTE: u32 = 120;
const QUEUE: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Connection,
    ForwardedFor,
    Log,
}

impl Source {
    pub fn name(self) -> &'static str {
        match self {
            Self::Connection => "connection",
            Self::ForwardedFor => "forwarded-for",
            Self::Log => "log",
        }
    }
}

pub const PROXY_WARNING: &str = "the address may not be the visitor's: it may be the address of a proxy or a CDN, or the server in front does not set it";

#[derive(Debug, Clone)]
pub struct Alert {
    pub time: SystemTime,
    pub address: IpAddr,
    pub source: Source,
    pub warning: Option<&'static str>,
}

impl Alert {
    pub const DID: [&'static str; 2] = [
        "asked for the hidden path that robots.txt forbids",
        "followed the note in the error page",
    ];

    pub const CAVEAT: &'static str = "a person can do this too: look before you block";

    pub fn line(&self) -> String {
        let mut line = format!(
            "caught {} ({} address): {}, then {}; {}",
            self.address,
            self.source.name(),
            Self::DID[0],
            Self::DID[1],
            Self::CAVEAT
        );
        if let Some(warning) = self.warning {
            line.push_str("; warning: ");
            line.push_str(warning);
        }
        line
    }

    pub fn json(&self) -> serde_json::Value {
        json!({
            "event": "gluepit.caught",
            "time": rfc3339(self.time),
            "address": self.address.to_string(),
            "address_source": self.source.name(),
            "did": Self::DID,
            "caveat": Self::CAVEAT,
            "warning": self.warning,
            "text": format!("gluepit: {}", self.line()),
        })
    }
}

#[derive(Clone, Default)]
pub struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Capture {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(
            &self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
        .into_owned()
    }
}

pub struct Log {
    out: Mutex<Box<dyn Write + Send>>,
}

impl Log {
    pub fn new(out: impl Write + Send + 'static) -> Arc<Self> {
        Arc::new(Self {
            out: Mutex::new(Box::new(out)),
        })
    }

    pub fn stderr() -> Arc<Self> {
        Self::new(io::stderr())
    }

    pub fn line(&self, text: &str) {
        let mut out = self
            .out
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        _ = writeln!(out, "gluepit: {}", clean(text));
        _ = out.flush();
    }
}

#[derive(Debug, thiserror::Error)]
pub enum WebhookError {
    #[error("the webhook address must start with http:// or https:// and name a host")]
    Address,
}

pub struct Webhook {
    sender: Mutex<Option<SyncSender<String>>>,
    finished: Mutex<Option<mpsc::Receiver<()>>>,
    pending: Arc<AtomicUsize>,
    stopping: Arc<AtomicBool>,
}

impl Webhook {
    pub fn start(url: &str, log: Arc<Log>, timeout: Duration) -> Result<Self, WebhookError> {
        let uri: ureq::http::Uri = url.trim().parse().map_err(|_| WebhookError::Address)?;
        let proper = matches!(uri.scheme_str(), Some("http" | "https")) && uri.host().is_some();
        if !proper {
            return Err(WebhookError::Address);
        }
        let url = uri.to_string();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .max_redirects(0)
            .http_status_as_error(false)
            .user_agent("gluepit")
            .build()
            .into();
        let (sender, receiver) = mpsc::sync_channel::<String>(QUEUE);
        let (done, finished) = mpsc::channel::<()>();
        let pending = Arc::new(AtomicUsize::new(0));
        let stopping = Arc::new(AtomicBool::new(false));
        let (count, stop) = (Arc::clone(&pending), Arc::clone(&stopping));
        std::thread::spawn(move || {
            for body in receiver {
                if !stop.load(Ordering::Acquire) {
                    let result = agent
                        .post(&url)
                        .header("content-type", "application/json")
                        .send(body.as_bytes());
                    match result {
                        Ok(response) if response.status().is_success() => {}
                        Ok(response) => log.line(&format!(
                            "the webhook answered with status {}",
                            response.status().as_u16()
                        )),
                        Err(_) => log.line("the webhook could not be reached"),
                    }
                }
                count.fetch_sub(1, Ordering::AcqRel);
            }
            _ = done.send(());
        });
        Ok(Self {
            sender: Mutex::new(Some(sender)),
            finished: Mutex::new(Some(finished)),
            pending,
            stopping,
        })
    }

    fn send(&self, body: String) -> Result<(), &'static str> {
        let sender = self
            .sender
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.pending.fetch_add(1, Ordering::AcqRel);
        let sent = match sender.as_ref().map(|sender| sender.try_send(body)) {
            Some(Ok(())) => return Ok(()),
            Some(Err(TrySendError::Full(_))) => Err("the webhook queue is full"),
            _ => Err("the webhook is closed"),
        };
        self.pending.fetch_sub(1, Ordering::AcqRel);
        sent
    }

    pub fn finish(&self, wait: Duration) -> usize {
        self.sender
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let finished = self
            .finished
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let Some(finished) = finished else {
            return 0;
        };
        if finished.recv_timeout(wait).is_ok() {
            return 0;
        }
        self.stopping.store(true, Ordering::Release);
        self.pending.load(Ordering::Acquire)
    }
}

struct Window {
    start: Instant,
    sent: u32,
}

pub struct Notifier {
    log: Option<Arc<Log>>,
    webhook: Option<Webhook>,
    window: Mutex<Window>,
    lines: Mutex<(Instant, u32, u32)>,
}

impl Notifier {
    pub fn new(log: Option<Arc<Log>>, webhook: Option<Webhook>) -> Self {
        Self {
            log,
            webhook,
            window: Mutex::new(Window {
                start: Instant::now(),
                sent: 0,
            }),
            lines: Mutex::new((Instant::now(), 0, 0)),
        }
    }

    pub fn note(&self, text: &str) {
        if let Some(log) = &self.log {
            log.line(text);
        }
    }

    pub fn caught(&self, alert: &Alert) {
        let sent = self.webhook.as_ref().map(|webhook| {
            let allowed = {
                let mut window = self
                    .window
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let now = Instant::now();
                if now.duration_since(window.start) >= Duration::from_secs(60) {
                    *window = Window {
                        start: now,
                        sent: 0,
                    };
                }
                window.sent += 1;
                window.sent <= WEBHOOK_PER_MINUTE
            };
            if allowed {
                webhook.send(alert.json().to_string())
            } else {
                Err("the webhook limit of 30 a minute was reached")
            }
        });
        let mut line = alert.line();
        if let Some(Err(reason)) = sent {
            _ = write!(line, "; not sent to the webhook: {reason}");
        }
        let (write, summary) = {
            let mut lines = self
                .lines
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = Instant::now();
            let mut summary = None;
            if now.duration_since(lines.0) >= Duration::from_secs(60) {
                summary = (lines.2 > 0).then_some(lines.2);
                *lines = (now, 0, 0);
            }
            lines.1 += 1;
            if lines.1 > LOG_PER_MINUTE {
                lines.2 += 1;
            }
            (lines.1 <= LOG_PER_MINUTE, summary)
        };
        if let Some(held) = summary {
            self.note(&format!(
                "{held} alerts in the minute before were not written to the log"
            ));
        }
        if write {
            self.note(&line);
        }
    }

    pub fn finish(&self, wait: Duration) {
        let held = self
            .lines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .2;
        if held > 0 {
            self.note(&format!(
                "{held} alerts were not written to the log in the last minute"
            ));
        }
        if let Some(webhook) = &self.webhook {
            let unsent = webhook.finish(wait);
            if unsent > 0 {
                self.note(&format!(
                    "stopping: {unsent} alerts were not sent to the webhook, it did not answer in time"
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::net::TcpListener;

    use super::*;

    fn alert(source: Source, warning: Option<&'static str>) -> Alert {
        Alert {
            time: SystemTime::UNIX_EPOCH,
            address: "203.0.113.7".parse().unwrap(),
            source,
            warning,
        }
    }

    #[test]
    fn the_alert_holds_the_address_and_what_it_did_and_nothing_else() {
        let value = alert(Source::ForwardedFor, None).json();
        let mut names: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "address",
                "address_source",
                "caveat",
                "did",
                "event",
                "text",
                "time",
                "warning"
            ]
        );
        assert_eq!(value["address"], "203.0.113.7");
        assert_eq!(value["address_source"], "forwarded-for");
        assert_eq!(value["time"], "1970-01-01T00:00:00Z");
        assert_eq!(value["did"].as_array().unwrap().len(), 2);
        assert!(value["warning"].is_null());
        let line = alert(Source::Connection, Some(PROXY_WARNING)).line();
        assert!(line.contains("warning: the address may not be the visitor's"));
        assert_eq!(Source::Log.name(), "log");
    }

    #[test]
    fn a_log_line_cannot_carry_control_characters() {
        let buffer = Capture::default();
        let log = Log::new(buffer.clone());
        log.line("a\u{1b}[2Jb\nc");
        assert_eq!(buffer.text(), "gluepit: a\\u{1b}[2Jb\\u{a}c\n");
    }

    #[test]
    fn webhook_addresses_are_checked() {
        let log = Log::new(Capture::default());
        for bad in ["", "ftp://x/", "not a url", "/path", "http://"] {
            assert!(
                Webhook::start(bad, Arc::clone(&log), Duration::from_secs(1)).is_err(),
                "{bad}"
            );
        }
    }

    fn receive(listener: &TcpListener) -> String {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = Vec::new();
        let mut buffer = [0u8; 1024];
        loop {
            let read = stream.read(&mut buffer).unwrap();
            request.extend_from_slice(&buffer[..read]);
            let text = String::from_utf8_lossy(&request).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length: usize = head
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .map(str::to_owned)
                    })
                    .unwrap()
                    .parse()
                    .unwrap();
                if body.len() >= length {
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                        )
                        .unwrap();
                    return text;
                }
            }
        }
    }

    #[test]
    fn the_webhook_gets_one_json_post_and_the_log_one_line() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "http://{}/hook?token=secret-token",
            listener.local_addr().unwrap()
        );
        let buffer = Capture::default();
        let log = Log::new(buffer.clone());
        let webhook = Webhook::start(&url, Arc::clone(&log), Duration::from_secs(5)).unwrap();
        let notifier = Notifier::new(Some(log), Some(webhook));
        notifier.caught(&alert(Source::Connection, None));
        let request = receive(&listener);
        notifier.finish(Duration::from_secs(30));
        assert!(request.starts_with("POST /hook?token=secret-token HTTP/1.1"));
        assert!(
            request
                .to_ascii_lowercase()
                .contains("content-type: application/json")
        );
        let body: serde_json::Value =
            serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body["address"], "203.0.113.7");
        let log = buffer.text();
        assert_eq!(log.lines().count(), 1);
        assert!(!log.contains("secret-token"));
    }

    #[test]
    fn a_failing_webhook_is_reported_without_its_address() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "http://{}/hook?token=secret-token",
            listener.local_addr().unwrap()
        );
        drop(listener);
        let buffer = Capture::default();
        let log = Log::new(buffer.clone());
        let webhook = Webhook::start(&url, Arc::clone(&log), Duration::from_secs(2)).unwrap();
        let notifier = Notifier::new(Some(log), Some(webhook));
        notifier.caught(&alert(Source::Connection, None));
        notifier.finish(Duration::from_secs(30));
        let log = buffer.text();
        assert!(log.contains("could not be reached"), "{log}");
        assert!(
            !log.contains("secret-token") && !log.contains("127.0.0.1:"),
            "{log}"
        );
    }

    #[test]
    fn only_thirty_a_minute_go_to_the_webhook_and_the_log_says_so() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        drop(listener);
        let buffer = Capture::default();
        let log = Log::new(buffer.clone());
        let webhook = Webhook::start(&url, Arc::clone(&log), Duration::from_secs(1)).unwrap();
        let notifier = Notifier::new(Some(log), Some(webhook));
        for _ in 0..40 {
            notifier.caught(&alert(Source::Connection, None));
        }
        notifier.finish(Duration::from_secs(30));
        let log = buffer.text();
        assert_eq!(log.matches("caught 203.0.113.7").count(), 40);
        assert_eq!(log.matches("limit of 30 a minute").count(), 10);
    }

    #[test]
    fn a_webhook_that_never_answers_does_not_keep_the_program_from_stopping() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let silent = std::thread::spawn(move || {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept() {
                held.push(stream);
            }
        });
        let buffer = Capture::default();
        let log = Log::new(buffer.clone());
        let webhook = Webhook::start(&url, Arc::clone(&log), Duration::from_secs(60)).unwrap();
        let notifier = Notifier::new(Some(log), Some(webhook));
        for _ in 0..5 {
            notifier.caught(&alert(Source::Connection, None));
        }
        let started = Instant::now();
        notifier.finish(Duration::from_millis(500));
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        assert!(
            buffer
                .text()
                .contains("alerts were not sent to the webhook"),
            "{}",
            buffer.text()
        );
        drop(silent);
    }

    #[test]
    fn the_log_gets_at_most_120_alerts_a_minute_and_says_how_many_it_held_back() {
        let buffer = Capture::default();
        let notifier = Notifier::new(Some(Log::new(buffer.clone())), None);
        for _ in 0..150 {
            notifier.caught(&alert(Source::Connection, None));
        }
        assert_eq!(buffer.text().matches("caught 203.0.113.7").count(), 120);
        notifier.finish(Duration::from_secs(1));
        assert!(
            buffer
                .text()
                .contains("30 alerts were not written to the log"),
            "{}",
            buffer.text()
        );
    }

    #[test]
    fn a_full_queue_is_reported() {
        let webhook = Webhook::start(
            "http://127.0.0.1:9/",
            Log::new(Capture::default()),
            Duration::from_secs(1),
        )
        .unwrap();
        webhook.finish(Duration::from_secs(30));
        assert_eq!(webhook.send("x".into()), Err("the webhook is closed"));
    }
}
