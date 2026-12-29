use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gluepit::alert::{Capture, Log, Notifier};
use gluepit::clients::{Clients, Limits};
use gluepit::key::Key;
use gluepit::page::Status;
use gluepit::peer::{Cidr, Proxies};
use gluepit::route::Layout;
use gluepit::server::{self, Settings};
use gluepit::trap::Trap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

pub(crate) const KEY: [u8; 32] = [1; 32];

#[derive(Debug)]
pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl Reply {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub(crate) fn all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect()
    }

    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

pub(crate) fn parse_reply(raw: &[u8]) -> Reply {
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("no end of head");
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.lines();
    let status = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers: Vec<(String, String)> = lines
        .map(|line| {
            let (name, value) = line.split_once(':').unwrap();
            (name.trim().to_owned(), value.trim().to_owned())
        })
        .collect();
    let mut body = raw[split + 4..].to_vec();
    let chunked = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding") && value.contains("chunked")
    });
    if chunked {
        let mut decoded = Vec::new();
        let mut rest = &body[..];
        while let Some(end) = rest.windows(2).position(|window| window == b"\r\n") {
            let size = usize::from_str_radix(std::str::from_utf8(&rest[..end]).unwrap().trim(), 16)
                .unwrap_or(0);
            rest = &rest[end + 2..];
            if size == 0 || rest.len() < size {
                decoded.extend_from_slice(&rest[..rest.len().min(size)]);
                break;
            }
            decoded.extend_from_slice(&rest[..size]);
            rest = rest.get(size + 2..).unwrap_or(&[]);
        }
        body = decoded;
    }
    Reply {
        status,
        headers,
        body,
    }
}

pub(crate) async fn send(addr: SocketAddr, raw: &[u8]) -> Reply {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(raw).await.unwrap();
    let mut buffer = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut buffer))
        .await
        .expect("no end of reply")
        .ok();
    parse_reply(&buffer)
}

pub(crate) async fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Reply {
    let mut raw = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        raw.push_str("Host: example.test\r\n");
    }
    for (name, value) in headers {
        _ = write!(raw, "{name}: {value}\r\n");
    }
    raw.push_str("\r\n");
    send(addr, raw.as_bytes()).await
}

pub(crate) async fn try_status(addr: SocketAddr, path: &str) -> Option<u16> {
    let mut stream = TcpStream::connect(addr).await.ok()?;
    let raw = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    stream.write_all(raw.as_bytes()).await.ok()?;
    let mut buffer = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buffer))
        .await
        .ok()?
        .ok();
    let text = String::from_utf8_lossy(&buffer).into_owned();
    text.split(' ').nth(1)?.parse().ok()
}

pub(crate) async fn get(addr: SocketAddr, path: &str) -> Reply {
    request(addr, "GET", path, &[]).await
}

pub(crate) struct Setup {
    pub(crate) upstream: Option<SocketAddr>,
    pub(crate) limits: Limits,
    pub(crate) drip: Duration,
    pub(crate) trusted: Vec<&'static str>,
    pub(crate) header: Option<&'static str>,
    pub(crate) status: Status,
    pub(crate) header_timeout: Duration,
    pub(crate) per_address: usize,
    pub(crate) connections: usize,
    pub(crate) bait: &'static str,
    pub(crate) upstream_timeout: Duration,
    pub(crate) response_time: Duration,
    pub(crate) body_window: Duration,
    pub(crate) body_min_rate: u64,
    pub(crate) write_timeout: Duration,
    pub(crate) write_timeout_crowded: Duration,
    pub(crate) require_mark: bool,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            upstream: None,
            limits: Limits::default(),
            drip: Duration::ZERO,
            trusted: Vec::new(),
            header: None,
            status: Status::Forbidden,
            header_timeout: Duration::from_secs(10),
            per_address: 128,
            connections: 4096,
            bait: "/backup-archive/",
            upstream_timeout: Duration::from_secs(120),
            response_time: Duration::from_secs(60),
            body_window: Duration::from_secs(30),
            body_min_rate: 512,
            write_timeout: Duration::from_mins(15),
            write_timeout_crowded: Duration::from_secs(60),
            require_mark: false,
        }
    }
}

pub(crate) struct Site {
    pub(crate) addr: SocketAddr,
    pub(crate) trap: Arc<Trap>,
    pub(crate) log: Capture,
    stop: Option<oneshot::Sender<()>>,
    handle: Option<JoinHandle<std::io::Result<()>>>,
}

impl Site {
    pub(crate) async fn start(setup: Setup) -> Self {
        let key = Key::from_bytes(KEY);
        let layout = Layout::new(setup.bait, &key).unwrap();
        let mark = setup.require_mark.then(|| layout.front_mark());
        let log = Capture::default();
        let notifier = Arc::new(Notifier::new(Some(Log::new(log.clone())), None));
        let trap = Arc::new(Trap::new(
            key,
            layout,
            setup.status,
            Clients::new(setup.limits),
            notifier,
            true,
        ));
        let trusted: Vec<Cidr> = setup
            .trusted
            .iter()
            .map(|text| text.parse().unwrap())
            .collect();
        let settings = Settings {
            upstream: setup.upstream.map(|addr| addr.to_string()),
            proxies: Proxies {
                trusted,
                header: setup.header.map(str::to_owned),
                marker: mark,
            },
            drip: setup.drip,
            header_timeout: setup.header_timeout,
            connections: setup.connections,
            connections_per_address: setup.per_address,
            upstream_timeout: setup.upstream_timeout,
            response_time: setup.response_time,
            body_window: setup.body_window,
            body_min_rate: setup.body_min_rate,
            write_timeout: setup.write_timeout,
            write_timeout_crowded: setup.write_timeout_crowded,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let handle = tokio::spawn(server::run(
            listener,
            Arc::clone(&trap),
            settings,
            None,
            async move {
                _ = stopped.await;
            },
        ));
        Self {
            addr,
            trap,
            log,
            stop: Some(stop),
            handle: Some(handle),
        }
    }

    pub(crate) fn mark(&self) -> String {
        self.trap.layout().front_mark()
    }

    pub(crate) fn alerts(&self) -> Vec<String> {
        self.log
            .text()
            .lines()
            .filter(|line| line.contains(": caught "))
            .map(str::to_owned)
            .collect()
    }

    pub(crate) fn note(&self) -> String {
        self.note_for("127.0.0.1")
    }

    pub(crate) fn note_for(&self, address: &str) -> String {
        self.trap.note_for(address.parse().unwrap())
    }

    pub(crate) async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            _ = stop.send(());
        }
        if let Some(handle) = self.handle.take() {
            tokio::time::timeout(Duration::from_secs(15), handle)
                .await
                .expect("no stop")
                .unwrap()
                .unwrap();
        }
    }
}

pub(crate) struct Seen {
    pub(crate) head: String,
    pub(crate) body: Vec<u8>,
}

pub(crate) struct Upstream {
    pub(crate) addr: SocketAddr,
    pub(crate) seen: Arc<Mutex<Vec<Seen>>>,
}

impl Upstream {
    pub(crate) fn paths(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|seen| {
                seen.head
                    .lines()
                    .next()
                    .unwrap()
                    .split(' ')
                    .nth(1)
                    .unwrap()
                    .to_owned()
            })
            .collect()
    }

    pub(crate) async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(upstream_connection(stream, Arc::clone(&record)));
            }
        });
        Self { addr, seen }
    }
}

pub(crate) const SITE_PAGE: &str = "<html><body>the real site</body></html>";

async fn upstream_connection(mut stream: TcpStream, seen: Arc<Mutex<Vec<Seen>>>) {
    let mut buffer = Vec::new();
    loop {
        let split = loop {
            if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                break position;
            }
            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            }
        };
        let head = String::from_utf8_lossy(&buffer[..split]).into_owned();
        if answers_early_or_never(&mut stream, &head).await {
            return;
        }
        let length: usize = head
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .map(|value| value.trim().parse().unwrap())
            })
            .unwrap_or(0);
        while buffer.len() < split + 4 + length {
            let mut chunk = vec![0u8; 65536];
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            }
        }
        let body = buffer[split + 4..split + 4 + length].to_vec();
        buffer.drain(..split + 4 + length);
        let path = head
            .lines()
            .next()
            .unwrap()
            .split(' ')
            .nth(1)
            .unwrap()
            .to_owned();
        seen.lock().unwrap().push(Seen {
            head: head.clone(),
            body: body.clone(),
        });
        let sent = match path.split('?').next().unwrap() {
            "/robots.txt" => {
                let text = "User-agent: *\nDisallow: /backup-archive/\n";
                stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{text}", text.len()).as_bytes()).await
            }
            "/" => {
                let page = format!("<html><body>the real site{}</body></html>", gluepit::page::hidden_link(&Layout::new("/backup-archive/", &Key::from_bytes(KEY)).unwrap()));
                stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{page}", page.len()).as_bytes()).await
            }
            "/echo" => stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{head}", head.len()).as_bytes()).await,
            "/post" => {
                let text = format!("got {} bytes", body.len());
                stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{text}", text.len()).as_bytes()).await
            }
            "/cookies" => stream.write_all(b"HTTP/1.1 201 Created\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2; Path=/\r\nX-Custom: yes\r\nContent-Length: 2\r\n\r\nok").await,
            "/redirect" => stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n").await,
            "/missing" => stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\ngone").await,
            "/error" => stream.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\n\r\nbad").await,
            "/chunked" => stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n").await,
            "/big" | "/huge" => {
                let size = if path == "/huge" { 128 * 1024 * 1024 } else { 5 * 1024 * 1024 };
                let mut result = stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n").as_bytes()).await;
                let block = vec![b'x'; 65536];
                for _ in 0..size / block.len() {
                    if result.is_err() {
                        break;
                    }
                    result = stream.write_all(&block).await;
                }
                result
            }
            "/ws" => {
                if stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").await.is_err() {
                    return;
                }
                let mut chunk = [0u8; 1024];
                loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            if stream.write_all(&chunk[..read]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            }
            _ => stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nfine\r\n").await,
        };
        if sent.is_err() {
            return;
        }
    }
}

async fn answers_early_or_never(stream: &mut TcpStream, head: &str) -> bool {
    let path = head.lines().next().unwrap().split(' ').nth(1).unwrap();
    match path {
        "/early" => {
            _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nearly",
                )
                .await;
        }
        "/hang" => {}
        _ => return false,
    }
    tokio::time::sleep(Duration::from_secs(30)).await;
    true
}
