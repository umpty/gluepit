use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::alert::Log;
use crate::clients::{ClientId, Guard};
use crate::page::{self, Status};
use crate::peer::Proxies;
use crate::trap::{Ask, Decision, Trap};

const LOCKED_DOWN: &str = "default-src 'none'; frame-ancestors 'none'";

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = BoxBody<Bytes, BoxError>;

#[derive(Debug, Clone)]
pub struct Settings {
    pub upstream: Option<String>,
    pub proxies: Proxies,
    pub drip: Duration,
    pub header_timeout: Duration,
    pub upstream_timeout: Duration,
    pub response_time: Duration,
    pub connections: usize,
    pub connections_per_address: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            upstream: None,
            proxies: Proxies::default(),
            drip: Duration::from_millis(200),
            header_timeout: Duration::from_secs(10),
            upstream_timeout: Duration::from_secs(120),
            response_time: Duration::from_secs(60),
            connections: 4096,
            connections_per_address: 128,
        }
    }
}

struct Gate {
    total: AtomicUsize,
    maximum: usize,
    per_address: Mutex<HashMap<ClientId, usize>>,
    maximum_per_address: usize,
}

struct Permit {
    gate: Arc<Gate>,
    address: Option<ClientId>,
}

impl Gate {
    fn admit(self: &Arc<Self>, peer: IpAddr, exempt: bool) -> Option<Permit> {
        let taken = self
            .total
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < self.maximum).then_some(count + 1)
            });
        taken.ok()?;
        let mut permit = Permit {
            gate: Arc::clone(self),
            address: None,
        };
        if exempt {
            return Some(permit);
        }
        let id = ClientId::new(peer);
        let mut table = self
            .per_address
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = table.entry(id).or_insert(0);
        if *count >= self.maximum_per_address {
            return None;
        }
        *count += 1;
        permit.address = Some(id);
        Some(permit)
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.gate.total.fetch_sub(1, Ordering::AcqRel);
        if let Some(id) = self.address {
            let mut table = self
                .gate
                .per_address
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(count) = table.get_mut(&id) {
                *count -= 1;
                if *count == 0 {
                    table.remove(&id);
                }
            }
        }
    }
}

struct State {
    trap: Arc<Trap>,
    settings: Settings,
    upstream: Option<Uri>,
    client: Client<HttpConnector, Incoming>,
    log: Option<Arc<Log>>,
}

pub fn parse_upstream(text: &str) -> Result<String, String> {
    let bad = |reason: &str| {
        format!("the upstream {text:?} {reason}: write it as host:port, for example 127.0.0.1:3000")
    };
    if text.contains("://") || text.contains('/') {
        return Err(bad(
            "must not have a scheme or a path, gluepit speaks plain http to it",
        ));
    }
    let authority: hyper::http::uri::Authority =
        text.parse().map_err(|_| bad("is not an address"))?;
    if authority.port_u16().is_none() || authority.host().is_empty() || text.contains('@') {
        return Err(bad("needs a port and no login"));
    }
    Ok(authority.to_string())
}

pub async fn run(
    listener: TcpListener,
    trap: Arc<Trap>,
    settings: Settings,
    log: Option<Arc<Log>>,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let upstream = settings
        .upstream
        .as_deref()
        .map(|text| format!("http://{text}").parse::<Uri>())
        .transpose()
        .map_err(io::Error::other)?;
    let mut connector = HttpConnector::new();
    connector.set_connect_timeout(Some(Duration::from_secs(5)));
    connector.set_nodelay(true);
    connector.enforce_http(true);
    let client = Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(64)
        .pool_timer(TokioTimer::new())
        .build(connector);
    let gate = Arc::new(Gate {
        total: AtomicUsize::new(0),
        maximum: settings.connections,
        per_address: Mutex::new(HashMap::new()),
        maximum_per_address: settings.connections_per_address,
    });
    let state = Arc::new(State {
        trap,
        settings,
        upstream,
        client,
        log,
    });
    let (stop, stopped) = watch::channel(false);
    let mut tasks = JoinSet::new();
    let mut shutdown = std::pin::pin!(shutdown);
    let mut last_complaint: Option<Instant> = None;
    loop {
        while tasks.try_join_next().is_some() {}
        let (stream, peer) = tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok(pair) => pair,
                Err(error) => {
                    let quiet = last_complaint.is_some_and(|at: Instant| at.elapsed() < Duration::from_secs(10));
                    if let (Some(log), false) = (&state.log, quiet) {
                        log.line(&format!("accept failed: {error}"));
                        last_complaint = Some(Instant::now());
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let exempt = state.settings.proxies.trusts(peer.ip());
        let Some(permit) = gate.admit(peer.ip(), exempt) else {
            continue;
        };
        _ = stream.set_nodelay(true);
        let service_state = Arc::clone(&state);
        let service = service_fn(move |request| {
            let state = Arc::clone(&service_state);
            async move { Ok::<_, Infallible>(handle(request, peer, &state).await) }
        });
        let mut builder = http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(state.settings.header_timeout)
            .max_buf_size(32 * 1024)
            .half_close(false);
        let connection = builder
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades();
        let mut stopped = stopped.clone();
        tasks.spawn(async move {
            let mut connection = std::pin::pin!(connection);
            tokio::select! {
                _ = connection.as_mut() => {}
                _ = stopped.changed() => {
                    connection.as_mut().graceful_shutdown();
                    _ = connection.await;
                }
            }
            drop(permit);
        });
    }
    drop(listener);
    _ = stop.send(true);
    _ = tokio::time::timeout(Duration::from_secs(10), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

fn full(text: impl Into<Bytes>) -> Body {
    Full::new(text.into())
        .map_err(|never| -> BoxError { match never {} })
        .boxed()
}

fn respond(status: StatusCode, kind: &'static str, body: impl Into<Bytes>) -> Response<Body> {
    let body = body.into();
    let mut response = Response::new(full(body.clone()));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(LOCKED_DOWN),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
    response
}

fn plain(status: StatusCode, text: &'static str) -> Response<Body> {
    respond(status, "text/plain; charset=utf-8", text)
}

fn closing(mut response: Response<Body>) -> Response<Body> {
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

fn is_prefetch(headers: &HeaderMap) -> bool {
    let says = |name: &str, words: &[&str]| {
        headers.get_all(name).iter().any(|value| {
            value.to_str().is_ok_and(|text| {
                let text = text.to_ascii_lowercase();
                words.iter().any(|word| text.contains(word))
            })
        })
    };
    says("sec-purpose", &["prefetch", "prerender", "preview"])
        || says("purpose", &["prefetch", "prerender", "preview"])
        || says("x-purpose", &["preview"])
        || says("x-moz", &["prefetch"])
}

async fn handle(
    request: Request<Incoming>,
    peer: SocketAddr,
    state: &Arc<State>,
) -> Response<Body> {
    let who = state.settings.proxies.resolve(peer.ip(), request.headers());
    let target = request.uri().path_and_query().map_or_else(
        || request.uri().path().to_owned(),
        |pq| pq.as_str().to_owned(),
    );
    let ask = Ask {
        who,
        method: request.method().as_str(),
        target: &target,
        prefetch: is_prefetch(request.headers()),
    };
    match state.trap.decide(&ask, Instant::now()) {
        Decision::Pass => match &state.upstream {
            Some(upstream) => forward(state, upstream, request, peer.ip()).await,
            None => plain(StatusCode::NOT_FOUND, "Not found\n"),
        },
        Decision::Refuse => {
            let status = state.trap.status();
            let mut response = respond(
                StatusCode::from_u16(status.code()).unwrap_or(StatusCode::FORBIDDEN),
                "text/html; charset=utf-8",
                state.trap.error_page(),
            );
            if status == Status::Unauthorized {
                response.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static("Basic realm=\"archive\""),
                );
            }
            response
        }
        Decision::NotFound => plain(StatusCode::NOT_FOUND, "Not found\n"),
        Decision::Spent => closing(plain(StatusCode::FORBIDDEN, "403 Forbidden\n")),
        Decision::Busy => {
            let mut response = closing(plain(StatusCode::SERVICE_UNAVAILABLE, "Try again later\n"));
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("30"));
            response
        }
        Decision::Trap { path, guard } => {
            if path.ends_with('/') {
                closing(trap_page(state, &path, guard))
            } else {
                drop(guard);
                let mut response = closing(plain(StatusCode::MOVED_PERMANENTLY, ""));
                if let Ok(location) = HeaderValue::from_str(&page::encode_path(&format!("{path}/")))
                {
                    response.headers_mut().insert(header::LOCATION, location);
                }
                response
            }
        }
    }
}

fn trap_page(state: &State, path: &str, guard: Guard) -> Response<Body> {
    let chunks = page::listing(state.trap.key(), path);
    let drip = state.settings.drip;
    let deadline = Instant::now() + state.settings.response_time;
    let stream =
        futures_util::stream::unfold((chunks, guard), move |(mut chunks, guard)| async move {
            let chunk = chunks.next()?;
            tokio::time::sleep(drip).await;
            if Instant::now() >= deadline || !guard.allow(chunk.len()) {
                return None;
            }
            Some((Ok::<_, BoxError>(Frame::data(chunk)), (chunks, guard)))
        });
    let mut response = Response::new(BodyExt::boxed(StreamBody::new(stream)));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(LOCKED_DOWN),
    );
    response
}

const HOP_BY_HOP: [&str; 7] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
];

fn wants_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(header::UPGRADE)
        && headers.get_all(header::CONNECTION).iter().any(|value| {
            value.to_str().is_ok_and(|text| {
                text.split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
            })
        })
}

fn strip_hop_by_hop(headers: &mut HeaderMap, keep_upgrade: bool) {
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|text| text.split(','))
        .filter_map(|token| HeaderName::from_bytes(token.trim().as_bytes()).ok())
        .collect();
    for name in listed {
        if !(keep_upgrade && name == header::UPGRADE) {
            headers.remove(name);
        }
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
    if keep_upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    } else {
        headers.remove(header::UPGRADE);
    }
}

async fn forward(
    state: &Arc<State>,
    upstream: &Uri,
    mut request: Request<Incoming>,
    peer: IpAddr,
) -> Response<Body> {
    let upgrade = wants_upgrade(request.headers());
    let client_upgrade = upgrade.then(|| hyper::upgrade::on(&mut request));
    let (mut parts, body) = request.into_parts();
    let mut chain = String::new();
    if state.settings.proxies.trusts(peer) {
        for value in parts.headers.get_all("x-forwarded-for") {
            if let Ok(text) = value.to_str() {
                chain.push_str(text);
                chain.push_str(", ");
            }
        }
    }
    chain.push_str(&peer.to_string());
    parts.headers.remove("x-forwarded-for");
    if let Ok(value) = HeaderValue::from_str(&chain) {
        parts.headers.insert("x-forwarded-for", value);
    }
    strip_hop_by_hop(&mut parts.headers, upgrade);
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", hyper::http::uri::PathAndQuery::as_str);
    let Ok(uri) = Uri::builder()
        .scheme("http")
        .authority(
            upstream
                .authority()
                .cloned()
                .unwrap_or_else(|| hyper::http::uri::Authority::from_static("127.0.0.1:1")),
        )
        .path_and_query(path)
        .build()
    else {
        return plain(StatusCode::BAD_REQUEST, "Bad request\n");
    };
    let mut outgoing = Request::new(body);
    *outgoing.method_mut() = if parts.method == Method::CONNECT {
        Method::GET
    } else {
        parts.method
    };
    *outgoing.uri_mut() = uri;
    *outgoing.headers_mut() = parts.headers;
    let answer = tokio::time::timeout(
        state.settings.upstream_timeout,
        state.client.request(outgoing),
    )
    .await;
    let mut answer = match answer {
        Ok(Ok(answer)) => answer,
        Ok(Err(_)) => return plain(StatusCode::BAD_GATEWAY, "Bad gateway\n"),
        Err(_) => return plain(StatusCode::GATEWAY_TIMEOUT, "Gateway timeout\n"),
    };
    let switching = upgrade && answer.status() == StatusCode::SWITCHING_PROTOCOLS;
    let upstream_upgrade = switching.then(|| hyper::upgrade::on(&mut answer));
    let (mut parts, body) = answer.into_parts();
    strip_hop_by_hop(&mut parts.headers, switching);
    if let (Some(client), Some(server)) = (client_upgrade, upstream_upgrade) {
        tokio::spawn(async move {
            if let (Ok(client), Ok(server)) = (client.await, server.await) {
                let (mut client, mut server) = (TokioIo::new(client), TokioIo::new(server));
                _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            }
        });
    }
    let body = body
        .map_err(|error| -> BoxError { Box::new(error) })
        .boxed();
    Response::from_parts(parts, body)
}

pub fn connection_room(wanted: usize, limits: &str) -> (usize, Option<u64>) {
    let soft = limits.lines().find_map(|line| {
        let rest = line.strip_prefix("Max open files")?;
        rest.split_whitespace().next()?.parse::<u64>().ok()
    });
    match soft {
        Some(soft) if soft < wanted as u64 + 64 => (
            usize::try_from(soft.saturating_sub(64))
                .unwrap_or(0)
                .max(16),
            Some(soft),
        ),
        _ => (wanted, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_connection_limit_stays_below_the_open_file_limit() {
        let limits =
            "Max cpu time   unlimited unlimited seconds\nMax open files   1024   524288   files\n";
        assert_eq!(connection_room(4096, limits), (960, Some(1024)));
        let roomy = "Max open files   1048576   1048576   files\n";
        assert_eq!(connection_room(4096, roomy), (4096, None));
        assert_eq!(connection_room(4096, "nothing here"), (4096, None));
        let tiny = "Max open files   20   20   files\n";
        assert_eq!(connection_room(4096, tiny), (16, Some(20)));
    }

    #[test]
    fn upstreams_are_host_and_port_only() {
        for good in [
            "127.0.0.1:3000",
            "localhost:8080",
            "[::1]:3000",
            "site.internal:80",
        ] {
            assert!(parse_upstream(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "127.0.0.1",
            "http://127.0.0.1:3000",
            "127.0.0.1:3000/x",
            "user@host:80",
            ":80",
            "a b:80",
        ] {
            assert!(parse_upstream(bad).is_err(), "{bad}");
        }
    }
}
