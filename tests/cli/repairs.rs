use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::{Setup, Site, Upstream, get, request, try_status};

#[tokio::test(flavor = "multi_thread")]
async fn a_note_that_is_the_same_for_everybody_is_not_followed() {
    let site = Site::start(Setup {
        trusted: vec!["127.0.0.1"],
        ..Setup::default()
    })
    .await;
    let known_to_all = site.trap.layout().note().to_owned();
    let visitor = [("X-Forwarded-For", "203.0.113.1")];
    assert_eq!(
        request(site.addr, "GET", "/backup-archive/", &visitor)
            .await
            .status,
        403
    );
    assert_eq!(
        request(site.addr, "GET", &known_to_all, &visitor)
            .await
            .status,
        404
    );
    assert_eq!(site.alerts(), Vec::<String>::new());
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_another_site_can_have_started_is_not_a_step() {
    let site = Site::start(Setup::default()).await;
    for value in ["cross-site", "same-site"] {
        let headers = [("Sec-Fetch-Site", value)];
        assert_eq!(
            request(site.addr, "GET", "/backup-archive/", &headers)
                .await
                .status,
            403
        );
        assert_eq!(site.trap.clients().known(), 0, "{value}");
        let note = site.trap.layout().note().to_owned();
        assert_eq!(request(site.addr, "GET", &note, &headers).await.status, 404);
    }
    assert_eq!(site.alerts(), Vec::<String>::new());
    for value in ["none", "same-origin"] {
        request(
            site.addr,
            "GET",
            "/backup-archive/",
            &[("Sec-Fetch-Site", value)],
        )
        .await;
    }
    assert_eq!(site.trap.clients().known(), 1);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn with_no_proxy_named_a_private_peer_is_not_held_to_a_limit_per_address() {
    let site = Site::start(Setup {
        per_address: 4,
        header_timeout: Duration::from_secs(30),
        ..Setup::default()
    })
    .await;
    let mut held = Vec::new();
    for _ in 0..8 {
        let mut stream = TcpStream::connect(site.addr).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        held.push(stream);
    }
    assert_eq!(try_status(site.addr, "/backup-archive/").await, Some(403));
    drop(held);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_honest_slow_upload_is_not_cut_by_the_time_for_the_answer() {
    let upstream = Upstream::start().await;
    let site = Site::start(Setup {
        upstream: Some(upstream.addr),
        upstream_timeout: Duration::from_secs(1),
        ..Setup::default()
    })
    .await;
    let mut stream = TcpStream::connect(site.addr).await.unwrap();
    stream
        .write_all(
            b"POST /post HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 3000\r\n\r\n",
        )
        .await
        .unwrap();
    for _ in 0..30 {
        stream.write_all(&[b'x'; 100]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut buffer = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut buffer))
        .await
        .expect("no answer")
        .ok();
    let text = String::from_utf8_lossy(&buffer).into_owned();
    assert!(
        text.starts_with("HTTP/1.1 200") && text.ends_with("got 3000 bytes"),
        "{text}"
    );
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_cannot_take_its_address_off_before_the_site_sees_it() {
    let upstream = Upstream::start().await;
    let site = Site::start(Setup {
        upstream: Some(upstream.addr),
        ..Setup::default()
    })
    .await;
    let plain = get(site.addr, "/echo").await.text().to_ascii_lowercase();
    assert!(plain.contains("x-forwarded-for: 127.0.0.1"));
    let trick = request(
        site.addr,
        "GET",
        "/echo",
        &[("Connection", "close, X-Forwarded-For")],
    )
    .await
    .text()
    .to_ascii_lowercase();
    assert!(trick.contains("x-forwarded-for: 127.0.0.1"), "{trick}");
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_became_a_websocket_still_counts_against_its_address() {
    let upstream = Upstream::start().await;
    let site = Site::start(Setup {
        upstream: Some(upstream.addr),
        per_address: 4,
        trusted: vec!["10.0.0.0/8"],
        header_timeout: Duration::from_secs(30),
        ..Setup::default()
    })
    .await;
    let mut sockets = Vec::new();
    for _ in 0..4 {
        let mut stream = TcpStream::connect(site.addr).await.unwrap();
        stream
            .write_all(
                b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
        let mut buffer = [0u8; 512];
        assert!(stream.read(&mut buffer).await.unwrap() > 0);
        sockets.push(stream);
    }
    let mut fifth = TcpStream::connect(site.addr).await.unwrap();
    let mut buffer = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(3), fifth.read_to_end(&mut buffer)).await;
    assert!(closed.is_ok(), "the fifth connection was let in");
    drop(sockets);
    site.stop().await;
}

async fn slow_post(
    addr: std::net::SocketAddr,
    path: &str,
    length: usize,
    send: usize,
    pause: Duration,
) -> (String, Duration) {
    let started = std::time::Instant::now();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let head = format!("POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {length}\r\n\r\n");
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 2048];
    for _ in 0..send {
        if stream.write_all(b"x").await.is_err() {
            break;
        }
        tokio::select! {
            read = stream.read(&mut chunk) => match read {
                Ok(0) | Err(_) => return (String::from_utf8_lossy(&buffer).into_owned(), started.elapsed()),
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            },
            () = tokio::time::sleep(pause) => {}
        }
    }
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            }
        }
    })
    .await
    .ok();
    (
        String::from_utf8_lossy(&buffer).into_owned(),
        started.elapsed(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_that_comes_one_byte_at_a_time_is_cut_whether_or_not_the_site_has_answered() {
    let upstream = Upstream::start().await;
    let site = Site::start(Setup {
        upstream: Some(upstream.addr),
        body_window: Duration::from_secs(1),
        body_min_rate: 1000,
        ..Setup::default()
    })
    .await;
    for path in ["/post", "/early"] {
        let (_, took) = slow_post(site.addr, path, 100_000, 400, Duration::from_millis(50)).await;
        assert!(took < Duration::from_secs(6), "{path}: {took:?}");
    }
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_that_stops_coming_is_cut_after_the_window() {
    let upstream = Upstream::start().await;
    let site = Site::start(Setup {
        upstream: Some(upstream.addr),
        body_window: Duration::from_secs(1),
        body_min_rate: 1000,
        ..Setup::default()
    })
    .await;
    let (_, took) = slow_post(site.addr, "/post", 100_000, 1, Duration::from_millis(10)).await;
    assert!(took < Duration::from_secs(6), "{took:?}");
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_site_that_never_answers_is_given_up_on_when_the_request_is_complete() {
    let upstream = Upstream::start().await;
    let site = Site::start(Setup {
        upstream: Some(upstream.addr),
        upstream_timeout: Duration::from_millis(500),
        ..Setup::default()
    })
    .await;
    let started = std::time::Instant::now();
    assert_eq!(get(site.addr, "/hang").await.status, 504);
    assert!(started.elapsed() < Duration::from_secs(5));
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_trap_page_that_takes_too_long_is_cut_short() {
    let site = Site::start(Setup {
        drip: Duration::from_millis(100),
        response_time: Duration::from_millis(250),
        ..Setup::default()
    })
    .await;
    get(site.addr, "/backup-archive/").await;
    let page = get(site.addr, &site.note()).await;
    assert_eq!(page.status, 200);
    assert!(!page.text().contains("</html>"), "{}", page.text());
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn one_address_cannot_take_the_last_quarter_of_the_places() {
    let site = Site::start(Setup {
        connections: 40,
        per_address: 40,
        trusted: vec!["10.0.0.0/8"],
        header_timeout: Duration::from_secs(30),
        ..Setup::default()
    })
    .await;
    let mut held = Vec::new();
    for _ in 0..40 {
        let mut stream = TcpStream::connect(site.addr).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        held.push(stream);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut open = 0;
    for stream in &mut held {
        let mut byte = [0u8; 1];
        match tokio::time::timeout(Duration::from_millis(100), stream.read(&mut byte)).await {
            Ok(Ok(0) | Err(_)) => {}
            _ => open += 1,
        }
    }
    assert!(open <= 31, "{open} connections of one address were kept");
    drop(held);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_form_with_a_length_gets_its_gateway_timeout_too() {
    let upstream = Upstream::start().await;
    let site = Site::start(Setup {
        upstream: Some(upstream.addr),
        upstream_timeout: Duration::from_millis(500),
        ..Setup::default()
    })
    .await;
    let started = std::time::Instant::now();
    let mut stream = TcpStream::connect(site.addr).await.unwrap();
    stream
        .write_all(
            b"POST /hang HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 4\r\n\r\nuser",
        )
        .await
        .unwrap();
    let mut buffer = Vec::new();
    tokio::time::timeout(Duration::from_secs(6), stream.read_to_end(&mut buffer))
        .await
        .expect("no answer: the time for the site never started")
        .ok();
    assert!(String::from_utf8_lossy(&buffer).starts_with("HTTP/1.1 504"));
    assert!(started.elapsed() < Duration::from_secs(5));
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_visitor_who_stops_reading_a_large_answer_is_let_go() {
    let upstream = Upstream::start().await;
    let site = Site::start(Setup {
        upstream: Some(upstream.addr),
        write_timeout: Duration::from_secs(1),
        ..Setup::default()
    })
    .await;
    let mut stream = TcpStream::connect(site.addr).await.unwrap();
    stream
        .write_all(b"GET /huge HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut first = [0u8; 1024];
    assert!(stream.read(&mut first).await.unwrap() > 0);
    tokio::time::sleep(Duration::from_secs(4)).await;
    let mut total = 0usize;
    let mut chunk = vec![0u8; 65536];
    let ended = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
    })
    .await;
    assert!(ended.is_ok(), "still being sent after {total} bytes");
    assert!(total < 100 * 1024 * 1024, "{total} bytes were still sent");
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_in_front_that_does_not_set_the_address_is_told_in_the_alert() {
    let site = Site::start(Setup {
        trusted: vec!["127.0.0.1"],
        require_mark: true,
        ..Setup::default()
    })
    .await;
    let forged = [("X-Forwarded-For", "8.8.8.8")];
    let page = request(site.addr, "GET", "/backup-archive/", &forged).await;
    assert_eq!(page.status, 403);
    request(site.addr, "GET", &site.note_for("8.8.8.8"), &forged).await;
    let alerts = site.alerts();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert!(
        alerts[0].contains("warning: the address may not be the visitor's"),
        "{alerts:?}"
    );
    assert!(alerts[0].contains("the server in front does not set it"));

    let mark = site.mark();
    let sent = [
        ("X-Forwarded-For", "203.0.113.9"),
        ("X-Gluepit-Front", mark.as_str()),
    ];
    request(site.addr, "GET", "/backup-archive/", &sent).await;
    request(site.addr, "GET", &site.note_for("203.0.113.9"), &sent).await;
    let alerts = site.alerts();
    assert_eq!(alerts.len(), 2);
    assert!(
        alerts[1].contains("caught 203.0.113.9") && !alerts[1].contains("warning"),
        "{alerts:?}"
    );
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_mark_is_taken_off_before_a_request_goes_on_to_the_site() {
    let upstream = Upstream::start().await;
    let site = Site::start(Setup {
        upstream: Some(upstream.addr),
        trusted: vec!["127.0.0.1"],
        ..Setup::default()
    })
    .await;
    let echo = request(
        site.addr,
        "GET",
        "/echo",
        &[
            ("X-Gluepit-Front", "the-mark"),
            ("X-Forwarded-For", "203.0.113.5"),
        ],
    )
    .await
    .text()
    .to_ascii_lowercase();
    assert!(echo.contains("x-forwarded-for: 203.0.113.5"), "{echo}");
    assert!(
        !echo.contains("gluepit-front") && !echo.contains("the-mark"),
        "{echo}"
    );
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_reader_is_let_go_at_once_only_when_the_places_run_out() {
    let upstream = Upstream::start().await;
    let long_and_short = |connections| Setup {
        upstream: Some(upstream.addr),
        connections,
        write_timeout: Duration::from_secs(30),
        write_timeout_crowded: Duration::from_secs(1),
        ..Setup::default()
    };
    for (connections, held, expect_cut) in [(100, 0usize, false), (4, 3, true)] {
        let site = Site::start(long_and_short(connections)).await;
        let mut idle = Vec::new();
        for _ in 0..held {
            idle.push(TcpStream::connect(site.addr).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut stream = TcpStream::connect(site.addr).await.unwrap();
        stream
            .write_all(b"GET /huge HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut chunk = vec![0u8; 65536];
        assert!(stream.read(&mut chunk).await.unwrap() > 0);
        tokio::time::sleep(Duration::from_secs(4)).await;
        let mut total = 0usize;
        let ended = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => total += n,
                }
            }
        })
        .await;
        assert!(ended.is_ok());
        assert_eq!(
            total < 100 * 1024 * 1024,
            expect_cut,
            "{connections} places, {total} bytes"
        );
        drop(idle);
        site.stop().await;
    }
}
