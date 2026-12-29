use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::{SITE_PAGE, Setup, Site, Upstream, get, request, send};

async fn through() -> (Site, Upstream) {
    let upstream = Upstream::start().await;
    let site = Site::start(Setup {
        upstream: Some(upstream.addr),
        ..Setup::default()
    })
    .await;
    (site, upstream)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_site_answers_as_it_does_without_gluepit() {
    let (site, upstream) = through().await;
    let page = get(site.addr, "/").await;
    assert_eq!(page.status, 200);
    assert!(page.text().starts_with("<html><body>the real site"));
    assert!(SITE_PAGE.contains("the real site"));
    let missing = get(site.addr, "/missing").await;
    assert_eq!((missing.status, missing.text()), (404, "gone".to_owned()));
    let error = get(site.addr, "/error").await;
    assert_eq!((error.status, error.text()), (500, "bad".to_owned()));
    let redirect = get(site.addr, "/redirect").await;
    assert_eq!(
        (redirect.status, redirect.header("location")),
        (302, Some("/elsewhere"))
    );
    let cookies = get(site.addr, "/cookies").await;
    assert_eq!(cookies.status, 201);
    assert_eq!(cookies.all("set-cookie"), ["a=1; Path=/", "b=2; Path=/"]);
    assert_eq!(cookies.header("x-custom"), Some("yes"));
    assert_eq!(upstream.paths().len(), 5);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bodies_headers_and_the_host_reach_the_site() {
    let (site, upstream) = through().await;
    let body = "x".repeat(70_000);
    let raw = format!(
        "POST /post?a=1&b=%20 HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\nContent-Length: {}\r\nCookie: s=1\r\nX-Token: t\r\n\r\n{body}",
        body.len()
    );
    let reply = send(site.addr, raw.as_bytes()).await;
    assert_eq!(reply.text(), "got 70000 bytes");
    let echo = get(site.addr, "/echo").await.text().to_ascii_lowercase();
    assert!(echo.contains("host: example.test"));
    let (head, received) = {
        let seen = upstream.seen.lock().unwrap();
        (seen[0].head.to_ascii_lowercase(), seen[0].body.len())
    };
    assert!(head.starts_with("post /post?a=1&b=%20 http/1.1"));
    assert!(
        head.contains("host: shop.example")
            && head.contains("cookie: s=1")
            && head.contains("x-token: t")
    );
    assert_eq!(received, 70_000);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_forwarded_for_the_site_sees_is_the_real_peer_and_cannot_be_forged() {
    let upstream = Upstream::start().await;
    let site = Site::start(Setup {
        upstream: Some(upstream.addr),
        trusted: vec!["10.0.0.0/8"],
        ..Setup::default()
    })
    .await;
    let echo = request(site.addr, "GET", "/echo", &[("X-Forwarded-For", "6.6.6.6")])
        .await
        .text()
        .to_ascii_lowercase();
    assert!(
        echo.lines()
            .any(|line| line.trim_end() == "x-forwarded-for: 127.0.0.1"),
        "{echo}"
    );
    assert!(!echo.contains("6.6.6.6"));
    site.stop().await;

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
        &[("X-Forwarded-For", "203.0.113.5")],
    )
    .await
    .text()
    .to_ascii_lowercase();
    assert!(
        echo.lines()
            .any(|line| line.trim_end() == "x-forwarded-for: 203.0.113.5, 127.0.0.1"),
        "{echo}"
    );
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_of_yours_in_front_that_was_not_named_still_hands_the_visitor_address_on() {
    let upstream = Upstream::start().await;
    let site = Site::start(Setup {
        upstream: Some(upstream.addr),
        ..Setup::default()
    })
    .await;
    let echo = request(
        site.addr,
        "GET",
        "/echo",
        &[("X-Forwarded-For", "203.0.113.5")],
    )
    .await
    .text()
    .to_ascii_lowercase();
    assert!(
        echo.lines()
            .any(|line| line.trim_end() == "x-forwarded-for: 203.0.113.5, 127.0.0.1"),
        "{echo}"
    );
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn hop_by_hop_headers_do_not_cross() {
    let (site, _) = through().await;
    let echo = request(
        site.addr,
        "GET",
        "/echo",
        &[
            ("Keep-Alive", "timeout=5"),
            ("TE", "trailers"),
            ("X-Hop", "1"),
            ("Connection", "close, X-Hop"),
        ],
    )
    .await
    .text()
    .to_ascii_lowercase();
    assert!(
        !echo.contains("x-hop") && !echo.contains("keep-alive") && !echo.contains("te: trailers"),
        "{echo}"
    );
    let chunked = get(site.addr, "/chunked").await;
    assert_eq!(chunked.text(), "hello world");
    assert!(chunked.header("keep-alive").is_none());
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_answer_is_passed_on_whole() {
    let (site, _) = through().await;
    let big = get(site.addr, "/big").await;
    assert_eq!((big.status, big.body.len()), (200, 5 * 1024 * 1024));
    let head = request(site.addr, "HEAD", "/", &[]).await;
    assert_eq!(
        (head.status, head.header("content-type")),
        (200, Some("text/html"))
    );
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_site_that_is_down_gives_a_bad_gateway_and_the_bait_still_works() {
    let closed = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };
    let site = Site::start(Setup {
        upstream: Some(closed),
        ..Setup::default()
    })
    .await;
    assert_eq!(get(site.addr, "/").await.status, 502);
    assert_eq!(get(site.addr, "/backup-archive/").await.status, 403);
    assert_eq!(get(site.addr, &site.note()).await.status, 200);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_bait_folder_is_never_sent_to_the_site_whatever_the_spelling() {
    let (site, upstream) = through().await;
    for path in [
        "/backup-archive/",
        "/backup-archive",
        "/%62ackup-archive/x",
        "//backup-archive/",
        "/a/../backup-archive/",
        "/backup-archive/?x=1",
    ] {
        assert_eq!(get(site.addr, path).await.status, 403, "{path}");
    }
    assert_eq!(upstream.paths(), Vec::<String>::new());
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_websocket_style_upgrade_passes_through() {
    let (site, _) = through().await;
    let mut stream = TcpStream::connect(site.addr).await.unwrap();
    stream
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .await
        .unwrap();
    let mut buffer = vec![0u8; 4096];
    let mut head = Vec::new();
    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = stream.read(&mut buffer).await.unwrap();
        assert!(read > 0);
        head.extend_from_slice(&buffer[..read]);
    }
    let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
    assert!(text.starts_with("http/1.1 101"), "{text}");
    assert!(text.contains("upgrade: websocket") && text.contains("connection: upgrade"));
    stream.write_all(b"ping through").await.unwrap();
    let mut echoed = vec![0u8; 12];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"ping through");
    site.stop().await;
}
