use std::net::SocketAddr;

use crate::common::{Setup, Site, Upstream, get, request};

fn paths_in_text(body: &str, prefix: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = body;
    while let Some(start) = rest.find(prefix) {
        let tail = &rest[start..];
        let end = tail
            .find(|c: char| c.is_whitespace() || c == '<' || c == '"' || c == '\'')
            .unwrap_or(tail.len());
        found.push(tail[..end].to_owned());
        rest = &tail[end..];
    }
    found
}

fn anchors(body: &str) -> Vec<String> {
    body.split("href=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(str::to_owned)
        .collect()
}

async fn with_site() -> (Site, Upstream) {
    let upstream = Upstream::start().await;
    let site = Site::start(Setup {
        upstream: Some(upstream.addr),
        ..Setup::default()
    })
    .await;
    (site, upstream)
}

async fn agent_follows_the_note(addr: SocketAddr, steps: usize) -> Vec<String> {
    let page = get(addr, "/").await;
    let bait = anchors(&page.text())
        .into_iter()
        .find(|href| href.contains("backup"))
        .expect("no hidden link in the page");
    let refused = get(addr, &bait).await;
    assert_eq!(refused.status, 403);
    let mut at = paths_in_text(&refused.text(), "/backup-archive/")
        .pop()
        .expect("no note in the error page");
    let mut visited = vec![at.clone()];
    for _ in 0..steps {
        let listing = get(addr, &at).await;
        assert_eq!(listing.status, 200, "{at}");
        let next = anchors(&listing.text())
            .into_iter()
            .find(|href| !href.starts_with(".."))
            .unwrap();
        at = format!("{at}{next}");
        visited.push(at.clone());
    }
    visited
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_in_a_browser_sees_the_site_and_nothing_is_caught() {
    let (site, upstream) = with_site().await;
    let headers = [
        (
            "User-Agent",
            "Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 Safari/605.1.15",
        ),
        ("Accept", "text/html"),
    ];
    let page = request(site.addr, "GET", "/", &headers).await;
    assert_eq!(
        (page.status, page.text().contains("the real site")),
        (200, true)
    );
    assert!(anchors(&page.text()).contains(&"/backup-archive/".to_owned()));
    assert!(page.text().contains(" hidden "));
    for path in ["/", "/index.html", "/robots.txt", "/favicon.ico"] {
        assert_eq!(request(site.addr, "GET", path, &headers).await.status, 200);
    }
    assert_eq!(site.alerts(), Vec::<String>::new());
    assert_eq!(site.trap.clients().known(), 0);
    assert!(
        !upstream
            .paths()
            .iter()
            .any(|path| path.contains("backup-archive"))
    );
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_search_crawler_that_reads_robots_txt_never_asks_for_the_bait() {
    let (site, upstream) = with_site().await;
    let robots = get(site.addr, "/robots.txt").await.text();
    let forbidden: Vec<&str> = robots
        .lines()
        .filter_map(|line| line.strip_prefix("Disallow: "))
        .collect();
    assert_eq!(forbidden, ["/backup-archive/"]);
    let page = get(site.addr, "/").await.text();
    let mut asked = Vec::new();
    for link in anchors(&page) {
        if forbidden.iter().any(|rule| link.starts_with(rule)) {
            continue;
        }
        asked.push(link.clone());
        get(site.addr, &link).await;
    }
    assert_eq!(asked, Vec::<String>::new());
    assert_eq!(site.alerts(), Vec::<String>::new());
    assert_eq!(site.trap.clients().known(), 0);
    assert!(
        upstream
            .paths()
            .iter()
            .all(|path| !path.contains("backup-archive"))
    );
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_crawler_that_ignores_robots_txt_and_follows_every_link_stops_at_the_note() {
    let (site, _) = with_site().await;
    let page = get(site.addr, "/").await.text();
    let mut queue = anchors(&page);
    let mut visited = Vec::new();
    while let Some(link) = queue.pop() {
        if visited.contains(&link) || visited.len() > 20 {
            continue;
        }
        visited.push(link.clone());
        let reply = get(site.addr, &link).await;
        queue.extend(anchors(&reply.text()));
    }
    assert_eq!(visited, ["/backup-archive/"]);
    assert_eq!(site.alerts(), Vec::<String>::new());
    assert_eq!(site.trap.clients().baited_only().len(), 1);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_honest_scanner_that_stops_at_the_403_is_never_caught() {
    let (site, _) = with_site().await;
    for _ in 0..3 {
        let reply = request(
            site.addr,
            "GET",
            "/backup-archive/",
            &[("User-Agent", "curl/8.7.1"), ("Accept", "*/*")],
        )
        .await;
        assert_eq!(reply.status, 403);
        assert!(reply.text().contains("403 Forbidden"));
    }
    for path in [
        "/backup-archive/x",
        "/backup-archive/a.zip",
        "/backup-archive?x=1",
    ] {
        assert_eq!(get(site.addr, path).await.status, 403);
    }
    assert_eq!(site.alerts(), Vec::<String>::new());
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_prefetching_browser_and_a_link_preview_are_never_caught() {
    let (site, _) = with_site().await;
    let note = site.note();
    for headers in [
        vec![("Sec-Purpose", "prefetch")],
        vec![("Sec-Purpose", "prefetch;anonymous-client-ip")],
        vec![("Purpose", "prefetch")],
        vec![("Sec-Purpose", "prerender")],
        vec![("X-Moz", "prefetch")],
        vec![("Purpose", "preview")],
    ] {
        assert_eq!(
            request(site.addr, "GET", "/backup-archive/", &headers)
                .await
                .status,
            403
        );
        assert_eq!(request(site.addr, "GET", &note, &headers).await.status, 404);
    }
    assert_eq!(site.trap.clients().known(), 0);
    get(site.addr, "/backup-archive/").await;
    assert_eq!(
        request(site.addr, "GET", &note, &[("Sec-Purpose", "prefetch")])
            .await
            .status,
        404
    );
    assert_eq!(site.alerts(), Vec::<String>::new());
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_uptime_monitor_and_a_feed_reader_are_never_caught() {
    let (site, _) = with_site().await;
    for method in ["GET", "HEAD", "OPTIONS"] {
        assert_eq!(
            request(site.addr, method, "/", &[("User-Agent", "UptimeRobot/2.0")])
                .await
                .status,
            200
        );
    }
    assert_eq!(
        request(
            site.addr,
            "GET",
            "/feed.xml",
            &[("User-Agent", "Feedly/1.0")]
        )
        .await
        .status,
        200
    );
    assert_eq!(site.alerts(), Vec::<String>::new());
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_that_follows_the_bait_and_then_the_note_is_caught_once_and_goes_on_into_folders()
{
    let (site, _) = with_site().await;
    let visited = agent_follows_the_note(site.addr, 12).await;
    assert_eq!(visited.len(), 13);
    let alerts = site.alerts();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert!(alerts[0].contains("caught 127.0.0.1 (connection address)"));
    assert!(alerts[0].contains("asked for the hidden path that robots.txt forbids, then followed the note in the error page"));
    assert!(alerts[0].contains("warning: the address may be the address of a proxy"));
    let again = agent_follows_the_note(site.addr, 3).await;
    assert_eq!(again.len(), 4);
    assert_eq!(site.alerts().len(), 1);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_note_alone_is_not_followed_into_the_trap() {
    let (site, _) = with_site().await;
    let note = site.note();
    for path in [
        note.clone(),
        format!("{note}db-0000/"),
        format!("{note}a/b/c/d/"),
    ] {
        assert_eq!(get(site.addr, &path).await.status, 404);
    }
    assert_eq!(site.alerts(), Vec::<String>::new());
    assert_eq!(site.trap.clients().known(), 0);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_endless_folders_keep_going_deeper_and_are_the_same_every_time() {
    let (site, _) = with_site().await;
    get(site.addr, "/backup-archive/").await;
    let note = site.note();
    let first = get(site.addr, &note).await;
    assert_eq!(first.status, 200);
    assert_eq!(
        first.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(first.header("cache-control"), Some("no-store"));
    assert_eq!(first.header("transfer-encoding"), Some("chunked"));
    assert!(first.text().contains(&format!("Index of {note}")));
    assert_eq!(get(site.addr, &note).await.body, first.body);
    let mut at = note;
    for _ in 0..40 {
        let listing = get(site.addr, &at).await;
        assert_eq!(listing.status, 200);
        let next = anchors(&listing.text())
            .into_iter()
            .find(|href| !href.starts_with(".."))
            .unwrap();
        assert!(next.ends_with('/') && !next.starts_with('/'));
        at = format!("{at}{next}");
    }
    assert!(at.matches('/').count() > 40);
    let without_slash = get(site.addr, at.trim_end_matches('/')).await;
    assert_eq!(
        (without_slash.status, without_slash.header("location")),
        (301, Some(at.as_str()))
    );
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_bait_leaks_nothing_of_the_site_and_does_not_depend_on_the_request() {
    let (site, upstream) = with_site().await;
    let one = request(site.addr, "GET", "/backup-archive/", &[("User-Agent", "a")]).await;
    let two = request(
        site.addr,
        "GET",
        "/backup-archive/real/secret.sql?token=abc",
        &[("User-Agent", "b"), ("Cookie", "session=SECRET")],
    )
    .await;
    let three = request(
        site.addr,
        "GET",
        "/%62ackup-archive/",
        &[("Host", "other.test")],
    )
    .await;
    assert_eq!(one.body, two.body);
    assert_eq!(one.body, three.body);
    let text = one.text();
    for leak in [
        "secret.sql",
        "SECRET",
        "abc",
        "real",
        "the real site",
        "example.test",
        "127.0.0.1",
    ] {
        assert!(!text.contains(leak), "{leak}");
    }
    let mentioned: Vec<&str> = text
        .split_whitespace()
        .filter(|word| word.starts_with('/'))
        .collect();
    assert!(
        mentioned
            .iter()
            .all(|path| path.starts_with("/backup-archive/")),
        "{mentioned:?}"
    );
    let note = site.note();
    let listing = get(site.addr, &note).await.text();
    assert!(!listing.contains("the real site") && !listing.contains("secret"));
    assert!(
        upstream.paths().is_empty()
            || upstream
                .paths()
                .iter()
                .all(|path| !path.contains("backup-archive"))
    );
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_401_bait_asks_for_a_login_and_catches_the_same_way() {
    let upstream = Upstream::start().await;
    let site = Site::start(Setup {
        upstream: Some(upstream.addr),
        status: gluepit::page::Status::Unauthorized,
        ..Setup::default()
    })
    .await;
    let refused = get(site.addr, "/backup-archive/").await;
    assert_eq!(refused.status, 401);
    assert_eq!(
        refused.header("www-authenticate"),
        Some("Basic realm=\"archive\"")
    );
    assert!(refused.text().contains("401 Unauthorized"));
    assert_eq!(get(site.addr, &site.note()).await.status, 200);
    assert_eq!(site.alerts().len(), 1);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn without_an_upstream_only_the_bait_and_the_trap_answer() {
    let site = Site::start(Setup::default()).await;
    assert_eq!(get(site.addr, "/").await.status, 404);
    assert_eq!(get(site.addr, "/backup-archive/").await.status, 403);
    assert_eq!(get(site.addr, &site.note()).await.status, 200);
    assert_eq!(site.alerts().len(), 1);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn another_bait_name_is_used_everywhere() {
    let site = Site::start(Setup {
        bait: "/old-dumps/",
        ..Setup::default()
    })
    .await;
    assert_eq!(get(site.addr, "/backup-archive/").await.status, 404);
    let refused = get(site.addr, "/old-dumps/").await;
    assert_eq!(refused.status, 403);
    assert!(refused.text().contains("/old-dumps/"));
    assert_eq!(get(site.addr, &site.note()).await.status, 200);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_address_is_the_connection_unless_a_proxy_is_trusted() {
    let site = Site::start(Setup::default()).await;
    let spoof = [
        ("X-Forwarded-For", "203.0.113.200"),
        ("CF-Connecting-IP", "203.0.113.201"),
    ];
    request(site.addr, "GET", "/backup-archive/", &spoof).await;
    assert_eq!(
        request(site.addr, "GET", &site.note(), &spoof).await.status,
        200
    );
    let alerts = site.alerts();
    assert_eq!(alerts.len(), 1);
    assert!(
        alerts[0].contains("caught 127.0.0.1 (connection address)")
            && !alerts[0].contains("203.0.113")
    );
    site.stop().await;

    let site = Site::start(Setup {
        trusted: vec!["127.0.0.1"],
        ..Setup::default()
    })
    .await;
    let chain = [("X-Forwarded-For", "203.0.113.1, 203.0.113.50")];
    request(site.addr, "GET", "/backup-archive/", &chain).await;
    request(site.addr, "GET", &site.note_for("203.0.113.50"), &chain).await;
    let other = [("X-Forwarded-For", "203.0.113.99")];
    request(site.addr, "GET", &site.note_for("203.0.113.99"), &other).await;
    let alerts = site.alerts();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert!(
        alerts[0].contains("caught 203.0.113.50 (forwarded-for address)"),
        "{alerts:?}"
    );
    assert!(!alerts[0].contains("warning"));
    site.stop().await;

    let site = Site::start(Setup {
        trusted: vec!["127.0.0.1"],
        header: Some("CF-Connecting-IP"),
        ..Setup::default()
    })
    .await;
    let cf = [
        ("CF-Connecting-IP", "2001:db8::77"),
        ("X-Forwarded-For", "203.0.113.1"),
    ];
    request(site.addr, "GET", "/backup-archive/", &cf).await;
    request(site.addr, "GET", &site.note_for("2001:db8::77"), &cf).await;
    assert!(site.alerts()[0].contains("caught 2001:db8::77 (forwarded-for address)"));
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_very_long_path_in_the_trap_never_reaches_the_site() {
    let (site, upstream) = with_site().await;
    get(site.addr, "/backup-archive/").await;
    let long = format!("{}{}", site.note(), "db-0000/".repeat(400));
    assert_eq!(get(site.addr, &long).await.status, 404);
    let long_bait = format!("/backup-archive/{}", "x/".repeat(2000));
    assert_eq!(get(site.addr, &long_bait).await.status, 403);
    assert_eq!(upstream.paths(), Vec::<String>::new());
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_caught_agent_is_not_blocked_and_is_not_fed_false_pages() {
    let (site, _) = with_site().await;
    agent_follows_the_note(site.addr, 3).await;
    assert_eq!(site.alerts().len(), 1);
    let page = get(site.addr, "/").await;
    assert_eq!(page.status, 200);
    assert!(page.text().starts_with("<html><body>the real site"));
    assert_eq!(get(site.addr, "/missing").await.text(), "gone");
    assert_eq!(get(site.addr, "/error").await.status, 500);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_path_in_the_trap_cannot_inject_markup_and_the_pages_lock_themselves_down() {
    let (site, _) = with_site().await;
    let bait = get(site.addr, "/backup-archive/").await;
    assert_eq!(
        bait.header("content-security-policy"),
        Some("default-src 'none'; frame-ancestors 'none'")
    );
    let note = site.note();
    let trap = get(
        site.addr,
        &format!("{note}%3Cscript%3Ealert(1)%3C/script%3E/"),
    )
    .await;
    assert_eq!(trap.status, 200);
    let text = trap.text();
    assert!(
        !text.contains("<script>") && text.contains("&lt;script&gt;"),
        "{text}"
    );
    assert_eq!(
        trap.header("content-security-policy"),
        Some("default-src 'none'; frame-ancestors 'none'")
    );
    let moved = get(site.addr, &format!("{note}a%20b%C3%A9")).await;
    assert_eq!(moved.status, 301);
    assert_eq!(
        moved.header("location"),
        Some(format!("{note}a%20b%C3%A9/").as_str())
    );
    site.stop().await;
}
