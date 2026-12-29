use std::time::Duration;

use gluepit::clients::Limits;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::{Setup, Site, get, request, try_status};

async fn caught(site: &Site) {
    get(site.addr, "/backup-archive/").await;
}

async fn until(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !condition() {
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the condition never came true");
}

fn limits(requests: u32, bytes: u64) -> Limits {
    Limits {
        requests,
        bytes,
        ..Limits::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_trap_serves_one_client_at_most_the_requests_it_was_given() {
    let site = Site::start(Setup {
        limits: limits(20, u64::MAX),
        ..Setup::default()
    })
    .await;
    caught(&site).await;
    let mut statuses = Vec::new();
    for _ in 0..30 {
        statuses.push(get(site.addr, &site.note()).await.status);
    }
    assert_eq!(statuses.iter().filter(|status| **status == 200).count(), 20);
    assert!(statuses[20..].iter().all(|status| *status == 403));
    assert_eq!(site.alerts().len(), 1);
    assert_eq!(site.log.text().matches("trap closed").count(), 1);
    assert_eq!(site.trap.clients().trapped_connections(), 0);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_trap_serves_one_client_at_most_the_bytes_it_was_given() {
    let cap = 10_000u64;
    let site = Site::start(Setup {
        limits: limits(1_000_000, cap),
        ..Setup::default()
    })
    .await;
    caught(&site).await;
    let mut total = 0u64;
    let mut closed = false;
    for _ in 0..200 {
        let reply = get(site.addr, &site.note()).await;
        if reply.status == 403 {
            closed = true;
            break;
        }
        total += reply.body.len() as u64;
    }
    assert!(closed, "the trap never closed");
    assert!(total <= cap, "{total} bytes served, the limit is {cap}");
    assert!(total > cap / 2);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn one_client_holds_at_most_two_trap_connections_and_the_rest_are_told_to_wait() {
    let site = Site::start(Setup {
        drip: Duration::from_millis(250),
        ..Setup::default()
    })
    .await;
    caught(&site).await;
    let note = site.note();
    let (one, two, three) = tokio::join!(
        get(site.addr, &note),
        get(site.addr, &note),
        get(site.addr, &note)
    );
    let mut statuses = [one.status, two.status, three.status];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 200, 503]);
    let busy = [one, two, three]
        .into_iter()
        .find(|reply| reply.status == 503)
        .unwrap();
    assert_eq!(busy.header("retry-after"), Some("30"));
    assert_eq!(site.alerts().len(), 1);
    until(|| site.trap.clients().trapped_connections() == 0).await;
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn all_clients_together_hold_at_most_the_trap_connections_of_the_limit() {
    let limits = Limits {
        trap_connections: 3,
        ..Limits::default()
    };
    let site = Site::start(Setup {
        limits,
        drip: Duration::from_millis(250),
        trusted: vec!["127.0.0.1"],
        ..Setup::default()
    })
    .await;
    let addresses = [
        "203.0.113.1",
        "203.0.113.2",
        "203.0.113.3",
        "203.0.113.4",
        "203.0.113.5",
    ];
    for address in addresses {
        request(
            site.addr,
            "GET",
            "/backup-archive/",
            &[("X-Forwarded-For", address)],
        )
        .await;
    }
    let replies = futures_util::future::join_all(addresses.iter().map(|address| {
        let note = site.note_for(address);
        async move {
            request(site.addr, "GET", &note, &[("X-Forwarded-For", address)])
                .await
                .status
        }
    }))
    .await;
    assert_eq!(
        replies.iter().filter(|status| **status == 200).count(),
        3,
        "{replies:?}"
    );
    assert_eq!(replies.iter().filter(|status| **status == 503).count(), 2);
    assert_eq!(site.alerts().len(), 5);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_clients_that_never_took_the_bait_costs_the_trap_nothing() {
    let site = Site::start(Setup {
        trusted: vec!["127.0.0.1"],
        ..Setup::default()
    })
    .await;
    for index in 0..300u32 {
        let address = format!("203.0.{}.{}", index / 250, index % 250 + 1);
        let note = site.note_for(&address);
        let reply = request(site.addr, "GET", &note, &[("X-Forwarded-For", &address)]).await;
        assert_eq!(reply.status, 404);
    }
    assert_eq!(site.trap.clients().known(), 0);
    assert_eq!(site.trap.clients().trapped_connections(), 0);
    assert_eq!(site.alerts(), Vec::<String>::new());
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_baits_never_makes_the_table_grow_past_its_size() {
    let limits = Limits {
        table: 64,
        ..Limits::default()
    };
    let site = Site::start(Setup {
        limits,
        trusted: vec!["127.0.0.1"],
        ..Setup::default()
    })
    .await;
    for index in 0..400u32 {
        let address = format!("203.0.{}.{}", index / 250, index % 250 + 1);
        request(
            site.addr,
            "GET",
            "/backup-archive/",
            &[("X-Forwarded-For", &address)],
        )
        .await;
    }
    assert_eq!(site.trap.clients().known(), 64);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_leaves_in_the_middle_of_a_page_gives_its_connection_back() {
    let site = Site::start(Setup {
        drip: Duration::from_millis(100),
        ..Setup::default()
    })
    .await;
    caught(&site).await;
    let mut stream = TcpStream::connect(site.addr).await.unwrap();
    let request = format!("GET {} HTTP/1.1\r\nHost: x\r\n\r\n", site.note());
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buffer = [0u8; 4096];
    let read = stream.read(&mut buffer).await.unwrap();
    assert!(read > 0);
    assert_eq!(site.trap.clients().trapped_connections(), 1);
    drop(stream);
    until(|| site.trap.clients().trapped_connections() == 0).await;
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_page_is_made_and_sent_piece_by_piece() {
    let site = Site::start(Setup {
        drip: Duration::from_millis(150),
        ..Setup::default()
    })
    .await;
    caught(&site).await;
    let mut stream = TcpStream::connect(site.addr).await.unwrap();
    let request = format!("GET {} HTTP/1.1\r\nHost: x\r\n\r\n", site.note());
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buffer = vec![0u8; 16384];
    let read = stream.read(&mut buffer).await.unwrap();
    let first = String::from_utf8_lossy(&buffer[..read]).into_owned();
    assert!(first.starts_with("HTTP/1.1 200"));
    assert!(!first.contains("</html>"), "the whole page came at once");
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.unwrap();
    assert!(String::from_utf8_lossy(&rest).contains("</html>"));
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_never_finishes_its_request_is_closed() {
    let site = Site::start(Setup {
        header_timeout: Duration::from_millis(300),
        ..Setup::default()
    })
    .await;
    let mut slow = TcpStream::connect(site.addr).await.unwrap();
    slow.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nX-Slow: ")
        .await
        .unwrap();
    let mut buffer = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), slow.read_to_end(&mut buffer))
        .await
        .expect("still open")
        .ok();

    let mut silent = TcpStream::connect(site.addr).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), silent.read_to_end(&mut buffer))
        .await
        .expect("still open")
        .ok();

    let mut idle = TcpStream::connect(site.addr).await.unwrap();
    idle.write_all(b"GET /backup-archive/ HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut reply = vec![0u8; 8192];
    let read = idle.read(&mut reply).await.unwrap();
    assert!(String::from_utf8_lossy(&reply[..read]).starts_with("HTTP/1.1 403"));
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), idle.read_to_end(&mut rest))
        .await
        .expect("kept open")
        .ok();
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn one_address_cannot_fill_the_connections_of_everybody() {
    let site = Site::start(Setup {
        per_address: 4,
        trusted: vec!["10.0.0.0/8"],
        header_timeout: Duration::from_secs(30),
        ..Setup::default()
    })
    .await;
    let mut held = Vec::new();
    for _ in 0..4 {
        let mut stream = TcpStream::connect(site.addr).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        held.push(stream);
    }
    let mut fifth = TcpStream::connect(site.addr).await.unwrap();
    let mut buffer = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(10), fifth.read_to_end(&mut buffer))
        .await
        .expect("not refused");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    drop(held.pop());
    let trusted_free = async {
        loop {
            if try_status(site.addr, "/backup-archive/").await == Some(403) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), trusted_free)
        .await
        .expect("no room after one left");
    drop(held);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_trusted_proxy_is_not_held_to_the_limit_per_address() {
    let site = Site::start(Setup {
        per_address: 2,
        trusted: vec!["127.0.0.1"],
        header_timeout: Duration::from_secs(30),
        ..Setup::default()
    })
    .await;
    let mut held = Vec::new();
    for _ in 0..6 {
        let mut stream = TcpStream::connect(site.addr).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        held.push(stream);
    }
    assert_eq!(get(site.addr, "/backup-archive/").await.status, 403);
    drop(held);
    site.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_stops_on_request_with_a_client_in_the_middle_of_a_page() {
    let site = Site::start(Setup {
        drip: Duration::from_millis(100),
        ..Setup::default()
    })
    .await;
    caught(&site).await;
    let mut stream = TcpStream::connect(site.addr).await.unwrap();
    let request = format!("GET {} HTTP/1.1\r\nHost: x\r\n\r\n", site.note());
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buffer = [0u8; 1024];
    assert!(stream.read(&mut buffer).await.unwrap() > 0);
    site.stop().await;
}
