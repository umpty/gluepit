use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use crate::env::{Env, hook_server};

struct Running {
    child: Child,
    lines: Receiver<String>,
    address: String,
}

impl Running {
    fn start(env: &Env, args: &[&str], envs: &[(&str, &str)]) -> Self {
        let mut command = env.command(&[&["serve", "--listen", "127.0.0.1:0"][..], args].concat());
        for (name, value) in envs {
            command.env(name, value);
        }
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take().unwrap();
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let first = lines
            .recv_timeout(Duration::from_secs(20))
            .expect("no start line");
        let address = first
            .split("listening on ")
            .nth(1)
            .unwrap_or_else(|| panic!("{first}"))
            .split(',')
            .next()
            .unwrap()
            .to_owned();
        Self {
            child,
            lines,
            address,
        }
    }

    fn get(&self, path: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(&self.address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut raw = String::new();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).unwrap();
        raw.push_str(&String::from_utf8_lossy(&bytes));
        let status = raw.split(' ').nth(1).unwrap().parse().unwrap();
        (status, raw)
    }

    fn line_with(&self, needle: &str) -> String {
        loop {
            let line = self
                .lines
                .recv_timeout(Duration::from_secs(20))
                .expect("no such line");
            if line.contains(needle) {
                return line;
            }
        }
    }

    fn stop(mut self, signal: &str) -> Option<i32> {
        Command::new("kill")
            .args([format!("-{signal}"), self.child.id().to_string()])
            .status()
            .unwrap();
        self.child.wait().unwrap().code()
    }
}

#[test]
fn serve_runs_alerts_once_and_stops_on_a_termination_signal() {
    let env = Env::new();
    env.init();
    let server = Running::start(&env, &["--drip", "0s"], &[]);
    assert_eq!(server.get("/").0, 404);
    assert_eq!(server.get("/backup-archive/").0, 403);
    let note = env.note();
    assert_eq!(server.get(&note).0, 200);
    assert_eq!(server.get(&note).0, 200);
    let line = server.line_with("caught ");
    assert!(
        line.starts_with("gluepit: caught 127.0.0.1 (connection address)"),
        "{line}"
    );
    assert!(line.contains("warning"));
    assert_eq!(server.stop("TERM"), Some(143));
}

#[test]
fn serve_stops_on_an_interrupt_with_130() {
    let env = Env::new();
    env.init();
    let server = Running::start(&env, &[], &[]);
    assert_eq!(server.stop("INT"), Some(130));
}

#[test]
fn serve_in_front_of_a_site_forwards_everything_else() {
    let env = Env::new();
    env.init();
    let site = TcpListener::bind("127.0.0.1:0").unwrap();
    let site_address = site.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for stream in site.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut buffer = [0u8; 2048];
            _ = stream.read(&mut buffer);
            _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nreal site",
            );
        }
    });
    let server = Running::start(
        &env,
        &[
            "--upstream",
            &site_address,
            "--trusted-proxy",
            "127.0.0.1",
            "--verbose",
        ],
        &[],
    );
    let (status, body) = server.get("/anything");
    assert_eq!(status, 200);
    assert!(body.ends_with("real site"));
    assert_eq!(server.get("/backup-archive/").0, 403);
    let line = server.line_with("asked for the bait");
    assert!(line.contains("127.0.0.1"), "{line}");
    server.stop("TERM");
}

fn catch_one(env: &Env, server: &Running) {
    server.get("/backup-archive/");
    let note = env.note();
    for _ in 0..4 {
        server.get(&note);
    }
}

fn check_webhook(request: &str, server: &Running, received: &Receiver<String>) {
    assert!(
        request.starts_with("POST /hook/secret-path-token HTTP/1.1"),
        "{request}"
    );
    let body: serde_json::Value =
        serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(body["address"], "127.0.0.1");
    assert_eq!(body["event"], "gluepit.caught");
    assert!(
        body["text"]
            .as_str()
            .unwrap()
            .starts_with("gluepit: caught")
    );
    assert!(
        received.recv_timeout(Duration::from_millis(500)).is_err(),
        "a second webhook was sent"
    );
    let line = server.line_with("caught ");
    assert!(!line.contains("secret-path-token"));
}

#[test]
fn serve_sends_one_webhook_per_client_and_never_the_address_of_the_hook() {
    let env = Env::new();
    env.init();
    let (url, received) = hook_server();
    let server = Running::start(&env, &["--drip", "0s"], &[("GLUEPIT_WEBHOOK", &url)]);
    catch_one(&env, &server);
    let request = received
        .recv_timeout(Duration::from_secs(20))
        .expect("no webhook");
    check_webhook(&request, &server, &received);
    server.stop("TERM");
}

#[test]
fn the_webhook_address_can_come_from_a_file_that_only_the_owner_reads() {
    let env = Env::new();
    env.init();
    let (url, received) = hook_server();
    let file = env.path("webhook");
    fs::write(&file, format!("{url}\n")).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let server = Running::start(
        &env,
        &["--drip", "0s", "--webhook-file", file.to_str().unwrap()],
        &[("GLUEPIT_WEBHOOK", "http://unused.invalid/")],
    );
    catch_one(&env, &server);
    let request = received
        .recv_timeout(Duration::from_secs(20))
        .expect("no webhook");
    check_webhook(&request, &server, &received);
    server.stop("TERM");
}
