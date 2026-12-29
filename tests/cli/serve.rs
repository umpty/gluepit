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
        Self::start_with(env, args, envs, None)
    }

    fn start_with(env: &Env, args: &[&str], envs: &[(&str, &str)], files: Option<u32>) -> Self {
        let mut command = env.command(&[&["serve", "--listen", "127.0.0.1:0"][..], args].concat());
        if let Some(files) = files {
            let program = command.get_program().to_owned();
            let arguments: Vec<_> = command.get_args().map(ToOwned::to_owned).collect();
            let mut shell = Command::new("sh");
            shell
                .arg("-c")
                .arg(format!("ulimit -S -n {files}; exec \"$0\" \"$@\""))
                .arg(program)
                .args(arguments);
            shell.current_dir(env.path("."));
            for (name, value) in command.get_envs() {
                if let Some(value) = value {
                    shell.env(name, value);
                }
            }
            command = shell;
        }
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
        self.get_with(path, "")
    }

    fn get_with(&self, path: &str, headers: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(&self.address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{headers}\r\n"
        )
        .unwrap();
        let mut raw = String::new();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).unwrap();
        raw.push_str(&String::from_utf8_lossy(&bytes));
        let status = raw.split(' ').nth(1).unwrap().parse().unwrap();
        (status, raw)
    }

    fn note_from_the_page(&self) -> String {
        let (_, page) = self.get("/backup-archive/");
        let start = page
            .find("/backup-archive/")
            .and_then(|first| {
                page[first + 16..]
                    .find("/backup-archive/")
                    .map(|n| first + 16 + n)
            })
            .expect("no note in the page");
        let end = page[start..]
            .find(|c: char| c.is_whitespace() || c == '<')
            .unwrap();
        page[start..start + end].to_owned()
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
        let deadline = std::time::Instant::now() + Duration::from_secs(25);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            if std::time::Instant::now() > deadline {
                self.child.kill().unwrap();
                self.child.wait().unwrap();
                panic!("the server did not stop within 25 seconds of SIG{signal}");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[test]
fn serve_runs_alerts_once_and_stops_on_a_termination_signal() {
    let env = Env::new();
    env.init();
    let server = Running::start(&env, &["--drip", "0s"], &[]);
    assert_eq!(server.get("/").0, 404);
    let note = server.note_from_the_page();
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

fn catch_one(_env: &Env, server: &Running) {
    let note = server.note_from_the_page();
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

#[test]
fn stopping_does_not_wait_for_a_webhook_that_never_answers() {
    let env = Env::new();
    env.init();
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/hook", silent.local_addr().unwrap());
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for stream in silent.incoming() {
            let Ok(stream) = stream else { break };
            held.push(stream);
        }
    });
    let server = Running::start(
        &env,
        &["--drip", "0s", "--trusted-proxy", "127.0.0.1"],
        &[("GLUEPIT_WEBHOOK", &url)],
    );
    for last in 1..=4 {
        let header = format!("X-Forwarded-For: 203.0.113.{last}\r\n");
        let (_, page) = server.get_with("/backup-archive/", &header);
        let start = page.rfind("/backup-archive/").unwrap();
        let end = page[start..]
            .find(|c: char| c.is_whitespace() || c == '<')
            .unwrap();
        let note = page[start..start + end].to_owned();
        assert_eq!(server.get_with(&note, &header).0, 200);
    }
    let started = std::time::Instant::now();
    assert_eq!(server.stop("TERM"), Some(143));
    assert!(
        started.elapsed() < Duration::from_secs(12),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn the_start_says_that_no_proxy_was_named_and_what_follows_from_it() {
    let env = Env::new();
    env.init();
    let server = Running::start(&env, &["--upstream", "127.0.0.1:9"], &[]);
    let line = server.line_with("no trusted proxy named");
    assert!(
        line.contains("no limit per address") && line.contains("--trusted-proxy"),
        "{line}"
    );
    server.stop("TERM");
}

#[test]
fn a_closed_terminal_stops_it_with_a_word_and_129() {
    let env = Env::new();
    env.init();
    let server = Running::start(&env, &[], &[]);
    let code = server.stop("HUP");
    assert_eq!(code, Some(129));
}

#[test]
fn a_low_open_file_limit_is_raised_at_the_start() {
    let env = Env::new();
    env.init();
    let server = Running::start_with(&env, &[], &[], Some(256));
    assert_eq!(server.get("/").0, 404);
    let lines: Vec<String> = std::iter::from_fn(|| server.lines.try_recv().ok()).collect();
    assert!(
        !lines.iter().any(|line| line.contains("open file limit")),
        "{lines:?}"
    );
    server.stop("TERM");
}

#[test]
fn serve_knows_the_mark_that_init_wrote_into_the_files_for_a_server_in_front() {
    let env = Env::new();
    env.init();
    let file = fs::read_to_string(env.path("gluepit-files/nginx-front.conf")).unwrap();
    let mark = file
        .split("X-Gluepit-Front ")
        .nth(1)
        .and_then(|rest| rest.split(';').next())
        .unwrap()
        .to_owned();
    let server = Running::start(&env, &["--drip", "0s", "--trusted-proxy", "127.0.0.1"], &[]);
    for (last, header) in [
        (1, "X-Forwarded-For: 203.0.113.1\r\n".to_owned()),
        (
            2,
            format!("X-Forwarded-For: 203.0.113.2\r\nX-Gluepit-Front: {mark}\r\n"),
        ),
    ] {
        let (_, page) = server.get_with("/backup-archive/", &header);
        let start = page.rfind("/backup-archive/").unwrap();
        let end = page[start..]
            .find(|c: char| c.is_whitespace() || c == '<')
            .unwrap();
        let note = page[start..start + end].to_owned();
        assert_eq!(server.get_with(&note, &header).0, 200, "{last}");
        let line = server.line_with(&format!("caught 203.0.113.{last} "));
        let warned = line.contains("the server in front does not set it");
        assert_eq!(warned, last == 1, "{line}");
    }
    server.stop("TERM");
}
