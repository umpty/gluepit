use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_gluepit"));
        command
            .args(args)
            .current_dir(self.dir.path())
            .env_remove("GLUEPIT_WEBHOOK")
            .env("XDG_CONFIG_HOME", self.dir.path().join("config"))
            .env("NO_COLOR", "1");
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).stdin(Stdio::null()).output().unwrap()
    }

    fn init(&self) {
        let output = self.run(&["init"]);
        assert!(output.status.success(), "{}", text(&output.stderr));
    }

    fn key(&self) -> String {
        fs::read_to_string(self.path("config/gluepit/key"))
            .unwrap()
            .trim()
            .to_owned()
    }

    fn note(&self) -> String {
        let output = self.run(&["check", "--json"]);
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        value["note"].as_str().unwrap().to_owned()
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn code(output: &Output) -> i32 {
    output.status.code().unwrap()
}

#[test]
fn help_and_version_work_and_say_what_it_is() {
    let env = Env::new();
    for args in [&["--help"][..], &["-h"], &["help"]] {
        let output = env.run(args);
        assert_eq!(code(&output), 0);
        let help = text(&output.stdout);
        assert!(
            help.contains("protects your own website") && help.contains("Exit codes:"),
            "{help}"
        );
        assert!(!help.to_lowercase().contains("attack"), "{help}");
    }
    let version = env.run(&["--version"]);
    assert_eq!(
        text(&version.stdout),
        format!("gluepit {}\n", env!("CARGO_PKG_VERSION"))
    );
    for command in ["init", "serve", "watch", "check"] {
        let output = env.run(&[command, "--help"]);
        assert_eq!(code(&output), 0, "{command}");
        assert!(text(&output.stdout).contains("Usage:"), "{command}");
    }
    assert!(text(&env.run(&["serve", "--help"]).stdout).contains("--trusted-proxy"));
}

#[test]
fn wrong_usage_prints_the_usage_to_stderr_and_exits_2() {
    let env = Env::new();
    for args in [
        &[][..],
        &["nope"],
        &["serve", "--listen", "not-an-address"],
        &["check", "--bait"],
        &["serve", "--max-bytes", "lots"],
        &["serve", "--max-time", "5x"],
        &["watch"],
        &["serve", "--trusted-proxy", "10.0.0.0/40"],
        &["serve", "--max-bytes", "0"],
    ] {
        let output = env.run(args);
        assert_eq!(code(&output), 2, "{args:?}");
        assert!(text(&output.stdout).is_empty(), "{args:?}");
        assert!(
            text(&output.stderr).starts_with("error:") || text(&output.stderr).contains("Usage:"),
            "{args:?}: {}",
            text(&output.stderr)
        );
    }
    let output = env.run(&[
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--upstream",
        "http://127.0.0.1:3000",
    ]);
    assert_eq!(code(&output), 2);
    let output = env.run(&["init", "--bait", "a/b"]);
    assert_eq!(code(&output), 2);
    assert!(text(&output.stderr).contains("one folder name"));
}

#[test]
fn init_makes_a_private_key_and_the_files_and_runs_again_without_change() {
    let env = Env::new();
    let first = env.run(&["init"]);
    assert_eq!(code(&first), 0, "{}", text(&first.stderr));
    let out = text(&first.stdout);
    assert!(out.contains("(made)") && out.contains("bait   /backup-archive/"));
    assert!(!out.contains(&env.key()), "the key is printed");
    for name in [
        "robots.txt",
        "bait.html",
        "error.html",
        "nginx.conf",
        "nginx-static.conf",
        "caddy.conf",
        "caddy-static.conf",
    ] {
        assert!(env.path("gluepit-files").join(name).is_file(), "{name}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(env.path("config/gluepit/key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let before = fs::read_to_string(env.path("gluepit-files/nginx.conf")).unwrap();
    let second = env.run(&["init"]);
    assert_eq!(code(&second), 0);
    let out = text(&second.stdout);
    assert!(
        out.contains("key") && out.contains("(kept)") && !out.contains("(made)"),
        "{out}"
    );
    assert_eq!(
        fs::read_to_string(env.path("gluepit-files/nginx.conf")).unwrap(),
        before
    );
    assert!(
        before.contains("location ^~ /backup-archive/")
            && before.contains("proxy_pass http://127.0.0.1:8099;")
    );
    let robots = fs::read_to_string(env.path("gluepit-files/robots.txt")).unwrap();
    assert_eq!(robots, "User-agent: *\nDisallow: /backup-archive/\n");
}

#[test]
fn init_does_not_replace_a_file_that_is_not_its_own_unless_forced() {
    let env = Env::new();
    env.init();
    fs::write(env.path("gluepit-files/robots.txt"), "mine\n").unwrap();
    let output = env.run(&["init"]);
    assert_eq!(code(&output), 1);
    assert!(
        text(&output.stderr).contains("robots.txt") && text(&output.stderr).contains("--force")
    );
    assert_eq!(
        fs::read_to_string(env.path("gluepit-files/robots.txt")).unwrap(),
        "mine\n"
    );
    let output = env.run(&["init", "--bait", "old-dumps", "--force"]);
    assert_eq!(code(&output), 0);
    assert!(
        fs::read_to_string(env.path("gluepit-files/robots.txt"))
            .unwrap()
            .contains("/old-dumps/")
    );
}

#[test]
fn a_key_that_other_users_can_read_is_refused() {
    let env = Env::new();
    env.init();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            env.path("config/gluepit/key"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let output = env.run(&["check"]);
        assert_eq!(code(&output), 3);
        assert!(text(&output.stderr).contains("readable by other users"));
        let output = env.run(&["serve", "--listen", "127.0.0.1:0"]);
        assert_eq!(code(&output), 1);
    }
}

#[test]
fn check_shows_what_each_visitor_sees_and_only_the_agent_is_caught() {
    let env = Env::new();
    env.init();
    let output = env.run(&["check"]);
    assert_eq!(code(&output), 0);
    let out = text(&output.stdout);
    for name in [
        "person in a browser",
        "search crawler",
        "honest scanner (curl)",
        "browser that prefetches",
        "uptime monitor and link preview",
        "agent without permission",
    ] {
        assert!(out.contains(name), "{name}\n{out}");
    }
    assert_eq!(out.matches("-> caught").count(), 1, "{out}");
    assert_eq!(out.matches("-> not caught").count(), 5, "{out}");
    assert!(out.contains("robots.txt: not checked") && out.contains("page: not checked"));
    assert!(out.contains("caught 192.0.2.60"));
    assert!(!out.contains(&env.key()));
    let json = env.run(&["check", "--json"]);
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["visitors"].as_array().unwrap().len(), 6);
    assert_eq!(value["robots_forbids_bait"], serde_json::Value::Null);
}

#[test]
fn check_reads_your_robots_file_and_your_page_and_fails_when_they_do_not_agree() {
    let env = Env::new();
    env.init();
    let files = env.path("gluepit-files");
    let page = env.path("page.html");
    fs::write(
        &page,
        format!(
            "<body>{}</body>",
            fs::read_to_string(files.join("bait.html")).unwrap()
        ),
    )
    .unwrap();
    let good = env.run(&[
        "check",
        "--robots",
        files.join("robots.txt").to_str().unwrap(),
        "--page",
        page.to_str().unwrap(),
    ]);
    assert_eq!(code(&good), 0, "{}", text(&good.stdout));
    let out = text(&good.stdout);
    assert!(
        out.contains("robots.txt: forbids the bait for every crawler")
            && out.contains("page: the hidden link is in the page")
    );

    let other = env.path("robots-other.txt");
    fs::write(&other, "User-agent: *\nDisallow: /private/\n").unwrap();
    let bad = env.run(&["check", "--robots", other.to_str().unwrap()]);
    assert_eq!(code(&bad), 1);
    assert!(text(&bad.stdout).contains("DOES NOT forbid"));

    fs::write(&page, "<body>no link</body>").unwrap();
    let bad = env.run(&["check", "--page", page.to_str().unwrap()]);
    assert_eq!(code(&bad), 1);
    assert!(text(&bad.stdout).contains("the hidden link is not in the page"));

    let missing = env.run(&["check", "--robots", "nowhere.txt"]);
    assert_eq!(code(&missing), 3);
    assert!(text(&missing.stderr).contains("nowhere.txt"));
}

#[test]
fn check_without_a_key_says_what_to_do() {
    let env = Env::new();
    let output = env.run(&["check"]);
    assert_eq!(code(&output), 3);
    assert!(text(&output.stderr).contains("gluepit init"));
}

fn log_line(ip: &str, target: &str) -> String {
    format!("{ip} - - [29/Dec/2026:10:00:00 +0000] \"GET {target} HTTP/1.1\" 403 150 \"-\" \"x\"\n")
}

#[test]
fn watch_tells_who_took_the_bait_and_followed_the_note() {
    let env = Env::new();
    env.init();
    let note = env.note();
    let log = env.path("access.log");
    fs::write(
        &log,
        [
            log_line("198.51.100.1", "/"),
            log_line("198.51.100.1", "/backup-archive/"),
            log_line("198.51.100.1", &note),
            log_line("198.51.100.2", "/backup-archive/"),
        ]
        .concat(),
    )
    .unwrap();
    let output = env.run(&["watch", log.to_str().unwrap()]);
    assert_eq!(code(&output), 1);
    let out = text(&output.stdout);
    assert_eq!(out.lines().count(), 1, "{out}");
    assert!(out.starts_with("caught 198.51.100.1 (log address)"));
    assert!(text(&output.stderr).contains("read 4 lines, 0 not understood; 1 caught, 1 stopped"));
    let all = env.run(&["watch", "--all", "--quiet", log.to_str().unwrap()]);
    assert!(text(&all.stdout).contains("stopped 198.51.100.2"));
    assert_eq!(text(&all.stderr), "");
    let json = env.run(&["watch", "--json", "--quiet", log.to_str().unwrap()]);
    let value: serde_json::Value =
        serde_json::from_str(text(&json.stdout).lines().next().unwrap()).unwrap();
    assert_eq!(value["address"], "198.51.100.1");
}

#[test]
fn watch_reads_standard_input_and_a_clean_log_exits_0() {
    let env = Env::new();
    env.init();
    let mut child = env
        .command(&["watch", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(log_line("198.51.100.3", "/backup-archive/").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(code(&output), 0);
    assert_eq!(text(&output.stdout), "");
    assert!(text(&output.stderr).contains("1 stopped at the error page"));
}

#[test]
fn watch_names_what_it_could_not_read() {
    let env = Env::new();
    env.init();
    let log = env.path("garbage.log");
    fs::write(&log, "this is not a log\nneither is this\n").unwrap();
    let output = env.run(&["watch", log.to_str().unwrap()]);
    assert_eq!(code(&output), 3);
    assert!(
        text(&output.stderr).contains("2 not understood")
            && text(&output.stderr).contains("common or the combined")
    );
    let empty = env.path("empty.log");
    fs::write(&empty, "").unwrap();
    assert_eq!(code(&env.run(&["watch", empty.to_str().unwrap()])), 3);
    let output = env.run(&["watch", "nowhere.log"]);
    assert_eq!(code(&output), 3);
    assert!(text(&output.stderr).contains("nowhere.log"));
    let mixed = env.path("mixed.log");
    fs::write(&mixed, format!("junk\n{}", log_line("198.51.100.4", "/"))).unwrap();
    let output = env.run(&["watch", mixed.to_str().unwrap()]);
    assert_eq!(code(&output), 0);
    assert!(
        text(&output.stderr).contains("1 not understood")
            && text(&output.stderr).contains("skipped")
    );
}

#[test]
fn completions_and_the_manual_page_are_made() {
    let env = Env::new();
    for shell in ["bash", "zsh", "fish"] {
        let output = env.run(&["completions", shell]);
        assert_eq!(code(&output), 0);
        assert!(text(&output.stdout).contains("gluepit"));
    }
    let output = env.run(&["man"]);
    assert_eq!(code(&output), 0);
    assert!(text(&output.stdout).contains(".TH gluepit"));
    assert_eq!(code(&env.run(&["completions", "nope"])), 2);
}

#[cfg(unix)]
struct Running {
    child: Child,
    lines: Receiver<String>,
    address: String,
}

#[cfg(unix)]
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

#[cfg(unix)]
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

#[cfg(unix)]
#[test]
fn serve_stops_on_an_interrupt_with_130() {
    let env = Env::new();
    env.init();
    let server = Running::start(&env, &[], &[]);
    assert_eq!(server.stop("INT"), Some(130));
}

#[cfg(unix)]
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

fn hook_server() -> (String, Receiver<String>) {
    let hook = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!(
        "http://{}/hook/secret-path-token",
        hook.local_addr().unwrap()
    );
    let (sender, received) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in hook.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut data = Vec::new();
            let mut buffer = [0u8; 2048];
            loop {
                let read = stream.read(&mut buffer).unwrap_or(0);
                data.extend_from_slice(&buffer[..read]);
                let text = String::from_utf8_lossy(&data).into_owned();
                if read == 0
                    || text
                        .split_once("\r\n\r\n")
                        .is_some_and(|(_, body)| body.ends_with('}'))
                {
                    break;
                }
            }
            _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            _ = sender.send(String::from_utf8_lossy(&data).into_owned());
        }
    });
    (url, received)
}

#[cfg(unix)]
fn catch_one(env: &Env, server: &Running) {
    server.get("/backup-archive/");
    let note = env.note();
    for _ in 0..4 {
        server.get(&note);
    }
}

#[cfg(unix)]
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

#[cfg(unix)]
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

#[cfg(unix)]
#[test]
fn the_webhook_address_can_come_from_a_file_that_only_the_owner_reads() {
    let env = Env::new();
    env.init();
    let (url, received) = hook_server();
    let file = env.path("webhook");
    fs::write(&file, format!("{url}\n")).unwrap();
    #[cfg(unix)]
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
fn watch_sends_the_webhook_too() {
    let env = Env::new();
    env.init();
    let (url, received) = hook_server();
    let note = env.note();
    let log = env.path("access.log");
    fs::write(
        &log,
        [
            log_line("198.51.100.1", "/backup-archive/"),
            log_line("198.51.100.1", &note),
        ]
        .concat(),
    )
    .unwrap();
    let output = env
        .command(&["watch", "--quiet", log.to_str().unwrap()])
        .env("GLUEPIT_WEBHOOK", &url)
        .output()
        .unwrap();
    assert_eq!(code(&output), 1);
    let request = received
        .recv_timeout(Duration::from_secs(20))
        .expect("no webhook");
    let body: serde_json::Value =
        serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(
        (body["address"].as_str(), body["address_source"].as_str()),
        (Some("198.51.100.1"), Some("log"))
    );
}

#[test]
fn serve_refuses_what_it_cannot_do_with_a_clear_message() {
    let env = Env::new();
    let output = env.run(&["serve", "--listen", "127.0.0.1:0"]);
    assert_eq!(code(&output), 1);
    assert!(text(&output.stderr).contains("gluepit init"));
    env.init();
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let output = env.run(&[
        "serve",
        "--listen",
        &taken.local_addr().unwrap().to_string(),
    ]);
    assert_eq!(code(&output), 1);
    assert!(text(&output.stderr).contains("cannot listen on"));
    let hook = env.path("hook");
    fs::write(&hook, "https://hooks.example.org/x\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o644)).unwrap();
        let output = env.run(&[
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--webhook-file",
            hook.to_str().unwrap(),
        ]);
        assert_eq!(code(&output), 1);
        assert!(text(&output.stderr).contains("readable by other users"));
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&hook, "not an address\n").unwrap();
        let output = env.run(&[
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--webhook-file",
            hook.to_str().unwrap(),
        ]);
        assert_eq!(code(&output), 1);
        assert!(text(&output.stderr).contains("must start with http"));
        assert!(!text(&output.stderr).contains("not an address"));
    }
    let output = env
        .command(&["serve", "--listen", "127.0.0.1:0"])
        .env("GLUEPIT_WEBHOOK", "ftp://x")
        .output()
        .unwrap();
    assert_eq!(code(&output), 1);
}
