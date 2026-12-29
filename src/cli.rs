use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};

use crate::alert::{Log, Notifier, Webhook};
use crate::check::{self, Inputs};
use crate::clients::{Clients, Limits};
use crate::files;
use crate::key::{Key, KeyError};
use crate::page::Status;
use crate::peer::{Cidr, Proxies};
use crate::route::{DEFAULT_BAIT, Layout};
use crate::server::{self, Settings};
use crate::trap::Trap;
use crate::watch::{self, Options};

const FAILED: u8 = 1;
const WRONG_USAGE: u8 = 2;
const UNFINISHED: u8 = 3;

const HELP: &str = "\
gluepit protects your own website: it waits, it reaches out to nothing but the
webhook you name, and it blocks nothing. A client is caught only after it asked
for a hidden path that robots.txt forbids and then followed the note in the
error page. A person who does both by hand looks the same, and an address can
be shared: look before you block.

Examples:
  gluepit init
  gluepit check
  gluepit serve --upstream 127.0.0.1:3000
  gluepit watch /var/log/nginx/access.log

Exit codes:
  0    success; for check and watch: nothing wrong, nobody caught
  1    failure; for check: something is wrong; for watch: somebody was caught
  2    wrong usage
  3    check or watch could not finish
  129  stopped because the terminal closed
  130  stopped by Ctrl-C
  143  stopped by a termination signal";

const SERVE_HELP: &str = "\
Without --upstream only the bait and the trap answer and every other path is
404: use that beside your own web server, which sends only the bait folder to
gluepit (see the files made by init). Your site then stays up when gluepit
stops. With --upstream gluepit sits in front: it forwards every other request
to your site over plain http and changes nothing in it except the
X-Forwarded-For header, and when gluepit stops the site is gone. Only HTTP/1.1
is spoken: put it behind the server that ends TLS, and name that server with
--trusted-proxy, or all visitors are one address. That server must write
X-Forwarded-For itself, as the files nginx-front.conf and caddy-front.conf made
by init do. Without it a client chooses its address; gluepit sees that the
server did not send the mark of those files and the alert says so.

The client address is the address of the connection. Behind a CDN or a proxy
that is the address of the proxy: name it with --trusted-proxy and gluepit
reads the address from X-Forwarded-For, or from --client-header, for
connections from that network only.

The webhook address is read from the file named by --webhook-file or from the
environment variable GLUEPIT_WEBHOOK. It gets one JSON POST per client.

Example:
  GLUEPIT_WEBHOOK=https://hooks.example.org/x gluepit serve --upstream 127.0.0.1:3000";

const WATCH_HELP: &str = "\
Reads an access log in the common or combined format (nginx, Apache, Caddy
with that format) and tells who asked for the bait and then for the note, in
that order, from the same address. The address is the first field of the line:
behind a CDN configure your web server to log the real client address.
The log is read once, from a file or from - (standard input, for tail -F).

With --json every line is one object. The caught ones have the fields of the
webhook: event, time, address, address_source, did, warning and text.

Example:
  gluepit watch --all /var/log/nginx/access.log";

#[derive(Debug, Parser)]
#[command(name = "gluepit", version, about = "Protects your own website: leads an AI agent that probes it without permission into an endless trap and tells you its address", after_help = HELP)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Make the key and the files to drop into your site
    Init(Init),
    /// Run the bait and the trap, in front of your site or beside it
    #[command(after_help = SERVE_HELP)]
    Serve(Serve),
    /// Read an access log and tell who took the bait and followed the note
    #[command(after_help = WATCH_HELP)]
    Watch(Watch),
    /// Show what a person, a crawler, a scanner and an agent each see
    Check(Check),
    /// Print the completion script for a shell
    Completions { shell: clap_complete::Shell },
    /// Print the manual page
    Man,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Code {
    #[value(name = "403")]
    Forbidden,
    #[value(name = "401")]
    Unauthorized,
}

#[derive(Debug, Args)]
struct Common {
    /// The hidden folder, one name like /backup-archive/. Choose one your site does not use
    #[arg(long, default_value = DEFAULT_BAIT)]
    bait: String,
    /// The key that makes the note unguessable. Default: gluepit/key in the configuration directory
    #[arg(long, value_name = "FILE")]
    key_file: Option<PathBuf>,
    /// The status of the error page with the note
    #[arg(long, value_enum, default_value = "403")]
    status: Code,
}

#[derive(Debug, Args)]
struct Init {
    #[command(flatten)]
    common: Common,
    /// Where the files go
    #[arg(long, default_value = "gluepit-files", value_name = "DIR")]
    dir: PathBuf,
    /// Replace files that exist with other content
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct Serve {
    #[command(flatten)]
    common: Common,
    /// The address to listen on
    #[arg(long, default_value = "127.0.0.1:8080", value_name = "ADDRESS")]
    listen: SocketAddr,
    /// Your site, as host:port, spoken to over plain http
    #[arg(long, value_name = "HOST:PORT")]
    upstream: Option<String>,
    /// A proxy or network whose X-Forwarded-For is believed. Repeat for more
    #[arg(long = "trusted-proxy", value_name = "NETWORK")]
    trusted_proxy: Vec<Cidr>,
    /// A header that holds one client address, believed from trusted proxies only
    #[arg(long, value_name = "NAME")]
    client_header: Option<String>,
    /// A file that holds the webhook address
    #[arg(long, value_name = "FILE")]
    webhook_file: Option<PathBuf>,
    /// Most requests the trap serves one client
    #[arg(long, default_value_t = 500, value_name = "COUNT")]
    max_requests: u32,
    /// Most bytes the trap serves one client, like 2MiB
    #[arg(long, default_value = "2MiB", value_parser = parse_size, value_name = "SIZE")]
    max_bytes: u64,
    /// Longest the trap stays open for one client, like 15m
    #[arg(long, default_value = "15m", value_parser = parse_duration, value_name = "TIME")]
    max_time: Duration,
    /// Most trap connections at once for one client
    #[arg(long, default_value_t = 2, value_name = "COUNT")]
    max_client_connections: u32,
    /// Most trap connections at once in all
    #[arg(long, default_value_t = 64, value_name = "COUNT")]
    max_trap_connections: usize,
    /// Most connections at once in all
    #[arg(long, default_value_t = 4096, value_name = "COUNT")]
    max_connections: usize,
    /// Most connections at once from one address that is not a trusted proxy
    #[arg(long, default_value_t = 128, value_name = "COUNT")]
    max_connections_per_address: usize,
    /// The pause before each part of a trap page, like 200ms
    #[arg(long, default_value = "200ms", value_parser = parse_duration, value_name = "TIME")]
    drip: Duration,
    /// Leave out the start lines
    #[arg(long, short)]
    quiet: bool,
    /// Also log the first time an address asks for the bait
    #[arg(long, short)]
    verbose: bool,
}

#[derive(Debug, Args)]
struct Watch {
    #[command(flatten)]
    common: Common,
    /// The access log, or - for standard input
    log: PathBuf,
    /// A file that holds the webhook address
    #[arg(long, value_name = "FILE")]
    webhook_file: Option<PathBuf>,
    /// Also list the addresses that asked for the bait and stopped
    #[arg(long)]
    all: bool,
    /// One JSON object per line
    #[arg(long)]
    json: bool,
    /// Leave out the summary
    #[arg(long, short)]
    quiet: bool,
}

#[derive(Debug, Args)]
struct Check {
    #[command(flatten)]
    common: Common,
    /// Your robots.txt, to see that it forbids the bait
    #[arg(long, value_name = "FILE")]
    robots: Option<PathBuf>,
    /// A page of your site, to see that it holds the hidden link
    #[arg(long, value_name = "FILE")]
    page: Option<PathBuf>,
    /// The proxies you will name for serve, so that check says how addresses are read
    #[arg(long = "trusted-proxy", value_name = "NETWORK")]
    trusted_proxy: Vec<Cidr>,
    /// One JSON document
    #[arg(long)]
    json: bool,
}

fn parse_size(text: &str) -> Result<u64, String> {
    let split = text
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let number: u64 = number
        .parse()
        .map_err(|_| format!("{text:?} is not a size like 2MiB"))?;
    let factor: u64 = match unit.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kib" => 1 << 10,
        "m" | "mib" => 1 << 20,
        "g" | "gib" => 1 << 30,
        _ => return Err(format!("{text:?} is not a size like 2MiB")),
    };
    number
        .checked_mul(factor)
        .filter(|bytes| *bytes > 0)
        .ok_or_else(|| format!("{text:?} is not a size like 2MiB"))
}

fn parse_duration(text: &str) -> Result<Duration, String> {
    let split = text
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let number: u64 = number
        .parse()
        .map_err(|_| format!("{text:?} is not a time like 15m"))?;
    let milliseconds = match unit {
        "ms" => Some(1),
        "s" => Some(1000),
        "m" => Some(60_000),
        "h" => Some(3_600_000),
        _ => None,
    };
    let milliseconds = milliseconds.ok_or_else(|| format!("{text:?} is not a time like 15m"))?;
    number
        .checked_mul(milliseconds)
        .filter(|total| *total <= 7 * 24 * 3_600_000)
        .map(Duration::from_millis)
        .ok_or_else(|| format!("{text:?} is not a time like 15m"))
}

pub fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().collect();
    ExitCode::from(run(&arguments, &mut io::stdout().lock(), &mut io::stderr()))
}

pub fn run(arguments: &[OsString], out: &mut impl Write, err: &mut impl Write) -> u8 {
    let cli = match Cli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => {
            let text = error.render().to_string();
            return if error.use_stderr() {
                _ = write!(err, "{text}");
                WRONG_USAGE
            } else {
                finish(&write!(out, "{text}"), err)
            };
        }
    };
    let result = match cli.command {
        Command::Init(init) => init_command(&init, out),
        Command::Serve(serve) => serve_command(&serve, err),
        Command::Watch(watch) => watch_command(&watch, out, err),
        Command::Check(check) => check_command(&check, out),
        Command::Completions { shell } => {
            let mut command = Cli::command();
            let mut script = Vec::new();
            clap_complete::generate(shell, &mut command, "gluepit", &mut script);
            Ok(finish(&out.write_all(&script), err))
        }
        Command::Man => {
            let mut page = Vec::new();
            match clap_mangen::Man::new(Cli::command()).render(&mut page) {
                Ok(()) => Ok(finish(&out.write_all(&page), err)),
                Err(error) => Err(Failure::new(FAILED, error.to_string())),
            }
        }
    };
    match result {
        Ok(code) => code,
        Err(failure) => {
            _ = writeln!(err, "gluepit: {}", crate::text::clean(&failure.message));
            failure.code
        }
    }
}

struct Failure {
    code: u8,
    message: String,
}

impl Failure {
    fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

fn finish(result: &io::Result<()>, err: &mut impl Write) -> u8 {
    match result {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => {
            _ = writeln!(err, "gluepit: {error}");
            FAILED
        }
        _ => 0,
    }
}

fn key_path(common: &Common) -> Result<PathBuf, Failure> {
    common
        .key_file
        .clone()
        .or_else(Key::default_path)
        .ok_or_else(|| Failure::new(FAILED, "no place for the key: pass --key-file"))
}

fn status(code: Code) -> Status {
    match code {
        Code::Forbidden => Status::Forbidden,
        Code::Unauthorized => Status::Unauthorized,
    }
}

fn layout(common: &Common, key: &Key) -> Result<Layout, Failure> {
    Layout::new(&common.bait, key).map_err(|error| Failure::new(WRONG_USAGE, error.to_string()))
}

fn load(common: &Common, code: u8) -> Result<(Key, Layout), Failure> {
    let path = key_path(common)?;
    let key = Key::load(&path).map_err(|error| Failure::new(code, error.to_string()))?;
    let layout = layout(common, &key)?;
    Ok((key, layout))
}

fn init_command(init: &Init, out: &mut impl Write) -> Result<u8, Failure> {
    let path = key_path(&init.common)?;
    let (key, created) =
        Key::load_or_create(&path).map_err(|error| Failure::new(FAILED, error.to_string()))?;
    let layout = layout(&init.common, &key)?;
    let written = files::write(
        &init.dir,
        &files::all(&layout, status(init.common.status)),
        init.force,
    )
    .map_err(|error| Failure::new(FAILED, error.to_string()))?;
    let mut text = format!(
        "key    {} ({})\nbait   {}\n",
        path.display(),
        if created { "made" } else { "kept" },
        layout.bait()
    );
    for (path, state) in written {
        let state = match state {
            files::Written::New => "made",
            files::Written::Same => "kept",
            files::Written::Replaced => "replaced",
        };
        _ = writeln!(text, "file   {} ({state})", path.display());
    }
    text.push_str("\nnext: add robots.txt and bait.html to your site, route the bait folder with nginx.conf or caddy.conf, run gluepit serve beside your web server. gluepit check shows what the rules do: it does not look at your server\n");
    Ok(finish(&write!(out, "{text}"), &mut io::sink()))
}

fn private_file(path: &Path) -> Result<String, Failure> {
    let message = |error: &dyn std::fmt::Display| {
        Failure::new(FAILED, format!("{}: {error}", path.display()))
    };
    let metadata = fs::metadata(path).map_err(|error| message(&error))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(message(&"readable by other users, run chmod 600 on it"));
        }
    }
    if metadata.len() > 4096 {
        return Err(message(&"too large for a webhook address"));
    }
    fs::read_to_string(path)
        .map(|text| text.trim().to_owned())
        .map_err(|error| message(&error))
}

pub fn limit_to_ask_for(current: Option<u64>, maximum: Option<u64>) -> Option<u64> {
    let wanted = maximum.map_or(1_048_576, |maximum| maximum.min(1_048_576));
    current.filter(|current| *current < wanted).map(|_| wanted)
}

#[cfg(unix)]
fn file_limit() -> Option<u64> {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let before = getrlimit(Resource::Nofile);
    if let Some(wanted) = limit_to_ask_for(before.current, before.maximum) {
        for candidate in [wanted, 10_240] {
            let raised = Rlimit {
                current: Some(candidate),
                maximum: before.maximum,
            };
            if candidate > before.current.unwrap_or(0)
                && setrlimit(Resource::Nofile, raised).is_ok()
            {
                break;
            }
        }
    }
    getrlimit(Resource::Nofile).current
}

#[cfg(not(unix))]
fn file_limit() -> Option<u64> {
    None
}

fn webhook_url(file: Option<&PathBuf>) -> Result<Option<String>, Failure> {
    if let Some(path) = file {
        return private_file(path).map(Some);
    }
    Ok(std::env::var("GLUEPIT_WEBHOOK")
        .ok()
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty()))
}

fn webhook(file: Option<&PathBuf>, log: &Arc<Log>) -> Result<Option<Webhook>, Failure> {
    webhook_url(file)?
        .map(|url| {
            Webhook::start(&url, Arc::clone(log), Duration::from_secs(10))
                .map_err(|error| Failure::new(FAILED, error.to_string()))
        })
        .transpose()
}

fn serve_command(serve: &Serve, err: &mut impl Write) -> Result<u8, Failure> {
    let upstream = serve
        .upstream
        .as_deref()
        .map(server::parse_upstream)
        .transpose()
        .map_err(|message| Failure::new(WRONG_USAGE, message))?;
    let (key, layout) = load(&serve.common, FAILED)?;
    let log = Log::stderr();
    let notifier = Arc::new(Notifier::new(
        Some(Arc::clone(&log)),
        webhook(serve.webhook_file.as_ref(), &log)?,
    ));
    let limits = Limits {
        requests: serve.max_requests,
        bytes: serve.max_bytes,
        time: serve.max_time,
        connections: serve.max_client_connections,
        trap_connections: serve.max_trap_connections,
        table: Limits::default().table,
    };
    let trap = Arc::new(Trap::new(
        key,
        layout.clone(),
        status(serve.common.status),
        Clients::new(limits),
        Arc::clone(&notifier),
        serve.verbose,
    ));
    let (connections, file_limit) =
        server::connection_room(serve.max_connections, file_limit(), upstream.is_some());
    if let (Some(soft), false) = (file_limit, serve.quiet) {
        _ = writeln!(
            err,
            "gluepit: the open file limit is {soft}: at most {connections} connections at once"
        );
    }
    let settings = Settings {
        upstream: upstream.clone(),
        proxies: Proxies {
            trusted: serve.trusted_proxy.clone(),
            header: serve.client_header.clone(),
            marker: Some(layout.front_mark()),
        },
        drip: serve.drip,
        connections,
        connections_per_address: serve.max_connections_per_address,
        ..Settings::default()
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| Failure::new(FAILED, error.to_string()))?;
    let code = runtime.block_on(async {
        let mut signals = Signals::install().map_err(|error| Failure::new(FAILED, error.to_string()))?;
        let listener = tokio::net::TcpListener::bind(serve.listen)
            .await
            .map_err(|error| Failure::new(FAILED, format!("cannot listen on {}: {error}", serve.listen)))?;
        if !serve.quiet {
            let address = listener.local_addr().map_err(|error| Failure::new(FAILED, error.to_string()))?;
            let target = upstream.as_ref().map_or_else(
                || "no upstream: every path but the bait is 404".to_owned(),
                |upstream| format!("upstream {upstream}"),
            );
            _ = writeln!(err, "gluepit: listening on {address}, {target}");
            _ = writeln!(err, "gluepit: bait {}, error page {}", layout.bait(), status(serve.common.status).code());
            if serve.trusted_proxy.is_empty() {
                _ = writeln!(err, "gluepit: no trusted proxy named: the address of a visitor is the address of the connection. A local or private peer is taken as one server for all visitors, so no limit per address is used for it and the alert says the address may be a proxy's. Name your TLS server, web server or CDN with --trusted-proxy. Behind a CDN? Set the real address in nginx first: README, Behind a CDN");
            }
        }
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(server::run(listener, trap, settings, Some(log), async move {
            _ = receiver.await;
        }));
        let finished = supervise(signals.wait(), server, sender, err).await;
        notifier.finish(Duration::from_secs(5));
        finished
    })?;
    Ok(code)
}

async fn supervise(
    signal: impl Future<Output = u8>,
    mut server: tokio::task::JoinHandle<io::Result<()>>,
    stop: tokio::sync::oneshot::Sender<()>,
    err: &mut impl Write,
) -> Result<u8, Failure> {
    let (code, finished) = tokio::select! {
        code = signal => {
            _ = writeln!(err, "gluepit: stopping on signal {}", code - 128);
            _ = stop.send(());
            (code, (&mut server).await)
        }
        finished = &mut server => (FAILED, finished),
    };
    match finished {
        Ok(Ok(())) if code == FAILED => Err(Failure::new(FAILED, "the server stopped by itself")),
        Ok(Ok(())) => Ok(code),
        Ok(Err(error)) => Err(Failure::new(FAILED, error.to_string())),
        Err(error) => Err(Failure::new(FAILED, error.to_string())),
    }
}

#[cfg(unix)]
struct Signals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
    hangup: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl Signals {
    fn install() -> io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
            hangup: signal(SignalKind::hangup())?,
        })
    }

    async fn wait(&mut self) -> u8 {
        tokio::select! {
            _ = self.interrupt.recv() => 130,
            _ = self.terminate.recv() => 143,
            _ = self.hangup.recv() => 129,
        }
    }
}

#[cfg(not(unix))]
struct Signals;

#[cfg(not(unix))]
impl Signals {
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the same call as on unix, where the signals can fail to install"
    )]
    fn install() -> io::Result<Self> {
        Ok(Self)
    }

    async fn wait(&mut self) -> u8 {
        tokio::signal::ctrl_c().await.map_or(FAILED, |()| 130)
    }
}

fn watch_command(watch: &Watch, out: &mut impl Write, err: &mut impl Write) -> Result<u8, Failure> {
    let (_, layout) = load(&watch.common, UNFINISHED)?;
    let log = Log::stderr();
    let webhook = webhook(watch.webhook_file.as_ref(), &log)
        .map_err(|failure| Failure::new(UNFINISHED, failure.message))?;
    let notifier = Notifier::new(None, webhook);
    let options = Options {
        all: watch.all,
        json: watch.json,
    };
    let summary = if watch.log.as_os_str() == "-" {
        watch::watch(io::stdin().lock(), &layout, &notifier, out, &options)
    } else {
        let file = File::open(&watch.log).map_err(|error| {
            Failure::new(UNFINISHED, format!("{}: {error}", watch.log.display()))
        })?;
        watch::watch(BufReader::new(file), &layout, &notifier, out, &options)
    };
    notifier.finish(Duration::from_secs(5));
    let summary = match summary {
        Ok(summary) => summary,
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => return Ok(0),
        Err(error) => return Err(Failure::new(UNFINISHED, error.to_string())),
    };
    let understood = summary.lines.saturating_sub(summary.not_understood);
    if !watch.quiet {
        let mut text = format!(
            "read {} lines, {} not understood; {} caught, {} stopped at the error page\n",
            summary.lines,
            summary.not_understood,
            summary.caught.len(),
            summary.stopped.len()
        );
        if summary.not_understood > 0 {
            text.push_str(
                "gluepit reads the common and the combined log format: the others were skipped\n",
            );
        }
        _ = write!(err, "{text}");
    }
    if summary.lines == 0 || understood == 0 {
        return Err(Failure::new(
            UNFINISHED,
            "no line of the log was understood: it needs the common or the combined log format",
        ));
    }
    Ok(u8::from(!summary.caught.is_empty()))
}

fn check_command(check: &Check, out: &mut impl Write) -> Result<u8, Failure> {
    let (key, layout) = load(&check.common, UNFINISHED)?;
    let read = |path: &Option<PathBuf>| {
        path.as_ref()
            .map(|path| {
                let metadata = fs::metadata(path).map_err(|error| {
                    Failure::new(UNFINISHED, format!("{}: {error}", path.display()))
                })?;
                if metadata.len() > 4 * 1024 * 1024 {
                    return Err(Failure::new(
                        UNFINISHED,
                        format!("{}: larger than 4 MiB", path.display()),
                    ));
                }
                fs::read_to_string(path).map_err(|error| {
                    Failure::new(UNFINISHED, format!("{}: {error}", path.display()))
                })
            })
            .transpose()
    };
    let robots = read(&check.robots)?;
    let page = read(&check.page)?;
    let report = check::check(Inputs {
        key,
        layout,
        status: status(check.common.status),
        limits: Limits::default(),
        robots: robots.as_deref(),
        page: page.as_deref(),
        proxies_named: !check.trusted_proxy.is_empty(),
    });
    let text = if check.json {
        format!("{}\n", report.json())
    } else {
        report.text()
    };
    let code = finish(&write!(out, "{text}"), &mut io::sink());
    Ok(if code != 0 {
        code
    } else {
        u8::from(report.problems() > 0)
    })
}

impl From<KeyError> for Failure {
    fn from(error: KeyError) -> Self {
        Self::new(FAILED, error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::future::pending;

    use super::*;

    #[test]
    fn the_limit_is_raised_to_the_hard_one_and_not_lowered() {
        assert_eq!(limit_to_ask_for(Some(256), Some(16_384)), Some(16_384));
        assert_eq!(limit_to_ask_for(Some(256), None), Some(1_048_576));
        assert_eq!(
            limit_to_ask_for(Some(256), Some(5_000_000)),
            Some(1_048_576)
        );
        assert_eq!(limit_to_ask_for(Some(16_384), Some(16_384)), None);
        assert_eq!(limit_to_ask_for(None, Some(16_384)), None);
    }

    #[tokio::test]
    async fn a_server_that_ends_by_itself_is_an_error_and_a_signal_is_its_code() {
        let (stop, _) = tokio::sync::oneshot::channel();
        let ended = tokio::spawn(async { Ok(()) });
        let mut err = Vec::new();
        let result = supervise(pending(), ended, stop, &mut err).await;
        assert!(matches!(result, Err(failure) if failure.message.contains("stopped by itself")));

        let (stop, stopped) = tokio::sync::oneshot::channel();
        let serving = tokio::spawn(async move {
            _ = stopped.await;
            Ok(())
        });
        let result = supervise(async { 143 }, serving, stop, &mut err).await;
        assert!(matches!(result, Ok(143)));
        assert!(String::from_utf8_lossy(&err).contains("stopping on signal 15"));
    }
}
