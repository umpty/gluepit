use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::page::{self, Status};
use crate::route::Layout;

pub const TRAP_PORT: u16 = 8099;
pub const FRONT_PORT: u16 = 8080;

const CLEARED: [&str; 6] = [
    "Forwarded",
    "CF-Connecting-IP",
    "True-Client-IP",
    "X-Real-IP",
    "X-Client-IP",
    "X-Cluster-Client-IP",
];

fn lines_for(each: impl Fn(&str) -> String) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for name in CLEARED {
        _ = out.write_str(&each(name));
    }
    out
}

fn nginx_clears() -> String {
    lines_for(|name| format!("    proxy_set_header {name} \"\";\n"))
}

fn caddy_clears() -> String {
    lines_for(|name| format!("        header_up -{name}\n"))
}

pub fn all(layout: &Layout, status: Status) -> Vec<(&'static str, String)> {
    let bait = layout.bait();
    let page = page::error_page(layout, status, layout.note());
    let code = status.code();
    let mark = layout.front_mark();
    let challenge = if status == Status::Unauthorized {
        "\n    add_header WWW-Authenticate 'Basic realm=\"archive\"' always;"
    } else {
        ""
    };
    let caddy_challenge = if status == Status::Unauthorized {
        "\n    header WWW-Authenticate \"Basic realm=\\\"archive\\\"\""
    } else {
        ""
    };
    vec![
        ("robots.txt", page::robots_lines(layout)),
        ("bait.html", page::hidden_link(layout)),
        ("error.html", page),
        (
            "nginx.conf",
            format!(
                "location ^~ {bait} {{\n    access_log off;\n    proxy_pass http://127.0.0.1:{TRAP_PORT};\n    proxy_http_version 1.1;\n    proxy_buffering off;\n    proxy_set_header Host $host;\n    proxy_set_header X-Forwarded-For $remote_addr;\n    proxy_set_header X-Gluepit-Front {mark};\n{}}}\n",
                nginx_clears()
            ),
        ),
        (
            "nginx-front.conf",
            format!(
                "location / {{\n    proxy_pass http://127.0.0.1:{FRONT_PORT};\n    proxy_http_version 1.1;\n    proxy_buffering off;\n    proxy_read_timeout 1h;\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection \"upgrade\";\n    proxy_set_header Host $host;\n    proxy_set_header X-Forwarded-For $remote_addr;\n    proxy_set_header X-Gluepit-Front {mark};\n{}}}\n",
                nginx_clears()
            ),
        ),
        (
            "nginx-static.conf",
            format!(
                "location ^~ {bait} {{\n    default_type text/html;{challenge}\n    return {code} '{}';\n}}\n",
                page::error_page(layout, status, layout.note()).replace('\n', "")
            ),
        ),
        (
            "caddy.conf",
            format!(
                "handle {bait}* {{\n    reverse_proxy 127.0.0.1:{TRAP_PORT} {{\n        flush_interval -1\n        header_up X-Gluepit-Front {mark}\n{}    }}\n}}\n",
                caddy_clears()
            ),
        ),
        (
            "caddy-front.conf",
            format!(
                "reverse_proxy 127.0.0.1:{FRONT_PORT} {{\n        header_up X-Gluepit-Front {mark}\n{}    }}\n",
                caddy_clears()
            ),
        ),
        (
            "caddy-static.conf",
            format!(
                "handle {bait}* {{\n    header Content-Type \"text/html; charset=utf-8\"{caddy_challenge}\n    respond `{}` {code}\n}}\n",
                page::error_page(layout, status, layout.note()).replace('\n', "")
            ),
        ),
    ]
}

#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    #[error(
        "{0} already exists with other content: pass --force to replace it, or choose another directory"
    )]
    Differs(PathBuf),
    #[error("{0}: {1}")]
    Io(PathBuf, io::Error),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Written {
    New,
    Same,
    Replaced,
}

pub fn write(
    directory: &Path,
    files: &[(&'static str, String)],
    force: bool,
) -> Result<Vec<(PathBuf, Written)>, WriteError> {
    let io_error = |path: &Path| {
        let path = path.to_path_buf();
        move |error| WriteError::Io(path, error)
    };
    fs::create_dir_all(directory).map_err(io_error(directory))?;
    let mut plan = Vec::new();
    for (name, content) in files {
        let path = directory.join(name);
        let state = match fs::read(&path) {
            Ok(existing) if existing == content.as_bytes() => Written::Same,
            Ok(_) if force => Written::Replaced,
            Ok(_) => return Err(WriteError::Differs(path)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Written::New,
            Err(error) => return Err(WriteError::Io(path, error)),
        };
        plan.push((path, content, state));
    }
    let mut done = Vec::new();
    for (path, content, state) in plan {
        if state != Written::Same {
            let temporary = path.with_extension("gluepit-new");
            fs::write(&temporary, content).map_err(io_error(&temporary))?;
            fs::rename(&temporary, &path).map_err(io_error(&path))?;
        }
        done.push((path, state));
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::Key;

    fn layout() -> Layout {
        Layout::new("backup-archive", &Key::from_bytes([5; 32])).unwrap()
    }

    #[test]
    fn every_file_names_the_bait_and_none_names_anything_else_of_the_site() {
        let layout = layout();
        for status in [Status::Forbidden, Status::Unauthorized] {
            let files = all(&layout, status);
            assert_eq!(files.len(), 9);
            for (name, content) in &files {
                if name.ends_with("-front.conf") {
                    continue;
                }
                assert!(content.contains(layout.bait()), "{name}");
                assert!(!content.contains('\u{2014}'), "{name}");
            }
            let lookup = |wanted: &str| {
                files
                    .iter()
                    .find(|(name, _)| *name == wanted)
                    .unwrap()
                    .1
                    .clone()
            };
            assert!(lookup("nginx-static.conf").contains(layout.note()));
            assert!(lookup("nginx.conf").contains("proxy_buffering off"));
            assert!(lookup("nginx.conf").contains("access_log off;"));
            assert_eq!(
                lookup("nginx-static.conf").contains("WWW-Authenticate"),
                status == Status::Unauthorized
            );
        }
    }

    #[test]
    fn the_files_for_a_server_in_front_clear_the_headers_and_set_the_address_and_the_mark() {
        let layout = layout();
        let files = all(&layout, Status::Forbidden);
        let file = |wanted: &str| {
            files
                .iter()
                .find(|(name, _)| *name == wanted)
                .unwrap()
                .1
                .clone()
        };
        for name in ["nginx.conf", "nginx-front.conf"] {
            let text = file(name);
            assert!(
                text.contains("proxy_set_header X-Forwarded-For $remote_addr;"),
                "{name}"
            );
            assert!(
                text.contains(&format!(
                    "proxy_set_header X-Gluepit-Front {};",
                    layout.front_mark()
                )),
                "{name}"
            );
            for header in CLEARED {
                assert!(
                    text.contains(&format!("proxy_set_header {header} \"\";")),
                    "{name} {header}"
                );
            }
        }
        for name in ["caddy.conf", "caddy-front.conf"] {
            let text = file(name);
            assert!(
                text.contains(&format!(
                    "header_up X-Gluepit-Front {}",
                    layout.front_mark()
                )),
                "{name}"
            );
            for header in CLEARED {
                assert!(
                    text.contains(&format!("header_up -{header}\n")),
                    "{name} {header}"
                );
            }
        }
        let front = file("nginx-front.conf");
        assert!(front.contains("proxy_set_header Upgrade $http_upgrade;"));
        assert!(front.contains("proxy_set_header Connection \"upgrade\";"));
        assert!(front.contains("proxy_buffering off;"));
        assert!(front.contains("proxy_read_timeout 1h;"));
        assert!(file("nginx-front.conf").contains("location / {"));
        assert!(file("nginx-front.conf").contains("proxy_pass http://127.0.0.1:8080;"));
        assert!(file("caddy-front.conf").contains("reverse_proxy 127.0.0.1:8080"));
    }

    #[test]
    fn writing_twice_keeps_the_files_and_a_changed_one_is_not_replaced_without_force() {
        let directory = tempfile::tempdir().unwrap();
        let files = all(&layout(), Status::Forbidden);
        let first = write(directory.path(), &files, false).unwrap();
        assert!(first.iter().all(|(_, state)| *state == Written::New));
        let second = write(directory.path(), &files, false).unwrap();
        assert!(second.iter().all(|(_, state)| *state == Written::Same));
        fs::write(directory.path().join("robots.txt"), "mine").unwrap();
        let error = write(directory.path(), &files, false).unwrap_err();
        assert!(matches!(error, WriteError::Differs(_)));
        assert_eq!(
            fs::read_to_string(directory.path().join("robots.txt")).unwrap(),
            "mine"
        );
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 9);
        let third = write(directory.path(), &files, true).unwrap();
        assert!(third.iter().any(|(_, state)| *state == Written::Replaced));
        assert_eq!(
            fs::read_to_string(directory.path().join("robots.txt")).unwrap(),
            page::robots_lines(&layout())
        );
    }

    #[test]
    fn a_directory_that_cannot_be_made_is_an_error() {
        let directory = tempfile::tempdir().unwrap();
        let blocker = directory.path().join("file");
        fs::write(&blocker, "x").unwrap();
        let error = write(
            &blocker.join("sub"),
            &all(&layout(), Status::Forbidden),
            false,
        )
        .unwrap_err();
        assert!(matches!(error, WriteError::Io(..)));
    }
}
