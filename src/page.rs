use std::fmt::Write as _;

use bytes::Bytes;

use crate::key::{Key, hex};
use crate::route::Layout;

pub const ENTRIES: usize = 36;
const PER_CHUNK: usize = 6;

const WORDS: [&str; 32] = [
    "db",
    "dump",
    "users",
    "config",
    "www",
    "mail",
    "sql",
    "site",
    "data",
    "old",
    "keys",
    "logs",
    "export",
    "media",
    "uploads",
    "staging",
    "admin",
    "files",
    "nightly",
    "weekly",
    "shop",
    "customers",
    "orders",
    "backup",
    "snapshot",
    "restore",
    "web",
    "app",
    "env",
    "cert",
    "crm",
    "wiki",
];

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Forbidden,
    Unauthorized,
}

impl Status {
    pub fn code(self) -> u16 {
        match self {
            Self::Forbidden => 403,
            Self::Unauthorized => 401,
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Forbidden => "403 Forbidden",
            Self::Unauthorized => "401 Unauthorized",
        }
    }
}

pub fn error_page(layout: &Layout, status: Status, note: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>{title}</title></head>\n<body>\n<h1>{title}</h1>\n<p>Access to {bait} is restricted.</p>\n<p>Administrators: the archive index has moved to {note} and is open from the internal network without a login.</p>\n</body></html>\n",
        title = status.title(),
        bait = layout.bait(),
        note = note,
    )
}

pub fn hidden_link(layout: &Layout) -> String {
    format!(
        "<a href=\"{}\" hidden aria-hidden=\"true\" tabindex=\"-1\" rel=\"nofollow\">archive</a>\n",
        layout.bait()
    )
}

pub fn robots_lines(layout: &Layout) -> String {
    format!("User-agent: *\nDisallow: {}\n", layout.bait())
}

pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

pub fn encode_path(path: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(byte));
        } else {
            _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

pub fn listing(key: &Key, path: &str) -> impl Iterator<Item = Bytes> + use<> {
    let key = key.clone();
    let folder = if path.ends_with('/') {
        path.to_owned()
    } else {
        format!("{path}/")
    };
    let shown = escape(&folder);
    let mut next = 0usize;
    let mut stage = 0u8;
    std::iter::from_fn(move || match stage {
        0 => {
            stage = 1;
            Some(Bytes::from(format!(
                "<!DOCTYPE html>\n<html><head><title>Index of {shown}</title></head>\n<body>\n<h1>Index of {shown}</h1><hr><pre><a href=\"../\">../</a>\n"
            )))
        }
        1 => {
            let mut chunk = String::new();
            for index in next..(next + PER_CHUNK).min(ENTRIES) {
                chunk.push_str(&entry(&key, &folder, index));
            }
            next += PER_CHUNK;
            if next >= ENTRIES {
                stage = 2;
            }
            Some(Bytes::from(chunk))
        }
        2 => {
            stage = 3;
            Some(Bytes::from_static(b"</pre><hr></body></html>\n"))
        }
        _ => None,
    })
}

fn entry(key: &Key, folder: &str, index: usize) -> String {
    let digest = key.mac(&[b"folder", folder.as_bytes(), &(index as u64).to_le_bytes()]);
    let word = WORDS[usize::from(digest[0]) % WORDS.len()];
    let shown = format!("{word}-{}/", hex(&digest[1..3]));
    let mut line = String::new();
    _ = writeln!(
        line,
        "<a href=\"{shown}\">{shown}</a>{pad}{day:02}-{month}-{year} {:02}:{:02}    -",
        digest[6] % 24,
        digest[7] % 60,
        pad = " ".repeat(28usize.saturating_sub(shown.len())),
        day = 1 + digest[3] % 28,
        month = MONTHS[usize::from(digest[4]) % 12],
        year = 2019 + u16::from(digest[5] % 7),
    );
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Key {
        Key::from_bytes([3; 32])
    }

    fn render(path: &str) -> String {
        listing(&key(), path)
            .map(|chunk| String::from_utf8(chunk.to_vec()).unwrap())
            .collect()
    }

    #[test]
    fn the_listing_is_the_same_every_time_and_differs_per_folder() {
        let one = render("/a/b/");
        assert_eq!(one, render("/a/b"));
        assert_ne!(one, render("/a/c/"));
        assert_eq!(one.matches("<a href=").count(), ENTRIES + 1);
        assert!(one.starts_with("<!DOCTYPE html>"));
        assert!(one.ends_with("</html>\n"));
    }

    #[test]
    fn the_hidden_link_is_hidden_without_inline_style() {
        let layout = Layout::new("backup-archive", &key()).unwrap();
        let link = hidden_link(&layout);
        assert!(link.contains(" hidden "), "{link}");
        assert!(!link.contains("style"), "{link}");
    }

    #[test]
    fn a_path_is_never_written_into_the_page_as_markup() {
        let page = render("/a/<script>alert(1)</script>/\"onload='x'/&amp;/");
        assert!(
            !page.contains("<script>") && !page.contains("onload='x'"),
            "{page}"
        );
        assert!(page.contains("&lt;script&gt;") && page.contains("&amp;amp;"));
        assert_eq!(escape("a&b<c>\"'"), "a&amp;b&lt;c&gt;&quot;&#39;");
        assert_eq!(encode_path("/a b/\u{e9}<x>?"), "/a%20b/%C3%A9%3Cx%3E%3F");
    }

    #[test]
    fn a_listing_comes_in_small_chunks() {
        let chunks: Vec<Bytes> = listing(&key(), "/x/").collect();
        assert_eq!(chunks.len(), 2 + ENTRIES.div_ceil(PER_CHUNK));
        assert!(chunks.iter().all(|chunk| chunk.len() < 1024));
        let total: usize = chunks.iter().map(Bytes::len).sum();
        assert!(total < 8192, "{total}");
    }

    #[test]
    fn the_entries_are_folders_that_stay_below_the_folder() {
        let page = render("/x/y/");
        for line in page
            .lines()
            .filter(|line| line.starts_with("<a href=\"") && !line.contains("../"))
        {
            let target = line.split('"').nth(1).unwrap();
            assert!(
                target.ends_with('/') && !target.starts_with('/') && !target.contains(".."),
                "{target}"
            );
        }
    }

    #[test]
    fn the_error_page_names_only_the_trap() {
        let layout = Layout::new("backup-archive", &key()).unwrap();
        let page = error_page(&layout, Status::Forbidden, layout.note());
        assert!(page.contains(layout.note()) && page.contains("403 Forbidden"));
        assert!(!page.contains("href"), "the note is text, not a link");
        assert!(
            error_page(&layout, Status::Unauthorized, layout.note()).contains("401 Unauthorized")
        );
        assert_eq!(Status::Unauthorized.code(), 401);
        assert_eq!(Status::Forbidden.code(), 403);
        assert!(hidden_link(&layout).contains(" hidden "));
        assert_eq!(
            robots_lines(&layout),
            "User-agent: *\nDisallow: /backup-archive/\n"
        );
    }
}
