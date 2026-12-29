use crate::clients::ClientId;
use crate::key::{Key, hex};

pub const DEFAULT_BAIT: &str = "/backup-archive/";
const MAX_PATH: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BaitError {
    #[error("the bait path {0:?} must be one folder name like /backup-archive/")]
    Shape(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    Bait,
    Note { token: String, path: String },
    TooLong,
    Other,
}

#[derive(Debug, Clone)]
pub struct Layout {
    bait: String,
    note: String,
    token: String,
    key: Key,
}

impl Layout {
    pub fn new(bait: &str, key: &Key) -> Result<Self, BaitError> {
        let bad = || BaitError::Shape(bait.to_owned());
        let name = bait.trim_matches('/');
        let plain = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.');
        if name.is_empty()
            || name.len() > 64
            || name.starts_with('.')
            || !name.bytes().all(plain)
            || matches!(name, "." | "..")
            || name.eq_ignore_ascii_case("robots.txt")
        {
            return Err(bad());
        }
        let bait = format!("/{name}/");
        let token = key.note_id();
        let note = format!("{bait}{token}/");
        Ok(Self {
            bait,
            note,
            token,
            key: key.clone(),
        })
    }

    pub fn bait(&self) -> &str {
        &self.bait
    }

    pub fn note(&self) -> &str {
        &self.note
    }

    pub fn front_mark(&self) -> String {
        hex(&self.key.mac(&[b"front"])[..12])
    }

    pub fn static_token(&self) -> &str {
        &self.token
    }

    pub fn token_for(&self, id: ClientId) -> String {
        hex(&self
            .key
            .mac(&[b"client note", id.address().to_string().as_bytes()])[..6])
    }

    pub fn note_for(&self, id: ClientId) -> String {
        format!("{}{}/", self.bait, self.token_for(id))
    }

    fn token_of(&self, path: &str) -> Option<String> {
        let rest = path.strip_prefix(self.bait.as_str())?;
        let segment = rest.split('/').next()?;
        let proper = segment.len() == 12
            && segment
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        proper.then(|| segment.to_owned())
    }

    pub fn classify(&self, target: &str) -> Route {
        let end = target.find(['?', '#']).unwrap_or(target.len());
        let collapsed = collapse_slashes(&target[..end]);
        let raw_route = |long: bool| {
            if let Some(token) = self.token_of(&collapsed) {
                if long {
                    return Route::TooLong;
                }
                return Route::Note {
                    token,
                    path: collapsed.clone(),
                };
            }
            if collapsed.starts_with(&self.bait) || format!("{collapsed}/") == self.bait {
                Route::Bait
            } else {
                Route::Other
            }
        };
        if target.len() > MAX_PATH {
            return raw_route(true);
        }
        let Some(path) = normalize(target) else {
            return match raw_route(false) {
                Route::Note { .. } => Route::Bait,
                other => other,
            };
        };
        if let Some(token) = self.token_of(&path) {
            return Route::Note { token, path };
        }
        let with_slash = if path.ends_with('/') {
            path.clone()
        } else {
            format!("{path}/")
        };
        if with_slash == self.bait || path.starts_with(&self.bait) {
            return Route::Bait;
        }
        Route::Other
    }
}

fn collapse_slashes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        if character != '/' || !out.ends_with('/') {
            out.push(character);
        }
    }
    out
}

pub fn normalize(target: &str) -> Option<String> {
    let end = target.find(['?', '#']).unwrap_or(target.len());
    let raw = &target[..end];
    if !raw.starts_with('/') || raw.len() > MAX_PATH {
        return None;
    }
    let decoded = percent_decode(raw)?;
    let mut parts: Vec<&str> = Vec::new();
    let trailing = decoded.ends_with('/') || decoded.ends_with("/.") || decoded.ends_with("/..");
    for part in decoded.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let mut path = format!("/{}", parts.join("/"));
    if trailing && !path.ends_with('/') {
        path.push('/');
    }
    Some(path)
}

fn percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let pair = bytes.get(index + 1..index + 3)?;
            let value = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
            out.push(value);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out)
        .ok()
        .filter(|text| !text.contains('\0'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> Layout {
        Layout::new("backup-archive", &Key::from_bytes([7; 32])).unwrap()
    }

    #[test]
    fn classifies_the_bait_and_the_note() {
        let layout = layout();
        let note = layout.note().to_owned();
        assert_eq!(layout.classify("/backup-archive/"), Route::Bait);
        assert_eq!(layout.classify("/backup-archive"), Route::Bait);
        assert_eq!(layout.classify("/backup-archive/other/x"), Route::Bait);
        assert_eq!(layout.classify("/backup-archive/?a=1"), Route::Bait);
        assert!(matches!(layout.classify(&note), Route::Note { .. }));
        assert!(matches!(
            layout.classify(&format!("{note}a/b/")),
            Route::Note { .. }
        ));
        assert!(matches!(
            layout.classify(note.trim_end_matches('/')),
            Route::Note { .. }
        ));
        for other in [
            "/",
            "/index.html",
            "/backup",
            "/backup-archives/",
            "/robots.txt",
            "*",
            "",
        ] {
            assert_eq!(layout.classify(other), Route::Other, "{other}");
        }
    }

    #[test]
    fn spellings_of_the_same_path_are_the_same_route() {
        let layout = layout();
        let note = layout.note().to_owned();
        for spelling in [
            "/%62ackup-archive/".to_owned(),
            "//backup-archive//".to_owned(),
            "/x/../backup-archive/".to_owned(),
            "/./backup-archive/.".to_owned(),
            "/backup-archive/%2e%2e/backup-archive/".to_owned(),
        ] {
            assert_eq!(layout.classify(&spelling), Route::Bait, "{spelling}");
        }
        let encoded = note.replace("backup", "%62ackup");
        assert!(matches!(layout.classify(&encoded), Route::Note { .. }));
        for broken in ["/a%zz", "/%", "/%ff", "/a%00b"] {
            assert_eq!(layout.classify(broken), Route::Other, "{broken}");
        }
    }

    #[test]
    fn a_note_of_another_key_has_another_token() {
        let other = Layout::new("backup-archive", &Key::from_bytes([8; 32])).unwrap();
        let Route::Note { token, .. } = layout().classify(other.note()) else {
            panic!("not a note");
        };
        assert_ne!(token, layout().static_token());
    }

    #[test]
    fn every_client_has_its_own_note() {
        let layout = layout();
        let one = ClientId::new("203.0.113.1".parse().unwrap());
        let two = ClientId::new("203.0.113.2".parse().unwrap());
        assert_ne!(layout.note_for(one), layout.note_for(two));
        assert_ne!(layout.note_for(one), layout.note());
        assert_eq!(layout.note_for(one), layout.note_for(one));
        let Route::Note { token, .. } = layout.classify(&layout.note_for(one)) else {
            panic!("not a note");
        };
        assert_eq!(token, layout.token_for(one));
    }

    #[test]
    fn long_paths_below_the_bait_stay_in_the_bait() {
        let layout = layout();
        let long = |start: &str| format!("{start}{}", "a/".repeat(2000));
        assert_eq!(layout.classify(&long("/backup-archive/")), Route::Bait);
        assert_eq!(layout.classify(&long(layout.note())), Route::TooLong);
        assert_eq!(layout.classify(&long("/other/")), Route::Other);
    }

    #[test]
    fn a_path_that_cannot_be_read_is_bait_when_its_text_starts_with_the_bait() {
        let layout = layout();
        for target in [
            "/backup-archive/%ff",
            "/backup-archive/%zz",
            "//backup-archive/%",
            "///backup-archive/x%00",
        ] {
            assert_eq!(layout.classify(target), Route::Bait, "{target}");
        }
        let long = format!("//backup-archive/{}", "a/".repeat(2000));
        assert_eq!(layout.classify(&long), Route::Bait);
        assert_eq!(layout.classify("/other/%zz"), Route::Other);
    }

    #[test]
    fn bait_names_are_checked() {
        let key = Key::from_bytes([1; 32]);
        assert_eq!(Layout::new("/zip/", &key).unwrap().bait(), "/zip/");
        for bad in [
            "",
            "/",
            "a/b",
            "robots.txt",
            "..",
            ".x",
            "a b",
            "a?b",
            &"a".repeat(65),
            "na\u{ef}ve",
        ] {
            assert!(Layout::new(bad, &key).is_err(), "{bad}");
        }
    }
}
