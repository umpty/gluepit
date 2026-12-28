use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("no key file at {0}: run `gluepit init` first")]
    Missing(PathBuf),
    #[error("{0} is readable by other users: run `chmod 600` on it")]
    Open(PathBuf),
    #[error("{0} does not hold a key made by `gluepit init`")]
    Invalid(PathBuf),
    #[error("{0}: {1}")]
    Io(PathBuf, io::Error),
}

#[derive(Clone)]
pub struct Key([u8; 32]);

impl std::fmt::Debug for Key {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Key(..)")
    }
}

impl Key {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn default_path() -> Option<PathBuf> {
        let from = |name| std::env::var_os(name).filter(|value| !value.is_empty());
        let base = if let Some(xdg) = from("XDG_CONFIG_HOME") {
            PathBuf::from(xdg)
        } else {
            let home = PathBuf::from(from("HOME")?);
            if cfg!(target_os = "macos") {
                home.join("Library/Application Support")
            } else {
                home.join(".config")
            }
        };
        Some(base.join("gluepit/key"))
    }

    pub fn load(path: &Path) -> Result<Self, KeyError> {
        let io_error = |error| KeyError::Io(path.to_path_buf(), error);
        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(KeyError::Missing(path.to_path_buf()));
            }
            Err(error) => return Err(io_error(error)),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(KeyError::Open(path.to_path_buf()));
            }
        }
        if metadata.len() > 256 {
            return Err(KeyError::Invalid(path.to_path_buf()));
        }
        let text = fs::read_to_string(path).map_err(|error| {
            if error.kind() == io::ErrorKind::InvalidData {
                KeyError::Invalid(path.to_path_buf())
            } else {
                io_error(error)
            }
        })?;
        let hex = text.trim();
        if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(KeyError::Invalid(path.to_path_buf()));
        }
        let mut bytes = [0u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)
                .map_err(|_| KeyError::Invalid(path.to_path_buf()))?;
        }
        Ok(Self(bytes))
    }

    pub fn create(path: &Path) -> Result<Self, KeyError> {
        let io_error = |error| KeyError::Io(path.to_path_buf(), error);
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes)
            .map_err(|error| io_error(io::Error::other(error.to_string())))?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(io_error)?;
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path).map_err(io_error)?;
        writeln!(file, "{}", hex(&bytes)).map_err(io_error)?;
        file.sync_all().map_err(io_error)?;
        Ok(Self(bytes))
    }

    pub fn load_or_create(path: &Path) -> Result<(Self, bool), KeyError> {
        match Self::load(path) {
            Ok(key) => Ok((key, false)),
            Err(KeyError::Missing(_)) => Self::create(path).map(|key| (key, true)),
            Err(error) => Err(error),
        }
    }

    pub fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(&self.0);
        for part in parts {
            hasher.update(&(part.len() as u64).to_le_bytes());
            hasher.update(part);
        }
        *hasher.finalize().as_bytes()
    }

    pub fn note_id(&self) -> String {
        hex(&self.mac(&[b"note"])[..6])
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        _ = write!(out, "{byte:02x}");
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_once_and_loads_the_same_key() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("sub/key");
        let (first, created) = Key::load_or_create(&path).unwrap();
        let (second, again) = Key::load_or_create(&path).unwrap();
        assert!(created && !again);
        assert_eq!(first.note_id(), second.note_id());
        assert_eq!(first.note_id().len(), 12);
        assert!(matches!(Key::create(&path), Err(KeyError::Io(..))));
    }

    #[cfg(unix)]
    #[test]
    fn a_key_other_users_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("key");
        Key::create(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(Key::load(&path), Err(KeyError::Open(_))));
    }

    #[test]
    fn refuses_a_missing_or_foreign_file() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("none");
        assert!(matches!(Key::load(&missing), Err(KeyError::Missing(_))));
        for (name, content) in [
            ("short", "abc".as_bytes()),
            ("binary", &[0xff, 0xfe][..]),
            ("big", &[b'a'; 300][..]),
        ] {
            let path = directory.path().join(name);
            fs::write(&path, content).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            }
            assert!(
                matches!(Key::load(&path), Err(KeyError::Invalid(_))),
                "{name}"
            );
        }
    }

    #[test]
    fn different_keys_give_different_names() {
        let (one, two) = (Key::from_bytes([1; 32]), Key::from_bytes([2; 32]));
        assert_ne!(one.note_id(), two.note_id());
        assert_ne!(one.mac(&[b"a", b"bc"]), one.mac(&[b"ab", b"c"]));
    }
}
