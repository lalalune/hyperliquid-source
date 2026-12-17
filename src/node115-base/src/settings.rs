//! Node #115 optional settings. Files are checked before expanding the
//! home prefix. A second check inside the document reader can fail.
use crate::file_read::{Document, read_document};
use crate::{daily_liner::is_file, restart::expand_home};

/// Read a settings document only if the original path is a regular file.
/// The decoder is responsible for interpreting the complete payload.
///
/// # Errors
/// An initially present file cannot be read or decoded.
#[inline(never)]
#[track_caller]
pub fn read_optional<'a, T>(
    path: &str,
    home: impl FnOnce() -> &'a String,
    decode: impl FnOnce(Document) -> anyhow::Result<T>,
) -> anyhow::Result<Option<T>> {
    if !is_file(path) {
        return Ok(None);
    }
    let document = read_document(expand_home(path, home))?;
    decode(document).map(Some)
}

/// Initialize the monitor's settings at 0x1568b20. Only absence at the
/// initial regular-file check selects the default.
///
/// # Panics
/// Reading or decoding an initially present document fails.
#[inline(always)]
pub fn load<'a, T: Default>(
    cham_dir: &String,
    home: impl FnOnce() -> &'a String,
    decode: impl FnOnce(Document) -> anyhow::Result<T>,
) -> T {
    let path = format!("{}/api_secrets.json", *cham_dir);
    read_optional(&path, home, decode)
        .unwrap()
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn absence_precedes_expansion_and_decoding() {
        let path = format!("~/missing-node115-test-{}", std::process::id());
        let result: Option<String> = read_optional(
            &path,
            || panic!("unexpected home lookup"),
            |_| panic!("unexpected decode"),
        )
        .unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn settings_distinguish_unavailable_from_unreadable_or_invalid() {
        let root = std::env::temp_dir().join(format!("node115-settings-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let base = root.to_str().unwrap().to_owned();
        let path = root.join("api_secrets.json");
        let fetch = || {
            load(
                &base,
                || panic!("absolute path"),
                |doc| match doc {
                    Document::Text(text) if text == " {}\n" => Ok(37),
                    Document::Text(_) => anyhow::bail!("synthetic decode failure"),
                    Document::MessagePack(_) => panic!("unexpected binary branch"),
                },
            )
        };
        assert_eq!(fetch(), 0);
        fs::create_dir(&path).unwrap();
        assert_eq!(fetch(), 0);
        fs::remove_dir(&path).unwrap();
        fs::write(&path, " {}\n").unwrap();
        assert_eq!(fetch(), 37);
        fs::write(&path, "malformed").unwrap();
        assert!(std::panic::catch_unwind(fetch).is_err());
        fs::write(&path, [0xff]).unwrap();
        assert!(std::panic::catch_unwind(fetch).is_err());
        fs::remove_file(path).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
