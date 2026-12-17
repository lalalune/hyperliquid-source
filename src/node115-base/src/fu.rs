//! Marker call at node #115 0x4468b70, with the file operation supplied by the caller.
use std::panic::Location;

pub const TAR_COMPLETE: &str = "TAR_COMPLETE";

/// Append a literal slash, attempt the marker once and discard a returned error.
/// The first formatter reads a String by reference. In particular a trailing
/// separator in the directory survives, and an empty directory gives a rooted path.
#[inline(never)]
pub fn mark_tar_complete(
    directory: &String,
    ensure: impl FnOnce(&str, &'static Location<'static>) -> anyhow::Result<()>,
) {
    let path = std::fmt::format(format_args!("{}/{TAR_COMPLETE}", *directory));
    let _ = ensure(&path, Location::caller());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_preserves_directory_spelling_and_discards_the_error() {
        for (dir, expected) in [
            ("", "/TAR_COMPLETE"),
            ("a/", "a//TAR_COMPLETE"),
            ("d/é", "d/é/TAR_COMPLETE"),
        ] {
            let mut observed = None;
            mark_tar_complete(&dir.to_owned(), |path, site| {
                assert!(site.file().ends_with("fu.rs"));
                observed = Some(path.to_owned());
                Err(anyhow::anyhow!("marker unavailable"))
            });
            assert_eq!(observed.as_deref(), Some(expected));
        }
    }

    #[test]
    fn successful_attempt_is_made_once() {
        let mut calls = 0;
        mark_tar_complete(&"data".to_owned(), |path, _| {
            assert_eq!(path, "data/TAR_COMPLETE");
            calls += 1;
            Ok(())
        });
        assert_eq!(calls, 1);
    }
}
