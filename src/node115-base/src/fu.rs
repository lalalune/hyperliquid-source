//! Node #115 staging paths and marker calls with caller-supplied file operations.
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

/// Build the staging name at #115 0x1502f90. Resolve the application
/// directory once. The caller supplies the complete relative name and
/// the directory preparation operation (0x15020f0, inlined twice).
#[inline]
pub fn tmp_path<'a>(
    name: &str,
    cham_dir: impl FnOnce() -> &'a String,
    mut ensure: impl FnMut(&str) -> anyhow::Result<()>,
) -> String {
    let tmp = "tmp";
    let path = format!("{}/{}/{}", *cham_dir(), tmp, name);
    // Keep this error alive until the fallback attempt has finished.
    if let Err(_first) = ensure(&path) {
        let fallback = format!("/tmp/{path}");
        if ensure(&fallback).is_ok() {
            return fallback;
        }
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_keeps_the_first_error_until_after_the_retry() {
        use std::sync::{Arc, Mutex};

        #[derive(Debug)]
        struct Failure(usize, Arc<Mutex<Vec<usize>>>);

        impl std::fmt::Display for Failure {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "attempt {}", self.0)
            }
        }

        impl Drop for Failure {
            fn drop(&mut self) {
                self.1.lock().unwrap().push(self.0);
            }
        }

        let root = "/n/é/".to_owned();
        let primary = "/n/é//tmp//run";
        let fallback = "/tmp//n/é//tmp//run";
        for (failures, expected, order) in [
            (0, primary, vec![]),
            (1, fallback, vec![1]),
            (2, primary, vec![2, 1]),
        ] {
            let mut calls = 0;
            let drops = Arc::new(Mutex::new(Vec::new()));
            let actual = tmp_path(
                "/run",
                || &root,
                |path| {
                    calls += 1;
                    assert_eq!(path, if calls == 1 { primary } else { fallback });
                    assert!(drops.lock().unwrap().is_empty());
                    if calls <= failures {
                        Err(anyhow::Error::msg(Failure(calls, drops.clone())))
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(actual, expected);
            assert_eq!(calls, (failures + 1).min(2));
            assert_eq!(*drops.lock().unwrap(), order);
        }
    }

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
