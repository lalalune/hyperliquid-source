//! Node #115, 0x1561530. The checkpoint caller supplies no custom delays.
use std::{fs, io, thread, time::Duration};

const REMOVE_DELAYS: [f64; 3] = [0.001, 0.05, 1.0];

pub(super) fn retry(
    mut remove: impl FnMut() -> io::Result<()>,
    mut sleep: impl FnMut(Duration),
) -> io::Result<()> {
    let mut result = remove();
    for seconds in REMOVE_DELAYS {
        if result.is_ok() {
            break;
        }
        sleep(Duration::from_secs_f64(seconds));
        result = remove();
    }
    // Both path lengths converge at 0x156179e. Format before the caller
    // drops the diagnostic, even when it never inspects the error.
    result.map_err(|last| {
        let times = REMOVE_DELAYS
            .map(|seconds| format!("Duration({seconds:?})"))
            .join(", ");
        io::Error::new(
            last.kind(),
            format!("sleep_retry retried remove_dir for sleep times [{times}] last err {last}"),
        )
    })
}

/// The caller at 0x1698c6e discards a final removal error and proceeds
/// to checkpoint creation. Preserve the last error kind for offline callers.
#[inline(never)]
pub(super) fn remove_stale(path: &str) -> io::Result<()> {
    retry(|| fs::remove_dir_all(path), thread::sleep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn all_stop_points_preserve_attempt_and_delay_order() {
        for success in 1..=5 {
            let events = RefCell::new(vec![]);
            let mut count = 0;
            let result = retry(
                || {
                    events.borrow_mut().push(0);
                    count += 1;
                    if count == success {
                        Ok(())
                    } else {
                        Err(io::Error::from_raw_os_error(count))
                    }
                },
                |elapsed| events.borrow_mut().push(elapsed.as_nanos()),
            );
            let expected = [0, 1_000_000, 0, 50_000_000, 0, 1_000_000_000, 0];
            assert_eq!(count, success.min(4));
            assert_eq!(events.into_inner(), &expected[..2 * count as usize - 1]);
            if success <= 4 {
                result.unwrap();
            } else {
                let error = result.unwrap_err();
                let last = io::Error::from_raw_os_error(4);
                assert_eq!(error.kind(), last.kind());
                assert_eq!(
                    error.to_string(),
                    format!(
                        "sleep_retry retried remove_dir for sleep times [Duration(0.001), Duration(0.05), Duration(1.0)] last err {last}"
                    )
                );
            }
        }
    }

    #[test]
    fn only_exhaustion_formats_the_last_error_before_the_caller_discards_it() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static FORMATTED: AtomicUsize = AtomicUsize::new(0);
        #[derive(Debug)]
        struct Failure(usize);
        impl std::fmt::Display for Failure {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                assert_eq!(self.0, 4);
                FORMATTED.fetch_add(1, Ordering::Relaxed);
                write!(f, "attempt {}", self.0)
            }
        }
        impl std::error::Error for Failure {}

        for recover in [true, false] {
            let mut attempt = 0;
            let _ = retry(
                || {
                    attempt += 1;
                    if recover && attempt == 4 {
                        Ok(())
                    } else {
                        Err(io::Error::other(Failure(attempt)))
                    }
                },
                |_| {},
            );
            assert_eq!(FORMATTED.load(Ordering::Relaxed), usize::from(!recover));
        }
    }

    #[test]
    fn directory_symlink_is_removed_without_following_it() {
        let root = std::env::temp_dir().join(format!("checkpoint-link-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let directory = root.join("actual");
        fs::create_dir(&directory).unwrap();
        let child = directory.join("entry");
        fs::write(&child, b"keep").unwrap();
        let link = root.join("EvmState");
        std::os::unix::fs::symlink(&directory, &link).unwrap();
        assert!(link.is_dir());
        remove_stale(link.to_str().unwrap()).unwrap();
        assert!(!link.is_symlink());
        assert_eq!(fs::read(&child).unwrap(), b"keep");
        fs::remove_file(child).unwrap();
        fs::remove_dir(directory).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
