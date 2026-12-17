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
    result
}

/// The caller at 0x1698c6e discards a final removal error and proceeds
/// to checkpoint creation. Keep the last IO error until that boundary.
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
                assert_eq!(result.unwrap_err().raw_os_error(), Some(4));
            }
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
