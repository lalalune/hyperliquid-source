//! The two metadata predicates shared by #115 discovery and restore.
use std::{fs, io, path::Path};

pub fn is_dir(path: &Path, initialize: impl Fn()) -> bool {
    probe(
        || fs::metadata(path).map(|m| m.file_type()),
        &initialize,
        fs::FileType::is_dir,
    )
}

pub fn is_file(path: &Path, initialize: impl Fn()) -> bool {
    probe(
        || fs::metadata(path).map(|m| m.file_type()),
        &initialize,
        fs::FileType::is_file,
    )
}

// 0x1500a60 and 0x1500d20. The first result only establishes existence.
// The second lookup determines the kind, including after a replacement.
fn probe(
    mut metadata: impl FnMut() -> io::Result<fs::FileType>,
    initialize: &impl Fn(),
    matches: fn(&fs::FileType) -> bool,
) -> bool {
    if metadata().is_err() {
        return false;
    }
    match metadata() {
        Ok(kind) => matches(&kind),
        Err(_error) => {
            initialize();
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn first_failure_short_circuits_and_only_second_failure_initializes() {
        let calls = Cell::new(0);
        let init = || calls.set(calls.get() + 1);
        let mut reads = 0;
        assert!(!probe(
            || {
                reads += 1;
                Err(io::ErrorKind::PermissionDenied.into())
            },
            &init,
            fs::FileType::is_file
        ));
        assert_eq!((reads, calls.get()), (1, 0));

        let parent = std::env::temp_dir().join(format!("hl115-probe-{}", std::process::id()));
        fs::create_dir(&parent).unwrap();
        let path = parent.join("CHECKPOINT_COMPLETE");
        fs::write(&path, []).unwrap();
        let mut reads = 0;
        assert!(!probe(
            || {
                reads += 1;
                let result = fs::metadata(&path).map(|m| m.file_type());
                if reads == 1 {
                    fs::remove_file(&path).unwrap();
                }
                result
            },
            &init,
            fs::FileType::is_file
        ));
        assert_eq!((reads, calls.get()), (2, 1));

        // An existing directory is replaced by a regular file between reads.
        fs::create_dir(&path).unwrap();
        assert!(probe(
            || {
                let kind = fs::metadata(&path)?.file_type();
                if kind.is_dir() {
                    fs::remove_dir(&path).unwrap();
                    fs::write(&path, []).unwrap();
                }
                Ok(kind)
            },
            &init,
            fs::FileType::is_file
        ));
        assert_eq!(calls.get(), 1);
        fs::remove_file(path).unwrap();
        fs::remove_dir(parent).unwrap();
    }
}
