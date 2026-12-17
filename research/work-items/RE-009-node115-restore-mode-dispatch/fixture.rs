//! Exercise the same linked body used for the ET_REL comparison.
use super::*;
use std::{
    os::unix::fs::MetadataExt,
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
    sync::Arc,
};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Case {
    Live,
    Checkpoint,
    NoHashes,
    AlreadyComplete,
    IgnoreMarkerError,
    IgnoreHeightError,
    FailHome,
    FailLive,
    FailCheckpoint,
    FailSidecar,
}

pub(super) fn check(restore: fn(&Row, Owned<EvmHome>, bool) -> Owned<EvmHome>) {
    use Case::*;
    let base = PathBuf::from(std::env::args_os().nth(1).unwrap());
    fs::create_dir(&base).unwrap();
    for case in [
        Live,
        Checkpoint,
        NoHashes,
        AlreadyComplete,
        IgnoreMarkerError,
        IgnoreHeightError,
        FailHome,
        FailLive,
        FailCheckpoint,
        FailSidecar,
    ] {
        let root = base.join(format!("{case:?}"));
        let src = root.join("history '1");
        let state = src.join("EvmState");
        let home = root.join("live home");
        let height = if case == Live { 0 } else { u64::MAX };
        let row = Row {
            path: format!("{}/", src.display()),
            height,
        };
        let dir = home.join(format!("checkpoint/{height}"));
        let marker = dir.join("CHECKPOINT_COMPLETE_EVMSTATE");
        let sidecar = dir.join("lt_hashes.json");
        let leaf = home.join(HEIGHT);
        let nested = "EvmState/part/000003.sst";
        fs::create_dir_all(&src).unwrap();
        if case != FailLive {
            fs::create_dir_all(state.join("part")).unwrap();
            fs::write(src.join(nested), b"fixture").unwrap();
        }
        if case != NoHashes {
            fs::write(src.join("lt_hashes.json"), b"{}").unwrap();
        }
        match case {
            AlreadyComplete => {
                fs::create_dir_all(&dir).unwrap();
                fs::write(&marker, b"keep").unwrap();
            }
            IgnoreMarkerError => fs::create_dir_all(&marker).unwrap(),
            IgnoreHeightError => fs::create_dir_all(&leaf).unwrap(),
            FailHome => fs::write(&home, b"blocked").unwrap(),
            FailCheckpoint => {
                fs::create_dir_all(&dir).unwrap();
                fs::write(dir.join("EvmState"), b"blocked").unwrap();
            }
            FailSidecar => fs::create_dir_all(&sidecar).unwrap(),
            Checkpoint => {
                fs::create_dir_all(&dir).unwrap();
                fs::write(dir.join("CHECKPOINT_COMPLETE"), b"").unwrap();
            }
            _ => {}
        }
        let owned = reserve(home.to_str().unwrap());
        let weak = Arc::downgrade(&owned.dirs[&EvmState]);
        let result = catch_unwind(AssertUnwindSafe(|| restore(&row, owned, case != Live)));
        let failed = matches!(case, FailHome | FailLive | FailCheckpoint | FailSidecar);
        assert_eq!(result.is_err(), failed);
        if let Ok(output) = result {
            assert_eq!(output.home.0, home.to_str().unwrap());
            assert!(Arc::ptr_eq(
                &weak.upgrade().unwrap(),
                &output.dirs[&EvmState]
            ));
        }
        assert!(weak.upgrade().is_none());
        drop(reserve(home.to_str().unwrap()));
        if failed {
            assert!(!leaf.exists())
        } else if case == IgnoreHeightError {
            assert!(leaf.is_dir())
        } else {
            assert_eq!(fs::read(&leaf).unwrap(), height.to_string().as_bytes())
        }
        if matches!(case, FailHome | FailLive) {
            assert!(!home.join("EvmState").exists());
            assert!(!dir.exists());
        } else {
            let inode = fs::metadata(src.join(nested)).unwrap().ino();
            assert_eq!(fs::metadata(home.join(nested)).unwrap().ino(), inode);
            match case {
                Live => assert!(!dir.exists()),
                FailCheckpoint => assert!(!marker.exists() && !sidecar.exists()),
                AlreadyComplete => {
                    assert!(!dir.join("EvmState").exists() && !sidecar.exists());
                    assert_eq!(fs::read(&marker).unwrap(), b"keep");
                }
                _ => {
                    assert_eq!(fs::metadata(dir.join(nested)).unwrap().ino(), inode);
                    if case == IgnoreMarkerError {
                        assert!(marker.is_dir())
                    } else {
                        assert_eq!(fs::read(&marker).unwrap(), b"")
                    }
                    if case == NoHashes {
                        assert!(!sidecar.exists())
                    } else if case == FailSidecar {
                        assert!(sidecar.is_dir())
                    } else {
                        assert_eq!(fs::read(&sidecar).unwrap(), b"{}")
                    }
                }
            }
        }
        println!("{case:?} transfer and release verified, unwound={failed}");
    }
}
