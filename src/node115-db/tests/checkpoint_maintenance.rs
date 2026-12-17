use node115_db::db_home::{DbHome, ScanError};
use std::{fs, io, path::PathBuf};

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture(name: &str) -> (Fixture, DbHome) {
    let path = std::env::temp_dir().join(format!("checkpoint-count-{name}-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let fixture = Fixture(path);
    let db = DbHome::new(&fixture.0).unwrap();
    (fixture, db)
}

#[test]
fn scan_errors_survive_even_when_keep_exceeds_count() {
    let (_tree, db) = fixture("fail");
    let scan = || db.prune_checkpoints_with(usize::MAX, |_| panic!(), |_| panic!());
    assert!(matches!(scan(), Err(ScanError::Missing(_))));
    let outer = db.checkpoint_subdir();
    fs::create_dir(&outer).unwrap();
    assert!(matches!(scan(), Err(ScanError::NoHeights(_))));
    let row = outer.join("7");
    fs::create_dir(&row).unwrap();
    assert!(matches!(scan(), Err(ScanError::NoComplete(_))));
    fs::write(row.join("CHECKPOINT_COMPLETE"), []).unwrap();
    scan().unwrap();
}

#[test]
fn recheck_each_alias_and_continue_after_four_failures() {
    let (_tree, db) = fixture("aliases");
    let outer = db.checkpoint_subdir();
    for name in ["10", "+10", "8", "08", "7", "6", "0"] {
        fs::create_dir_all(outer.join(name)).unwrap();
    }
    for name in ["10", "8", "7", "6", "0"] {
        fs::write(outer.join(name).join("CHECKPOINT_COMPLETE_EVMSTATE"), []).unwrap();
    }
    let mut calls = vec![];
    let mut delays = vec![];
    db.prune_checkpoints_with(
        1,
        |path| {
            let height = path
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .parse::<u64>()
                .unwrap();
            calls.push(height);
            match height {
                10 => Err(io::Error::other("persistent")),
                8 => {
                    // A duplicate and an unrelated later row both cease to
                    // be directories after the initial scan.
                    fs::rename(path, outer.join("gone"))?;
                    fs::rename(outer.join("7"), outer.join("moved"))?;
                    fs::write(outer.join("7"), [])
                }
                6 if calls.len() == 6 => Err(io::Error::other("transient")),
                6 | 0 => Ok(()),
                _ => panic!("unexpected visit"),
            }
        },
        |delay| delays.push(delay.as_millis()),
    )
    .unwrap();
    assert_eq!(calls, [10, 10, 10, 10, 8, 6, 6, 0]);
    assert_eq!(delays, [1, 50, 1000, 1]);
}
