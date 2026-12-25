use node115_db::db_home::{CheckpointCandidate, DbHome};
use std::{io::ErrorKind, path::Path};

fn main() {
    let root = std::env::args().nth(1).unwrap();
    let db = DbHome::new(Path::new(&root)).unwrap();
    let prefix = "copy_dir_with_options ";
    let suffix = "/EvmState";
    let mut passed = 0;
    for (path, expected) in [
        (
            "absent/".to_string(),
            "copy_dir_with_options absent//EvmState".to_string(),
        ),
        (
            "あ".to_string(),
            "copy_dir_with_options あ/EvmState".to_string(),
        ),
        (
            "x".repeat(9999 - prefix.len() - suffix.len()),
            format!("{prefix}{:x<9968}{suffix}", ""),
        ),
        (
            "x".repeat(10000 - prefix.len() - suffix.len()),
            format!("{prefix}{:x<9969}{suffix}[...]", ""),
        ),
        (
            format!("{}é", "x".repeat(9999 - prefix.len())),
            format!("{prefix}{:x<9977}[...]", ""),
        ),
    ] {
        let row = CheckpointCandidate {
            height: 73,
            path: path.into(),
        };
        let e = db.prepare_checkpoint_backup(&row).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NotADirectory);
        assert!(!db.checkpoint_dir_for_height(73).exists());
        let actual = e.to_string();
        let matched = actual == expected;
        println!(
            "input={} bytes={} matched={matched} sample={:?}",
            row.path.as_os_str().len(),
            actual.len(),
            actual.get(..50).unwrap_or(&actual)
        );
        passed += usize::from(matched);
    }
    assert_eq!(passed, 5);
}
