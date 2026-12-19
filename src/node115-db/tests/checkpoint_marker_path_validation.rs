use std::fs;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use node115_db::db_hub::OfflineDbHub;

#[test]
fn write_checkpoint_marker_rejects_traversal_and_absolute_paths() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = std::env::temp_dir().join(format!(
        "node115_db_ckpt_marker_test_{}_{}",
        std::process::id(),
        nanos
    ));
    let dest = parent.join("ckpt");
    fs::create_dir_all(&dest).unwrap();

    let hub = OfflineDbHub::default();

    let err_dir = hub
        .write_checkpoint_marker(&dest, "../escaped_dir", "CHECKPOINT_COMPLETE", b"")
        .unwrap_err();
    assert_eq!(err_dir.kind(), io::ErrorKind::InvalidInput);
    assert!(!parent.join("escaped_dir").exists());

    let err_marker = hub
        .write_checkpoint_marker(&dest, "EvmState", "../escaped_file", b"data")
        .unwrap_err();
    assert_eq!(err_marker.kind(), io::ErrorKind::InvalidInput);
    assert!(!parent.join("escaped_file").exists());

    let abs_marker = parent.join("abs_marker");
    let err_abs = hub
        .write_checkpoint_marker(
            &dest,
            "EvmState",
            abs_marker.to_str().unwrap(),
            b"data",
        )
        .unwrap_err();
    assert_eq!(err_abs.kind(), io::ErrorKind::InvalidInput);
    assert!(!abs_marker.exists());

    // Valid single-component relative names still succeed.
    let ok_path = hub
        .write_checkpoint_marker(&dest, "EvmState", "CHECKPOINT_COMPLETE", b"ok")
        .unwrap();
    assert_eq!(ok_path, dest.join("CHECKPOINT_COMPLETE"));
    assert_eq!(fs::read(&ok_path).unwrap(), b"ok");
    assert!(dest.join("EvmState").is_dir());

    let _ = fs::remove_dir_all(&parent);
}
