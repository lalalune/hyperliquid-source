#![cfg(unix)]
use node115_db::db_home::{CheckpointCandidate, DbHome};
use std::{fs, io, os::unix::fs::MetadataExt, path::PathBuf, time::SystemTime};

fn fixture(name: &str) -> (PathBuf, DbHome, CheckpointCandidate) {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hl-backup-{name}-{}-{nonce}", std::process::id()));
    let live = DbHome::new(&dir.join("live home")).unwrap();
    let selected = CheckpointCandidate {
        height: 73,
        path: dir.join("archive/73"),
    };
    (dir, live, selected)
}

#[test]
fn second_copy_preserves_history_and_uses_the_selected_height() {
    let (dir, live, selected) = fixture("copy");
    let source = selected.path.join("EvmState");
    let destination = live.checkpoint_dir_for_height(73);
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("part"), b"historical payload").unwrap();
    fs::write(selected.path.join("lt_hashes.json"), b"sidecar").unwrap();
    fs::create_dir_all(live.evm_state_dir()).unwrap();
    fs::write(live.evm_state_dir().join("part"), b"live payload").unwrap();
    let mut cmd = live.prepare_checkpoint_backup(&selected).unwrap().unwrap();
    assert_eq!(cmd.get_program(), "cp");
    let args: Vec<_> = cmd.get_args().collect();
    assert_eq!(
        args,
        [
            std::ffi::OsStr::new("-al"),
            source.as_os_str(),
            destination.join("EvmState").as_os_str()
        ]
    );
    assert!(cmd.status().unwrap().success());
    let linked = destination.join("EvmState/part");
    assert_eq!(fs::read(&linked).unwrap(), b"historical payload");
    let old = fs::metadata(source.join("part")).unwrap();
    let new = fs::metadata(linked).unwrap();
    assert_eq!((old.dev(), old.ino()), (new.dev(), new.ino()));
    assert!(!destination.join("lt_hashes.json").exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn only_a_regular_typed_marker_skips_the_second_copy() {
    let (dir, live, selected) = fixture("marker");
    let checkpoint = live.checkpoint_dir_for_height(73);
    assert_eq!(
        live.prepare_checkpoint_backup(&selected)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotADirectory
    );
    assert!(!checkpoint.exists());
    fs::create_dir_all(&checkpoint).unwrap();
    fs::write(checkpoint.join("CHECKPOINT_COMPLETE"), b"").unwrap();
    let typed = checkpoint.join("CHECKPOINT_COMPLETE_EVMSTATE");
    fs::create_dir(&typed).unwrap();
    assert!(live.prepare_checkpoint_backup(&selected).is_err());
    fs::remove_dir(&typed).unwrap();
    fs::write(typed, b"").unwrap();
    assert!(live.prepare_checkpoint_backup(&selected).unwrap().is_none());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn retry_refuses_an_existing_destination_and_preserves_its_contents() {
    let (dir, live, selected) = fixture("retry");
    let source = selected.path.join("EvmState");
    let checkpoint = live.checkpoint_dir_for_height(selected.height);
    let destination = checkpoint.join("EvmState");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("part"), b"historical payload").unwrap();
    fs::create_dir_all(&destination).unwrap();
    fs::write(destination.join("part"), b"partial copy").unwrap();

    let error = live.prepare_checkpoint_backup(&selected).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(destination.join("part")).unwrap(), b"partial copy");
    assert!(!destination.join("EvmState").exists());
    assert!(!checkpoint.join("CHECKPOINT_COMPLETE_EVMSTATE").exists());

    fs::remove_dir_all(&destination).unwrap();
    std::os::unix::fs::symlink(dir.join("missing-destination"), &destination).unwrap();
    assert_eq!(
        live.prepare_checkpoint_backup(&selected)
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    assert!(fs::symlink_metadata(&destination).unwrap().is_symlink());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn typed_marker_follows_symlinks_like_the_native_predicate() {
    use std::os::unix::fs::symlink;

    let (dir, live, selected) = fixture("marker-symlink");
    let checkpoint = live.checkpoint_dir_for_height(selected.height);
    fs::create_dir_all(checkpoint.join("EvmState")).unwrap();
    let marker = checkpoint.join("CHECKPOINT_COMPLETE_EVMSTATE");
    let target = dir.join("referent");
    symlink(&target, &marker).unwrap();

    // A dangling link and one resolving to a directory do not suppress copy checks.
    assert_eq!(
        live.prepare_checkpoint_backup(&selected)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotADirectory
    );
    fs::create_dir(&target).unwrap();
    assert_eq!(
        live.prepare_checkpoint_backup(&selected)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotADirectory
    );
    fs::remove_dir(&target).unwrap();

    fs::write(&target, b"complete").unwrap();
    // The marker check precedes the missing-source and pre-existing-destination checks.
    assert!(live.prepare_checkpoint_backup(&selected).unwrap().is_none());
    assert_eq!(fs::read(target).unwrap(), b"complete");
    fs::remove_dir_all(dir).unwrap();
}
