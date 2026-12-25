use node115_db::db_home::{CheckpointCandidate, CheckpointMode, DbHome, Staging};
use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture(height: u64) -> (Tree, CheckpointCandidate, DbHome) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "restore-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    let selected = root.join("historical row");
    fs::create_dir_all(selected.join("EvmState")).unwrap();
    fs::write(selected.join("EvmState/data"), b"tree").unwrap();
    fs::write(selected.join("lt_hashes.json"), b"[]").unwrap();
    let home = DbHome::new(&root.join("live home")).unwrap();
    (
        Tree(root),
        CheckpointCandidate {
            height,
            path: selected,
        },
        home,
    )
}

fn run(mut command: Command) -> io::Result<()> {
    assert_eq!(command.get_program(), "cp");
    assert_eq!(command.get_args().next().unwrap(), "-al");
    let output = command.output()?;
    assert!(output.status.success(), "{:?}", output.stderr);
    Ok(())
}

#[test]
fn both_tree_copies_link_the_same_data_before_metadata_and_height() -> io::Result<()> {
    let (_tree, mut row, home) = fixture(u64::MAX);
    row.path.push("");
    let dir = home.root().join("checkpoint/18446744073709551615");
    let mut targets = Vec::new();
    let result = home.restore_evm_checkpoint(&row, CheckpointMode::Checkpoint, |cmd| {
        let mut args = cmd.get_args().skip(1);
        assert!(
            args.next()
                .unwrap()
                .as_encoded_bytes()
                .ends_with(b"//EvmState")
        );
        targets.push(PathBuf::from(args.next().unwrap()));
        assert!(args.next().is_none());
        run(cmd)
    })?;
    result.marker.unwrap()?;
    result.height?;
    assert_eq!(targets, [home.root().to_owned(), dir.join("EvmState")]);
    let original = fs::metadata(row.path.join("EvmState/data"))?;
    for root in [home.root(), &dir] {
        let reference = fs::metadata(root.join("EvmState/data"))?;
        assert_eq!(
            (reference.dev(), reference.ino()),
            (original.dev(), original.ino())
        );
    }
    assert_eq!(fs::read(dir.join("CHECKPOINT_COMPLETE_EVMSTATE"))?, b"");
    assert!(!dir.join("CHECKPOINT_COMPLETE").exists());
    assert_eq!(fs::read(dir.join("lt_hashes.json"))?, b"[]");
    assert_eq!(
        fs::read(home.root().join("cp_checkpoint_height"))?,
        b"18446744073709551615"
    );
    Ok(())
}

#[test]
fn zero_and_completed_routes_still_copy_live_and_write_the_height() -> io::Result<()> {
    for mode in [CheckpointMode::Zero, CheckpointMode::Checkpoint] {
        let (_tree, row, home) = fixture(0);
        let dir = home.root().join("checkpoint/0");
        let marker = dir.join("CHECKPOINT_COMPLETE_EVMSTATE");
        if mode == CheckpointMode::Checkpoint {
            fs::create_dir_all(&dir)?;
            fs::write(&marker, b"existing")?;
        }
        let result = home.restore_evm_checkpoint(&row, mode, run)?;
        assert!(result.marker.is_none());
        result.height?;
        assert_eq!(fs::read(home.root().join("cp_checkpoint_height"))?, b"0");
        assert_eq!(fs::read(home.root().join("EvmState/data"))?, b"tree");
        assert!(!dir.join("lt_hashes.json").exists());
        assert!(!dir.join("EvmState").exists());
        if mode == CheckpointMode::Checkpoint {
            assert_eq!(fs::read(marker)?, b"existing");
        } else {
            assert!(!dir.exists());
        }
    }
    Ok(())
}

#[test]
fn both_directory_failures_stop_before_publication() {
    for fail_at in [1, 2] {
        let (_tree, row, home) = fixture(37);
        let mut calls = 0;
        let result = home.restore_evm_checkpoint(&row, CheckpointMode::Checkpoint, |cmd| {
            calls += 1;
            if calls == fail_at {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            run(cmd)
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(calls, fail_at);
        assert_eq!(home.evm_state_dir().is_dir(), fail_at == 2);
        assert!(home.find_checkpoint_at(37).is_none());
        assert!(!home.root().join("cp_checkpoint_height").exists());
    }
}

#[test]
fn marker_and_height_errors_do_not_abort_the_sequence() -> io::Result<()> {
    // Directories at the destinations would receive the moved files, so
    // both publication commands fail here instead.
    let (_tree, row, home) = fixture(37);
    let dir = home.checkpoint_dir_for_height(37);
    let mut staging = Staging::new(home.root().to_str().unwrap());
    let result = home.restore_evm_checkpoint_staged(
        &row,
        CheckpointMode::Checkpoint,
        &mut staging,
        run,
        |_| Err(io::ErrorKind::PermissionDenied.into()),
        |_| unreachable!("the sidecar copy succeeds"),
    )?;
    assert!(result.marker.unwrap().is_err());
    assert_eq!(fs::read(dir.join("lt_hashes.json"))?, b"[]");
    assert!(result.height.is_err());
    Ok(())
}

#[test]
fn failed_sidecar_follows_marker_and_prevents_height_write() -> io::Result<()> {
    let (_tree, row, home) = fixture(10000);
    fs::create_dir_all(home.lt_hashes_path(10000))?;
    let dir = home.checkpoint_dir_for_height(10000);
    fs::write(dir.join("CHECKPOINT_COMPLETE"), b"global")?;
    let mut waits = Vec::new();
    let result =
        home.restore_evm_checkpoint_with_sleep(&row, CheckpointMode::Checkpoint, run, |d| {
            waits.push(d.as_secs());
        });
    assert!(result.is_err());
    assert_eq!(waits, [1, 5, 30]);
    assert!(dir.join("CHECKPOINT_COMPLETE_EVMSTATE").is_file());
    assert_eq!(fs::read(dir.join("CHECKPOINT_COMPLETE"))?, b"global");
    assert!(!home.root().join("cp_checkpoint_height").exists());
    Ok(())
}

#[test]
fn marker_recheck_after_copy_and_missing_sidecar() -> io::Result<()> {
    let (_tree, row, home) = fixture(9);
    fs::remove_file(row.path.join("lt_hashes.json"))?;
    let marker = home
        .checkpoint_dir_for_height(9)
        .join("CHECKPOINT_COMPLETE_EVMSTATE");
    let result = home.restore_evm_checkpoint(&row, CheckpointMode::Checkpoint, |cmd| {
        run(cmd)?;
        if marker.parent().unwrap().exists() {
            fs::write(&marker, b"appeared")?;
        }
        Ok(())
    })?;
    assert!(result.marker.is_none());
    assert_eq!(fs::read(marker)?, b"appeared");
    assert!(!home.lt_hashes_path(9).exists());
    result.height
}

#[test]
fn sidecar_retries_only_the_file_and_stops_on_success() -> io::Result<()> {
    for wait_count in 1..=3 {
        let (_tree, row, home) = fixture(42);
        let dest = home.lt_hashes_path(42);
        fs::create_dir_all(&dest)?;
        let mut waits = Vec::new();
        let mut copies = 0;
        let writes = home.restore_evm_checkpoint_with_sleep(
            &row,
            CheckpointMode::Checkpoint,
            |cmd| {
                copies += 1;
                run(cmd)
            },
            |d| {
                assert!(
                    home.checkpoint_dir_for_height(42)
                        .join("CHECKPOINT_COMPLETE_EVMSTATE")
                        .is_file()
                );
                assert!(!home.root().join("cp_checkpoint_height").exists());
                waits.push(d.as_secs());
                if waits.len() == wait_count {
                    fs::remove_dir(&dest).unwrap();
                }
            },
        )?;
        assert_eq!(waits, [1, 5, 30][..wait_count]);
        assert_eq!(copies, 2);
        assert_eq!(fs::read(dest)?, b"[]");
        writes.height?;
        assert_eq!(fs::read(home.root().join("cp_checkpoint_height"))?, b"42");
    }
    Ok(())
}

#[test]
fn exhausted_sidecar_reports_the_schedule_and_only_the_last_error() -> io::Result<()> {
    let (_tree, row, home) = fixture(73);
    let source = row.path.join("lt_hashes.json");
    let destination = home.lt_hashes_path(73);
    fs::create_dir_all(&destination)?;
    let mut waits = Vec::new();
    let error = home
        .restore_evm_checkpoint_with_sleep(&row, CheckpointMode::Checkpoint, run, |delay| {
            waits.push(delay.as_secs());
            if waits.len() == 3 {
                // Switch from a blocked destination to a missing source on the last attempt.
                fs::remove_dir(&destination).unwrap();
                fs::remove_file(&source).unwrap();
            }
        })
        .unwrap_err();
    assert_eq!(waits, [1, 5, 30]);
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(!home.root().join("cp_checkpoint_height").exists());
    let last = fs::metadata(&source).unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "sleep_retry retried copy_file for sleep times [Duration(1.0), Duration(5.0), Duration(30.0)] last err {last}"
        )
    );
    let original = std::error::Error::source(&error)
        .and_then(|cause| cause.downcast_ref::<io::Error>())
        .expect("the final copy error must remain inspectable");
    assert_eq!(original.raw_os_error(), Some(2));
    assert_eq!(error.raw_os_error(), None);
    assert_eq!(original.kind(), error.kind());
    assert_eq!(original.to_string(), last.to_string());
    Ok(())
}

#[test]
fn checkpoint_publication_hands_off_the_marker_before_hashes_and_height() -> io::Result<()> {
    for fail_marker in [false, true] {
        let (tree, row, home) = fixture(u64::MAX);
        let base = tree.0.join("configured home");
        let staging = base.join("tmp/fu_write_string_to_file_tmp");
        let checkpoint = home.checkpoint_dir_for_height(row.height);
        let marker = checkpoint.join("CHECKPOINT_COMPLETE_EVMSTATE");
        let hashes = checkpoint.join("lt_hashes.json");
        let height = home.root().join("cp_checkpoint_height");
        fs::create_dir_all(home.root())?;
        fs::write(&height, b"old")?;
        let mut names = ["12_34_123", "12_34_456"].into_iter();
        let mut events = Vec::new();
        let writes = home.restore_evm_checkpoint_with_publication(
            &row,
            CheckpointMode::Checkpoint,
            base.to_str().unwrap(),
            || names.next().unwrap().to_owned(),
            |cmd| {
                if cmd.get_program() == "cp" {
                    events.push("cp");
                    return run(cmd);
                }
                assert_eq!(cmd.get_program(), "mv");
                let [src, dst]: [PathBuf; 2] = cmd
                    .get_args()
                    .map(PathBuf::from)
                    .collect::<Vec<_>>()
                    .try_into()
                    .unwrap();
                if dst == marker {
                    events.push("marker");
                    assert_eq!(src, staging.join("12_34_123"));
                    assert!(fs::read(&src)?.is_empty());
                    assert!(!hashes.exists());
                    assert!(checkpoint.join("EvmState/data").is_file());
                    if fail_marker {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                } else {
                    events.push("height");
                    assert_eq!(dst, height);
                    assert_eq!(src, staging.join("12_34_456"));
                    assert_eq!(fs::read(&src)?, b"18446744073709551615");
                    assert_eq!(fs::read(&height)?, b"old");
                    assert_eq!(fs::read(&hashes)?, b"[]");
                }
                fs::rename(src, dst)
            },
            |_| panic!("unexpected retry"),
        )?;
        assert_eq!(events, ["cp", "cp", "marker", "height"]);
        assert!(names.next().is_none());
        assert_eq!(writes.marker.unwrap().is_err(), fail_marker);
        assert_eq!(marker.is_file(), !fail_marker);
        assert_eq!(staging.join("12_34_123").exists(), fail_marker);
        writes.height?;
        assert_eq!(fs::read(height)?, b"18446744073709551615");
    }
    Ok(())
}

#[test]
fn zero_mode_height_publication_reports_temp_failure_without_a_move() -> io::Result<()> {
    let (tree, row, home) = fixture(0);
    let staged = tree.0.join("tmp/fu_write_string_to_file_tmp/12_34_5");
    fs::create_dir_all(&staged)?;
    let result = home.restore_evm_checkpoint_with_publication(
        &row,
        CheckpointMode::Zero,
        tree.0.to_str().unwrap(),
        || "12_34_5".to_owned(),
        run,
        |_| panic!("unexpected retry"),
    )?;
    assert!(result.marker.is_none());
    let height = home.root().join("cp_checkpoint_height");
    assert!(result.height.unwrap_err().to_string().starts_with(&format!(
        "write_bytes_to_file {}, {}: ",
        staged.display(),
        height.display()
    )));
    assert!(!height.exists());
    Ok(())
}

#[test]
fn copy_runner_failures_reach_the_parent_before_publication() {
    use node115_db::db_home::RestoreCopyOutcome::{SpawnError, Status, WaitError};
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    // The runner supplies the final statement, including any output redirection.
    let statement = "(cp -al src/EvmState home) > out 2>&1 && rm out";
    let os_error = || io::Error::from_raw_os_error(13);
    for (mode, fail_at, outcome, expected) in [
        (
            CheckpointMode::Zero,
            1,
            SpawnError(os_error()),
            format!("spawn error {statement}: {}", os_error()),
        ),
        (
            CheckpointMode::Checkpoint,
            1,
            WaitError(os_error()),
            format!("wait error {statement}: {}", os_error()),
        ),
        (
            CheckpointMode::Checkpoint,
            2,
            Status(ExitStatus::from_raw(1 << 8)),
            format!("Shell::wait_inner failed, cmd: {statement}"),
        ),
    ] {
        let (_tree, row, home) = fixture(37);
        let mut staging = Staging::new(home.root().to_str().unwrap());
        let mut calls = 0;
        let mut failure = Some(outcome);
        let error = home
            .restore_evm_checkpoint_staged(
                &row,
                mode,
                &mut staging,
                |command| {
                    assert_eq!(command.get_program(), "cp");
                    calls += 1;
                    if calls == fail_at {
                        failure.take().unwrap().into_result(statement)
                    } else {
                        Status(ExitStatus::from_raw(0)).into_result(statement)
                    }
                },
                |_| panic!("unexpected publication"),
                |_| panic!("unexpected retry"),
            )
            .unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert_eq!(calls, fail_at);
        assert!(!home.lt_hashes_path(37).exists());
        assert!(!home.root().join("cp_checkpoint_height").exists());
    }
}

#[test]
fn copy_status_tests_the_entire_wait_word() {
    use node115_db::db_home::RestoreCopyOutcome::Status;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    let result = |raw| Status(ExitStatus::from_raw(raw)).into_result("cp -al a b");
    result(0).unwrap();
    for raw in [9, 0x100, 0x10000] {
        assert_eq!(
            result(raw).unwrap_err().to_string(),
            "Shell::wait_inner failed, cmd: cp -al a b"
        );
    }
}

#[test]
fn replay_distinguishes_fatal_copy_sites_from_ignored_publication_errors() {
    use node115_db::db_home::RestoreFailure;

    for (mode, fail_at, location) in [
        (CheckpointMode::Zero, 1, (291, 88)),
        (CheckpointMode::Checkpoint, 1, (291, 88)),
        (CheckpointMode::Checkpoint, 2, (302, 106)),
    ] {
        let (_tree, row, home) = fixture(37);
        let mut calls = 0;
        let failure = home
            .replay_evm_checkpoint(
                &row,
                mode,
                &mut Staging::new(home.root().to_str().unwrap()),
                |_| {
                    calls += 1;
                    if calls == fail_at {
                        Err(io::Error::from_raw_os_error(13))
                    } else {
                        Ok(())
                    }
                },
                |_| panic!("fatal copy reached publication"),
                |_| panic!("fatal copy reached retry"),
            )
            .unwrap_err();
        assert_eq!(failure.unwrap_location(), Some(location));
        assert_eq!(calls, fail_at);
        assert_eq!(failure.into_io_error().raw_os_error(), Some(13));
        println!("{mode:?} copy {calls} -> {location:?} errno 13");
    }

    let (_tree, row, home) = fixture(38);
    let mut staging = Staging::new(home.root().to_str().unwrap());
    let mut moves = 0;
    let mut delays = Vec::new();
    let error = home
        .replay_evm_checkpoint(
            &row,
            CheckpointMode::Checkpoint,
            &mut staging,
            |_| Ok(()),
            |_| {
                moves += 1;
                fs::create_dir_all(home.lt_hashes_path(38))?;
                Err(io::Error::other("marker failed"))
            },
            |d| delays.push(d.as_secs()),
        )
        .unwrap_err();
    assert_eq!(moves, 1);
    assert_eq!(delays, [1, 5, 30]);
    assert_eq!(error.unwrap_location(), Some((310, 34)));
    assert!(matches!(error, RestoreFailure::Sidecar(_)));
    assert!(!home.root().join("cp_checkpoint_height").exists());
    println!("marker ignored, sidecar -> (310, 34), waits {delays:?}");

    let (_tree, row, home) = fixture(39);
    let mut staging = Staging::new(home.root().to_str().unwrap());
    let failure = home
        .replay_evm_checkpoint(
            &row,
            CheckpointMode::Checkpoint,
            &mut staging,
            |_| fs::remove_dir_all(row.path.join("EvmState")),
            |_| panic!("backup preflight reached publication"),
            |_| panic!("unexpected retry"),
        )
        .unwrap_err();
    assert_eq!(failure.unwrap_location(), Some((302, 106)));
    assert_eq!(failure.into_io_error().kind(), io::ErrorKind::NotADirectory);
    let failure = home
        .replay_evm_checkpoint(
            &row,
            CheckpointMode::Zero,
            &mut staging,
            |_| panic!("missing source reached copy"),
            |_| panic!("missing source reached publication"),
            |_| panic!("unexpected retry"),
        )
        .unwrap_err();
    assert_eq!(failure.unwrap_location(), Some((291, 88)));
    assert!(matches!(failure, RestoreFailure::PrepareLive(_)));
    println!("missing backup source -> (302, 106), live rejection checked");
}

#[test]
fn live_preflight_orders_home_before_source_in_both_modes() -> io::Result<()> {
    for mode in [CheckpointMode::Zero, CheckpointMode::Checkpoint] {
        let (_tree, row, home) = fixture(41);
        let blocked = home.root().with_extension("file");
        fs::write(&blocked, b"blocked")?;
        let nested = DbHome::new(&blocked.join("home")).unwrap();
        fs::remove_dir_all(row.path.join("EvmState"))?;
        for (db, expected) in [(&nested, (286, 44)), (&home, (291, 88))] {
            let failure = db
                .replay_evm_checkpoint(
                    &row,
                    mode,
                    &mut Staging::new(db.root().to_str().unwrap()),
                    |_| panic!("preflight reached copy"),
                    |_| panic!("preflight reached publication"),
                    |_| panic!("preflight reached retry"),
                )
                .unwrap_err();
            println!("mode {mode:?} preflight {:?}", failure.unwrap_location());
            assert_eq!(failure.unwrap_location(), Some(expected));
            let error = failure.into_io_error();
            assert_eq!(error.kind(), io::ErrorKind::NotADirectory);
            if expected == (286, 44) {
                assert!(!home.root().exists());
                let cause = std::error::Error::source(&error)
                    .and_then(|e| e.downcast_ref::<io::Error>())
                    .unwrap();
                assert_eq!(cause.raw_os_error(), Some(20));
            } else {
                assert!(home.root().is_dir());
            }
            let reference = db.prepare_evm_restore_command(&row.path).unwrap_err();
            assert_eq!(reference.to_string(), error.to_string());
        }
    }
    Ok(())
}
