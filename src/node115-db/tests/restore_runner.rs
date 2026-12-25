//! #115 restore with every command run by 0x1535fd0: the `cp -al` copies
//! of 0x15028f0 with output tag 2 (0x1502a75) and the `mv` publications of
//! 0x1502da0 with tag 0 (0x1502e81).
//! See research/work-items/RE-009-i3910-restore-copy-runner-tag.
use node115_db::db_home::{CheckpointCandidate, CheckpointMode, DbHome, RestoreFailure, Staging};
use std::{
    cell::RefCell,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    rc::Rc,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tree() -> Tree {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "restore-runner-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    Tree(root)
}

/// A historical row whose name contains a space, so the copy text is quoted.
fn fixture(root: &Path, height: u64) -> (CheckpointCandidate, DbHome) {
    let selected = root.join("historical row");
    fs::create_dir_all(selected.join("EvmState")).unwrap();
    fs::write(selected.join("EvmState/data"), b"tree").unwrap();
    fs::write(selected.join("lt_hashes.json"), b"[]").unwrap();
    let home = DbHome::new(&root.join("home")).unwrap();
    (
        CheckpointCandidate {
            height,
            path: selected,
        },
        home,
    )
}

type Drawn = Rc<RefCell<Vec<String>>>;

fn counted(base: &Path) -> (Staging<impl FnMut() -> String>, Drawn) {
    let drawn: Drawn = Rc::default();
    let log = drawn.clone();
    let staging = Staging::new(base.to_str().unwrap()).with_names(move || {
        let name = format!("n{}", log.borrow().len() + 1);
        log.borrow_mut().push(name.clone());
        name
    });
    (staging, drawn)
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn no_retry(_: std::time::Duration) {
    panic!("the sidecar copy succeeds");
}

#[test]
fn checkpoint_restore_copies_with_tag_2_and_moves_with_tag_0() {
    let t = tree();
    let (row, home) = fixture(&t.0, 77);
    let (mut staging, drawn) = counted(home.root());
    let writes = home
        .run_evm_checkpoint_restore(&row, CheckpointMode::Checkpoint, &mut staging, no_retry)
        .unwrap();
    writes.marker.unwrap().unwrap();
    writes.height.unwrap();
    // live copy, backup copy, then (staged file, move output) per write.
    assert_eq!(*drawn.borrow(), ["n1", "n2", "n3", "n4", "n5", "n6"]);
    let source = row.path.join("EvmState/data");
    let dir = home.checkpoint_dir_for_height(77);
    for copy in [home.root().join("EvmState/data"), dir.join("EvmState/data")] {
        // `cp -al` hard-links rather than copying the data.
        assert_eq!(fs::metadata(&copy).unwrap().ino(), fs::metadata(&source).unwrap().ino());
    }
    assert_eq!(fs::read(dir.join("CHECKPOINT_COMPLETE_EVMSTATE")).unwrap(), b"");
    assert_eq!(fs::read(home.root().join("cp_checkpoint_height")).unwrap(), b"77");
    // Successful tag 2 copies removed their output; tag 0 moves made none.
    assert!(entries(&home.root().join("tmp/shell_rs_out")).is_empty());
    assert!(entries(&home.root().join("tmp/fu_write_string_to_file_tmp")).is_empty());
}

#[test]
fn zero_mode_copies_once_and_publishes_the_height() {
    let t = tree();
    let (row, home) = fixture(&t.0, 5);
    let (mut staging, drawn) = counted(home.root());
    let writes = home
        .run_evm_checkpoint_restore(&row, CheckpointMode::Zero, &mut staging, no_retry)
        .unwrap();
    assert!(writes.marker.is_none());
    writes.height.unwrap();
    assert_eq!(*drawn.borrow(), ["n1", "n2", "n3"]);
    assert!(!home.checkpoint_dir_for_height(5).exists());
    assert_eq!(fs::read(home.root().join("cp_checkpoint_height")).unwrap(), b"5");
}

#[test]
fn a_failed_copy_keeps_its_output_and_names_the_wrapped_text() {
    let t = tree();
    let (row, home) = fixture(&t.0, 9);
    fs::create_dir_all(home.root()).unwrap();
    // A regular file blocks the directory copy into the live home.
    fs::write(home.root().join("EvmState"), b"blocker").unwrap();
    let (mut staging, drawn) = counted(home.root());
    let failure = home
        .run_evm_checkpoint_restore(&row, CheckpointMode::Checkpoint, &mut staging, no_retry)
        .unwrap_err();
    assert!(matches!(failure, RestoreFailure::LiveCopy(_)));
    assert_eq!(failure.unwrap_location(), Some((291, 88)));
    let out = format!("{}/tmp/shell_rs_out/n1", home.root().display());
    let expected = format!(
        "Shell::wait_inner failed, cmd: (cp -al '{}/EvmState' {}) > {out} 2>&1 && rm {out}",
        row.path.display(),
        home.root().display(),
    );
    assert_eq!(failure.into_io_error().to_string(), expected);
    // The `&& rm` is skipped, so cp's diagnostic stays behind.
    let kept = fs::read_to_string(&out).unwrap();
    assert!(kept.starts_with("cp: "), "{kept:?}");
    assert_eq!(*drawn.borrow(), ["n1"]);
    assert!(!home.root().join("cp_checkpoint_height").exists());
    assert!(!home.checkpoint_dir_for_height(9).exists());
}

#[test]
fn an_unquoted_output_path_with_a_space_breaks_the_copy_shell_text() {
    let t = tree();
    let (row, home) = fixture(&t.0, 3);
    // The staging base, not the home, names the output path, which the
    // template inserts through str Display without quoting.
    let base = t.0.join("run base");
    let (mut staging, drawn) = counted(&base);
    let failure = home
        .run_evm_checkpoint_restore(&row, CheckpointMode::Zero, &mut staging, no_retry)
        .unwrap_err();
    let out = format!("{}/tmp/shell_rs_out/n1", base.display());
    let message = failure.into_io_error().to_string();
    assert!(message.ends_with(&format!(") > {out} 2>&1 && rm {out}")), "{message}");
    assert!(message.starts_with("Shell::wait_inner failed, cmd: (cp -al "));
    // /bin/sh rejects the text before running cp or the redirection.
    assert!(!home.root().join("EvmState").exists());
    assert!(!t.0.join("run").exists());
    assert!(entries(&base.join("tmp/shell_rs_out")).is_empty());
    assert_eq!(*drawn.borrow(), ["n1"]);
}

#[test]
fn a_failed_height_move_reports_the_tag_0_text_and_is_not_fatal() {
    let t = tree();
    let (row, home) = fixture(&t.0, 4);
    // `mv` into a directory fails when it holds a directory named like the
    // staged file (n2: n1 is the live copy, n3 the move's output path).
    let height = home.root().join("cp_checkpoint_height");
    fs::create_dir_all(height.join("n2")).unwrap();
    let (mut staging, drawn) = counted(home.root());
    let writes = home
        .run_evm_checkpoint_restore(&row, CheckpointMode::Zero, &mut staging, no_retry)
        .unwrap();
    let staged = format!("{}/tmp/fu_write_string_to_file_tmp/n2", home.root().display());
    assert_eq!(
        writes.height.unwrap_err().to_string(),
        format!(
            "Shell::wait_inner failed, cmd: (mv {staged} {}) > /dev/null 2>&1",
            height.display()
        )
    );
    assert_eq!(*drawn.borrow(), ["n1", "n2", "n3"]);
    // Tag 0 creates no output file; the staged file stays behind.
    assert!(entries(&home.root().join("tmp/shell_rs_out")).is_empty());
    assert_eq!(fs::read(&staged).unwrap(), b"4");
    assert!(home.root().join("EvmState/data").exists());
}
