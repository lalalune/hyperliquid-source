//! 0x15024a0 staging, failure order and naming with an explicit base.
//! See research/work-items/RE-009-node115-restore-publication-staging.
use node115_db::db_home::publish::{
    STAGING_DIR, Staging, ensure_dirs, execute, generated_name, staging_path,
};
use node115_db::db_home::{CheckpointCandidate, CheckpointMode, DbHome};
use std::{
    ffi::{OsStr, OsString},
    fs, io,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::{Path, PathBuf},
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
        "file-publication-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    Tree(root)
}

fn utf8(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn sequence(names: &[&str]) -> impl FnMut() -> String + use<> {
    let mut names: Vec<String> = names.iter().rev().map(|name| (*name).to_owned()).collect();
    move || names.pop().unwrap()
}

#[test]
fn the_configured_base_holds_the_staged_files() -> io::Result<()> {
    let tree = tree();
    let base = tree.0.join("base");
    // 0x16929b0 renders the slow EVM hub from the same base field.
    let live = base.join("hyperliquid_data/evm_db_hub_slow");
    let selected = tree.0.join("row");
    fs::create_dir_all(selected.join("EvmState"))?;
    fs::write(selected.join("EvmState/data"), b"tree")?;
    let home = DbHome::new(&live).unwrap();
    let row = CheckpointCandidate {
        height: 12,
        path: selected,
    };
    let mut staging = Staging::new(utf8(&base)).with_names(sequence(&[
        "first",
        "marker-out",
        "second",
        "height-out",
    ]));
    let mut moves = Vec::new();
    let writes = home.restore_evm_checkpoint_staged(
        &row,
        CheckpointMode::Checkpoint,
        &mut staging,
        execute,
        |command| {
            assert_eq!(command.get_program(), "mv");
            moves.push(
                command
                    .get_args()
                    .map(ToOwned::to_owned)
                    .collect::<Vec<_>>(),
            );
            execute(command)
        },
        |_| unreachable!("no sidecar"),
    )?;
    writes.marker.unwrap()?;
    writes.height?;
    let staged = |name: &str| OsString::from(format!("{}/tmp/{STAGING_DIR}/{name}", utf8(&base)));
    let marker = home
        .checkpoint_dir_for_height(12)
        .join("CHECKPOINT_COMPLETE_EVMSTATE");
    assert_eq!(
        moves,
        [
            [staged("first"), marker.clone().into_os_string()],
            [
                staged("second"),
                OsString::from(format!("{}/cp_checkpoint_height", utf8(&live)))
            ],
        ]
    );
    // Even tag zero prepares the output directory, but writes no output file.
    assert_eq!(fs::read_dir(base.join("tmp/shell_rs_out"))?.count(), 0);
    assert!(!live.join("tmp").exists());
    assert_eq!(fs::read(live.join("cp_checkpoint_height"))?, b"12");
    assert_eq!(fs::read(marker)?, b"");
    Ok(())
}

#[test]
fn blocked_runner_parent_preserves_old_height_and_staged_decimal() -> io::Result<()> {
    let tree = tree();
    // On Linux /../ and the fallback /tmp//../ both resolve to /.
    // Keep both attempts inside the same private fixture.
    let base = Path::new("/..")
        .join(tree.0.strip_prefix("/").unwrap())
        .join("base");
    let home = DbHome::new(&tree.0.join("live")).unwrap();
    fs::create_dir(home.root())?;
    let height = home.root().join("cp_checkpoint_height");
    fs::write(&height, b"8")?;
    let row = CheckpointCandidate {
        height: 9,
        path: tree.0.join("row"),
    };
    fs::create_dir_all(row.path.join("EvmState"))?;

    // Both attempts fail, so 0x1502f90 returns the primary for 0x1536072.
    let blocked = base.join("tmp/shell_rs_out");
    fs::create_dir_all(base.join("tmp"))?;
    fs::write(&blocked, b"")?;
    let mut staging = Staging::new(utf8(&base)).with_names(sequence(&["height", "out"]));
    let mut moves = 0;
    let writes = home.restore_evm_checkpoint_staged(
        &row,
        CheckpointMode::Zero,
        &mut staging,
        execute,
        |_| {
            moves += 1;
            Ok(())
        },
        |_| unreachable!(),
    )?;
    assert_eq!(moves, 0);
    let error = writes.height.unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with(&format!("ensure_dirs {}: ", blocked.display()))
    );
    assert_eq!(fs::read(height)?, b"8");
    assert_eq!(
        fs::read(base.join("tmp").join(STAGING_DIR).join("height"))?,
        b"9"
    );
    Ok(())
}

#[test]
fn a_failed_staged_write_skips_the_parent_and_the_move() -> io::Result<()> {
    let tree = tree();
    let base = tree.0.join("base");
    let blocked = format!("{}/tmp/{STAGING_DIR}/blocked", utf8(&base));
    fs::create_dir_all(&blocked)?;
    let target = tree.0.join("absent parent/leaf");
    let mut staging = Staging::new(utf8(&base)).with_names(sequence(&["blocked"]));
    let mut commands = 0;
    let error = staging
        .write_bytes_to_file(b"7", &target, &mut |_| {
            commands += 1;
            Ok(())
        })
        .unwrap_err();
    assert_eq!(commands, 0);
    let prefix = format!("write_bytes_to_file {blocked}, {}: ", target.display());
    assert!(error.to_string().starts_with(&prefix), "{error}");
    assert!(!tree.0.join("absent parent").exists());
    Ok(())
}

#[test]
fn an_unprepared_destination_parent_keeps_the_staged_bytes() -> io::Result<()> {
    let tree = tree();
    let base = tree.0.join("base");
    let blocker = tree.0.join("regular");
    fs::write(&blocker, b"")?;
    let target = blocker.join("leaf");
    let mut staging = Staging::new(utf8(&base)).with_names(sequence(&["kept"]));
    let mut commands = 0;
    let error = staging
        .write_bytes_to_file(b"42", &target, &mut |_| {
            commands += 1;
            Ok(())
        })
        .unwrap_err();
    assert_eq!(commands, 0);
    let prefix = format!("ensure_dirs {}: ", blocker.display());
    assert!(error.to_string().starts_with(&prefix), "{error}");
    let kept = format!("{}/tmp/{STAGING_DIR}/kept", utf8(&base));
    assert_eq!(fs::read(kept)?, b"42");
    Ok(())
}

#[test]
fn a_touched_regular_file_is_not_rewritten() -> io::Result<()> {
    let tree = tree();
    let target = tree.0.join("marker");
    fs::write(&target, b"existing")?;
    let mut staging = Staging::new(utf8(&tree.0)).with_names(|| unreachable!("no write"));
    let result = staging.touch(&target, &mut |_| unreachable!("no command"));
    assert!(result.is_none());
    assert_eq!(fs::read(&target)?, b"existing");
    assert!(!tree.0.join("tmp").exists());
    Ok(())
}

#[test]
fn the_fallback_prefixes_slash_tmp_to_the_whole_primary_path() -> io::Result<()> {
    let tree = tree();
    let base = tree.0.join("base");
    fs::create_dir_all(&base)?;
    // A regular file where the primary's tmp directory belongs.
    fs::write(base.join("tmp"), b"")?;
    let primary = format!("{}/tmp/{STAGING_DIR}/fallback", utf8(&base));
    let expected = format!("/tmp/{primary}");
    let fallback_root = Path::new("/tmp").join(tree.0.strip_prefix("/").unwrap());
    let existed: Vec<_> = fallback_root
        .ancestors()
        .filter(|dir| dir.exists())
        .map(Path::to_path_buf)
        .collect();
    let path = staging_path(utf8(&base), &format!("{STAGING_DIR}/fallback"));
    let parent_ready = Path::new(&expected).parent().unwrap().is_dir();
    let _ = fs::remove_dir_all(&fallback_root);
    for dir in fallback_root.ancestors().skip(1) {
        if existed.iter().any(|kept| kept == dir) || fs::remove_dir(dir).is_err() {
            break;
        }
    }
    assert_eq!(path, expected);
    assert!(parent_ready);
    Ok(())
}

/// records.json `touch.parent_failed`: 0x1505b1c creates the parent,
/// `jne 0x1505b5a` hands its error to 0x1500b90 and returns before the
/// call through 0x64e09e8. No name is drawn and nothing is staged.
#[test]
fn a_touch_whose_parent_cannot_be_created_stages_nothing() -> io::Result<()> {
    let tree = tree();
    let base = tree.0.join("base");
    let blocker = tree.0.join("regular");
    fs::write(&blocker, b"")?;
    let target = blocker.join("CHECKPOINT_COMPLETE_EVMSTATE");
    let mut names = 0;
    let mut staging = Staging::new(utf8(&base)).with_names(|| {
        names += 1;
        "drawn".to_owned()
    });
    let error = staging
        .touch(&target, &mut |_| unreachable!("no command"))
        .unwrap()
        .unwrap_err();
    let prefix = format!("ensure_dirs {}: ", blocker.display());
    assert!(error.to_string().starts_with(&prefix), "{error}");
    drop(staging);
    assert_eq!(names, 0);
    assert!(!base.exists());
    Ok(())
}

/// records.json `touch.parent_not_utf8`: a UTF-8 error from 0x16815e0
/// (`cmp dword [rsp+8], 1` at 0x1505add, 0x15030b8, 0x15031bb and
/// 0x15025e2) selects the whole path for the directory test and creation.
#[test]
fn a_non_utf8_parent_prepares_the_whole_path() -> io::Result<()> {
    let tree = tree();
    let parent = tree.0.join(OsStr::from_bytes(b"p\xff"));
    fs::create_dir(&parent)?;
    let target = parent.join("leaf");
    ensure_dirs(&target)?;
    assert!(target.is_dir());
    // A UTF-8 parent that exists leaves the leaf alone.
    let plain = tree.0.join("leaf");
    ensure_dirs(&plain)?;
    assert!(!plain.exists());
    Ok(())
}

/// 0x1505b04, 0x150260d, 0x15030e7, 0x15031e6: DirBuilder mode 0x1ff with
/// recursion 1, so every created level is 0o777 less the umask.
#[test]
fn created_directories_use_mode_0777_under_the_umask() -> io::Result<()> {
    let tree = tree();
    let status = fs::read_to_string("/proc/self/status")?;
    let umask = status
        .lines()
        .find_map(|line| line.strip_prefix("Umask:"))
        .map(|value| u32::from_str_radix(value.trim(), 8).unwrap())
        .expect("Umask line");
    ensure_dirs(&tree.0.join("a/b/leaf"))?;
    for dir in [tree.0.join("a"), tree.0.join("a/b")] {
        let mode = fs::metadata(&dir)?.permissions().mode() & 0o7777;
        assert_eq!(mode, 0o777 & !umask, "{}", dir.display());
    }
    Ok(())
}

/// 0x1502f90 with both preparations failing: the second error is dropped
/// at 0x150321c, the fallback freed at 0x150322b, the first error dropped
/// at 0x1503239, and 0x150323b returns the primary. A 300-byte first
/// component below `/` (and below `/tmp/` for the fallback) makes both
/// creations fail before any directory exists to be created.
#[test]
fn staging_returns_the_primary_when_both_preparations_fail() {
    let base = format!("/{}", "x".repeat(300));
    let relative = format!("{STAGING_DIR}/name");
    let primary = format!("{base}/tmp/{relative}");
    assert!(ensure_dirs(Path::new(&primary)).is_err());
    assert!(ensure_dirs(Path::new(&format!("/tmp/{primary}"))).is_err());
    assert_eq!(staging_path(&base, &relative), primary);
}

/// The runner 0x1535fd0 waits at 0x15362fa; `test ebx, ebx` at 0x1536403
/// sends a nonzero status to `Shell::wait_inner failed, cmd: ` (0x4345c9)
/// and 0x1502da0 returns that error unchanged (records.json
/// `mv.move_failed`). A real `mv` refused by ENAMETOOLONG keeps the staged
/// bytes.
#[test]
fn a_failing_mv_is_an_error_and_keeps_the_staged_bytes() -> io::Result<()> {
    let tree = tree();
    let base = tree.0.join("base");
    let target = tree.0.join("y".repeat(300));
    let mut staging = Staging::new(utf8(&base)).with_names(sequence(&["kept", "out"]));
    let result = staging.write_bytes_to_file(b"9", &target, &mut execute);
    assert!(result.is_err());
    assert_eq!(
        fs::read(format!("{}/tmp/{STAGING_DIR}/kept", utf8(&base)))?,
        b"9"
    );
    assert!(fs::symlink_metadata(&target).is_err());
    Ok(())
}

#[test]
fn generated_names_follow_the_native_display_shape() {
    let second = 1_704_164_645; // 2024-01-02 03:04:05 UTC
    assert_eq!(generated_name(second, 0, 11), "2024-01-02_03:04:05_11");
    assert_eq!(
        generated_name(second, 5_000_000, 7),
        "2024-01-02_03:04:05.005_7"
    );
    assert_eq!(
        generated_name(second, 123_456_000, 0),
        "2024-01-02_03:04:05.123456_0"
    );
    assert_eq!(
        generated_name(0, 1, u32::MAX),
        "1970-01-01_00:00:00.000000001_4294967295"
    );
    assert_eq!(generated_name(951_782_400, 0, 1), "2000-02-29_00:00:00_1");
    assert_eq!(generated_name(-1, 0, 2), "1969-12-31_23:59:59_2");
}
