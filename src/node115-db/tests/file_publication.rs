//! 0x15024a0 staging, failure order and naming with an explicit base.
//! See research/work-items/RE-009-node115-restore-publication-staging.
use node115_db::db_home::publish::{STAGING_DIR, Staging, execute, generated_name, staging_path};
use node115_db::db_home::{CheckpointCandidate, CheckpointMode, DbHome};
use std::{
    ffi::OsString,
    fs, io,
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
    let mut staging = Staging::new(utf8(&base)).with_names(sequence(&["first", "second"]));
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
    assert!(!live.join("tmp").exists());
    assert_eq!(fs::read(live.join("cp_checkpoint_height"))?, b"12");
    assert_eq!(fs::read(marker)?, b"");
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
