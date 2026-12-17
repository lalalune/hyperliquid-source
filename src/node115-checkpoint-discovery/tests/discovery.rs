use node115_checkpoint_discovery::{candidates, find_checkpoint};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Tree(PathBuf);
impl Tree {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "hl115-checkpoint-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn dir(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        fs::create_dir(&p).unwrap();
        p
    }
}
impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn marker(directory: &Path, marker: &str) {
    File::create(directory.join(marker)).unwrap();
}
const COMPLETE: &str = "CHECKPOINT_COMPLETE";
const EVM: &str = "CHECKPOINT_COMPLETE_EVMSTATE";

#[test]
fn canonical_spelling_precedes_marker_admission_and_preserves_duplicates() {
    let tree = Tree::new();
    marker(&tree.dir("+0042"), COMPLETE);
    assert!(find_checkpoint(&tree.0, 42).is_none());
    let canonical = tree.dir("42");
    marker(&canonical, EVM);
    tree.dir("00042");
    let rows = candidates(&tree.0).unwrap();
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|r| r.height == 42 && r.path == canonical));
}

#[test]
fn selects_an_exact_numeric_height_and_requires_a_regular_marker() {
    let tree = Tree::new();
    for name in [
        "+",
        "18446744073709551616",
        "-1",
        "3x",
        "0",
        "9",
        "99",
        "100",
        "18446744073709551615",
    ] {
        marker(&tree.dir(name), COMPLETE);
    }
    let incomplete = tree.dir("98");
    fs::create_dir(incomplete.join(COMPLETE)).unwrap();
    marker(&incomplete, "CHECKPOINT_COMPLETE_evm");
    let alternate = tree.dir("10");
    fs::create_dir(alternate.join(COMPLETE)).unwrap();
    marker(&alternate, EVM);
    marker(&tree.dir("１"), COMPLETE);
    marker(&tree.0, "97");
    let rows = candidates(&tree.0).unwrap();
    assert_eq!(
        rows.iter().map(|r| r.height).collect::<Vec<_>>(),
        [u64::MAX, 100, 99, 10, 9, 0]
    );
    assert_eq!(find_checkpoint(&tree.0, 10).unwrap().path, alternate);
    assert!(find_checkpoint(&tree.0, 98).is_none());
    assert!(candidates(&tree.0.join("missing")).unwrap().is_empty());
    assert!(candidates(&tree.0.join("97")).unwrap().is_empty());
}

#[test]
fn visits_more_than_one_small_sort_window() {
    let tree = Tree::new();
    for h in 0..73 {
        let path = tree.dir(&(h * 29 % 73).to_string());
        marker(&path, COMPLETE);
    }
    let actual: Vec<_> = candidates(&tree.0)
        .unwrap()
        .into_iter()
        .map(|row| row.height)
        .collect();
    assert_eq!(actual, (0..73).rev().collect::<Vec<_>>());
}

#[test]
fn admits_the_node115_uppercase_evm_marker() {
    let tree = Tree::new();
    let directory = tree.dir("42");
    marker(&directory, "CHECKPOINT_COMPLETE_EVMSTATE");
    assert_eq!(find_checkpoint(&tree.0, 42).unwrap().path, directory);
}

#[test]
fn selects_from_a_large_directory_with_aliases_and_missing_markers() {
    let tree = Tree::new();
    let first = u64::MAX - 511;
    for i in 0..512 {
        let height = first + (37 * i + 13) % 512;
        let dir = tree.dir(&height.to_string());
        if height != first + 1 {
            marker(&dir, COMPLETE);
        }
    }
    let selected = first + 269;
    tree.dir(&format!("+{selected}"));

    let rows = candidates(&tree.0).unwrap();
    let mut expected = Vec::new();
    for height in (first..=u64::MAX).rev() {
        if height != first + 1 {
            expected.push(height);
        }
        if height == selected {
            expected.push(height);
        }
    }
    assert_eq!(
        rows.iter().map(|row| row.height).collect::<Vec<_>>(),
        expected
    );
    assert!(
        rows.iter()
            .all(|row| row.path == tree.0.join(row.height.to_string()))
    );
    assert_eq!(
        find_checkpoint(&tree.0, selected).unwrap().path,
        tree.0.join(selected.to_string())
    );
    assert!(find_checkpoint(&tree.0, first + 1).is_none());
}

#[test]
fn only_global_or_uppercase_evm_marker_qualifies() {
    let tree = Tree::new();
    for (height, suffix) in ["EvmState", "evmstate", "RPC", "EXCHANGE"]
        .iter()
        .enumerate()
    {
        marker(
            &tree.dir(&height.to_string()),
            &format!("CHECKPOINT_COMPLETE_{suffix}"),
        );
    }
    assert!(candidates(&tree.0).unwrap().is_empty());
}

#[test]
fn scan_errors_retain_the_original_or_canonical_names_at_each_stage() {
    use node115_checkpoint_discovery::{ScanError, scan};
    use std::os::unix::ffi::OsStrExt;

    let tree = Tree::new();
    let outer = tree.0.join("checkpoint");
    let missing = scan(&outer).unwrap_err();
    assert_eq!(
        missing.to_string(),
        format!("checkpoint outer dir does not exist {}", outer.display())
    );
    fs::create_dir(&outer).unwrap();
    assert_eq!(
        scan(&outer).unwrap_err().to_string(),
        "no checkpoints to load: {}"
    );

    marker(&outer, "999");
    fs::create_dir(outer.join(std::ffi::OsStr::from_bytes(b"\xff"))).unwrap();
    let z = outer.join("z");
    let a = outer.join("a\"1");
    fs::create_dir(&z).unwrap();
    fs::create_dir(&a).unwrap();
    let empty = scan(&outer).unwrap_err();
    assert_eq!(
        empty.to_string(),
        format!("no checkpoints to load: {{{a:?}, {z:?}}}")
    );
    assert!(matches!(empty, ScanError::NoHeights(_)));

    for name in ["+0009", "10", "0009", "1"] {
        fs::create_dir(outer.join(name)).unwrap();
    }
    marker(&outer.join("0009"), COMPLETE);
    let all = [10, 9, 9, 1].map(|h| outer.join(h.to_string()));
    let incomplete = scan(&outer).unwrap_err();
    assert_eq!(
        incomplete.to_string(),
        format!("unable to load any current checkpoint from {all:?} {all:?}")
    );
    assert!(matches!(incomplete, ScanError::NoComplete(_)));
    marker(&outer.join("1"), EVM);
    marker(&outer.join("10"), COMPLETE);
    assert_eq!(
        scan(&outer)
            .unwrap()
            .into_iter()
            .map(|r| r.height)
            .collect::<Vec<_>>(),
        [10, 1]
    );
}

#[test]
fn diagnostics_share_one_utf8_byte_budget_across_the_whole_message() {
    use node115_checkpoint_discovery::ScanError;

    let intro = "checkpoint outer dir does not exist ";
    let path = "a".repeat(9_999 - intro.len());
    let missing = |name: String| ScanError::Missing(name.into()).to_string();
    assert_eq!(missing(path.clone()), format!("{intro}{path}"));
    assert_eq!(missing(format!("{path}b")), format!("{intro}{path}b[...]"));
    assert_eq!(missing(format!("{path}éx")), format!("{intro}{path}[...]"));

    let prefix = "no checkpoints to load: {\"";
    let name = "a".repeat(9_998 - prefix.len());
    let names = [format!("{name}🍐more"), "z".to_string()].into();
    let error = ScanError::NoHeights(names);
    assert_eq!(error.to_string(), format!("{prefix}{name}[...]"));

    let path = "7".repeat(6_000);
    let prefix = format!("unable to load any current checkpoint from [\"{path}\"] [\"");
    let error = ScanError::NoComplete(vec![path]);
    let tail = "7".repeat(10_000 - prefix.len());
    assert_eq!(error.to_string(), format!("{prefix}{tail}[...]"));
    assert!(matches!(error, ScanError::NoComplete(rows) if rows[0].len() == 6_000));

    // read_dir's returned error bypasses the three formatter calls.
    let raw = "m".repeat(10_001);
    let listing = ScanError::Listing(std::io::Error::other(raw.clone()));
    assert_eq!(listing.to_string(), raw);
}

#[test]
fn shared_mode_counts_rejections_and_one_nonempty_return() {
    use node115_checkpoint_discovery::{scan_message_with_mode, scan_with_mode};
    let dir = std::env::temp_dir().join(format!("checkpoint-mode-{}", std::process::id()));
    let reads = std::cell::Cell::new(0);
    let init = || reads.set(reads.get() + 1);
    std::fs::create_dir(&dir).unwrap();
    for (entry, expected) in [
        ("junk", 0), ("7", 2), ("07", 4), ("5", 6),
        ("5/CHECKPOINT_COMPLETE_EVMSTATE", 5), ("7/CHECKPOINT_COMPLETE", 1),
    ] {
        let path = dir.join(entry);
        if entry.contains('/') {
            std::fs::write(path, []).unwrap();
        } else {
            std::fs::create_dir(path).unwrap();
        }
        let typed = scan_with_mode(&dir, init);
        assert_eq!(reads.take(), expected, "{entry}");
        let rendered = scan_message_with_mode(&dir, init);
        assert_eq!(reads.take(), expected, "{entry}");
        assert_eq!(typed.map_err(|e| e.to_string()), rendered);
    }
    std::fs::remove_dir_all(dir).unwrap();
}
