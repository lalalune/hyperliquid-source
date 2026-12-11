use node115_base::fod_age::{AgeError, FileOrTree, age, age_at};
use std::fs::{self, File, FileTimes, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct Tree(PathBuf);
impl Tree {
    fn new() -> Self {
        let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let path = std::env::temp_dir().join(format!(
            "node115-fod-age-{}-{}",
            std::process::id(),
            time.as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Tree {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn set_mtime(file: &Path, at: SystemTime) {
    OpenOptions::new()
        .read(true)
        .open(file)
        .unwrap()
        .set_times(FileTimes::new().set_modified(at))
        .unwrap();
}

#[test]
fn direct_path_uses_real_mtime_and_truncates_submicroseconds() {
    let root = Tree::new();
    let path = root.0.join("data");
    File::create(&path).unwrap();
    set_mtime(&path, UNIX_EPOCH + Duration::from_secs(1_700_000_000));
    let mtime = path.metadata().unwrap().modified().unwrap();
    let delta = Duration::new(2, 123_456_789);
    let now = mtime + delta;
    let expected = delta.as_micros() as f64 / 1e6;
    assert_eq!(age_at(FileOrTree::Path(&path), now).unwrap(), expected);
    assert_ne!(expected, delta.as_secs_f64());
    assert_eq!(
        age_at(FileOrTree::Path(&path), mtime + Duration::from_nanos(999)).unwrap(),
        0.0,
    );
    assert!(age(FileOrTree::Path(&path)).unwrap() > 0.0);
    assert!(matches!(
        age_at(FileOrTree::Path(&path), mtime - Duration::from_nanos(1)),
        Err(AgeError::Future(_))
    ));
    assert!(matches!(
        age_at(FileOrTree::Path(&root.0.join("absent")), now),
        Err(AgeError::Metadata(_))
    ));
    assert_eq!(age_at(FileOrTree::Tree(&path), now).unwrap(), expected);
}

#[test]
fn tree_includes_root_and_descendants_and_skips_future_mtimes() {
    let root = Tree::new();
    let d = root.0.join("sub");
    fs::create_dir(&d).unwrap();
    let youngest = d.join("youngest");
    let future = d.join("future");
    File::create(&youngest).unwrap();
    File::create(&future).unwrap();
    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    set_mtime(&youngest, now - Duration::from_secs(2));
    set_mtime(&future, now + Duration::from_secs(1));
    set_mtime(&d, now - Duration::from_secs(5));
    set_mtime(&root.0, now - Duration::from_secs(7));
    assert_eq!(age_at(FileOrTree::Tree(&root.0), now).unwrap(), 2.0);
    assert_eq!(age_at(FileOrTree::Path(&root.0), now).unwrap(), 7.0);
    set_mtime(&root.0, now - Duration::from_secs(1));
    assert_eq!(age_at(FileOrTree::Tree(&root.0), now).unwrap(), 1.0);
    for path in [&d, &youngest, &root.0] {
        set_mtime(path, now + Duration::from_secs(1));
    }
    assert!(matches!(
        age_at(FileOrTree::Tree(&root.0), now),
        Err(AgeError::Future(_))
    ));
}

#[cfg(unix)]
#[test]
fn tree_ages_link_targets_but_does_not_walk_through_directory_links() {
    use std::os::unix::fs::symlink;

    let root = Tree::new();
    let target = Tree::new();
    let latest = target.0.join("latest");
    File::create(&latest).unwrap();
    let link = root.0.join("linked-directory");
    symlink(&target.0, &link).unwrap();
    symlink(root.0.join("missing"), root.0.join("broken-link")).unwrap();

    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    set_mtime(&latest, now - Duration::from_secs(1));
    set_mtime(&target.0, now - Duration::from_secs(4));
    set_mtime(&root.0, now - Duration::from_secs(7));
    assert_eq!(age_at(FileOrTree::Tree(&root.0), now).unwrap(), 4.0);
    assert_eq!(age_at(FileOrTree::Tree(&link), now).unwrap(), 4.0);
    assert_eq!(age_at(FileOrTree::Tree(&target.0), now).unwrap(), 1.0);
}
