use std::fs::{self, File};
use std::path::PathBuf;

const COMPLETE: &str = "CHECKPOINT_COMPLETE";

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn metadata_follows_links_across_the_stack_path_limit() {
    use node115_checkpoint_discovery::{ScanError, scan_with_mode};
    use std::cell::Cell;
    use std::os::unix::fs::symlink;

    let path = std::env::temp_dir().join(format!("checkpoint-cutoff-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let tree = Scratch(path);
    let root = tree.0.join("checkpoints");
    fs::create_dir(&root).unwrap();
    let height = root.join("42");
    fs::create_dir(&height).unwrap();
    let target = tree.0.join("target");
    File::create(&target).unwrap();
    symlink("../../target", height.join(COMPLETE)).unwrap();
    symlink("checkpoints", tree.0.join("link")).unwrap();

    // Keep the inode fixed while changing the byte length passed to metadata.
    let padded = |len: usize| {
        let mut path = tree.0.clone().into_os_string();
        path.push("/".repeat(len - path.len() - "link".len()));
        path.push("link");
        PathBuf::from(path)
    };
    for len in [383, 384] {
        let outer = padded(len);
        let marker_base = padded(len - "/42/".len() - COMPLETE.len());
        assert_eq!(marker_base.join("42").join(COMPLETE).as_os_str().len(), len);
        for dir in [&outer, &marker_base] {
            let rows = scan_with_mode(dir, || {}).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].height, 42);
            assert_eq!(rows[0].path.as_os_str(), dir.join("42").as_os_str());
        }

        // Truncation at NUL would admit the existing directory.
        let mut bad = padded(len - 2).into_os_string();
        bad.push("\0x");
        let bad = PathBuf::from(bad);
        assert_eq!(bad.as_os_str().len(), len);
        let reads = Cell::new(0);
        assert!(matches!(
            scan_with_mode(&bad, || reads.set(reads.get() + 1)),
            Err(ScanError::Missing(path)) if path.as_os_str() == bad.as_os_str()
        ));
        assert_eq!(reads.get(), 0);
    }

    fs::remove_file(&target).unwrap();
    fs::create_dir(&target).unwrap();
    for len in [383, 384] {
        let dir = padded(len - "/42/".len() - COMPLETE.len());
        assert!(matches!(
            scan_with_mode(&dir, || {}),
            Err(ScanError::NoComplete(_))
        ));
    }
}
