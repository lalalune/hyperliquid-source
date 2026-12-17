//! Linux x86-64 node #115, 0x446932b -> 0x44690e1 -> 0x38c521c.
use node115_db::db_home::{DbHome, checkpoint_removal_paths};
use std::{fs, path::PathBuf};

struct Tree(PathBuf);
impl Drop for Tree {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn scan_owns_exact_path_copies_through_sort_and_skip() {
    let root = std::env::temp_dir().join(format!("scan-rows-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let tree = Tree(root);
    let db = DbHome::new(&tree.0).unwrap();
    let outer = db.checkpoint_subdir();
    fs::create_dir_all(outer.join("42")).unwrap();
    for n in 1..=21 {
        let path = outer.join(if n == 2 { "+1".into() } else { n.to_string() });
        fs::create_dir(&path).unwrap();
        if n != 2 {
            fs::write(path.join("CHECKPOINT_COMPLETE"), []).unwrap();
        }
        let rows = db.scan_checkpoints().unwrap();
        assert_eq!(rows.len(), n);
        let cap = n.next_power_of_two().max(4);
        assert_eq!(rows.capacity(), cap);
        for row in &rows {
            assert_eq!(row.path.capacity(), row.path.as_os_str().len());
        }
        let pointers: Vec<_> = rows
            .iter()
            .map(|r| r.path.as_os_str().as_encoded_bytes().as_ptr())
            .collect();
        if n >= 2 {
            assert_ne!(pointers[n - 2], pointers[n - 1]);
        }
        let tail = checkpoint_removal_paths(rows, n.saturating_sub(2));
        assert_eq!(tail.capacity(), cap * 32 / 24);
        for (path, ptr) in tail.iter().zip(&pointers[n.saturating_sub(2)..]) {
            assert_eq!(path, &outer.join("1"));
            assert_eq!(path.as_os_str().as_encoded_bytes().as_ptr(), *ptr);
        }
        assert_eq!(tail.len(), n.min(2));
    }
}
