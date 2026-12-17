//! Exercise the existing Rust boundary against synthetic Linux directories.
use node115_checkpoint_discovery::{ScanError, candidates, find_checkpoint, scan};
use std::{fs, path::Path};

fn main() {
    let path = std::env::args_os().nth(1).unwrap();
    let root = Path::new(&path);
    assert!(matches!(scan(root), Err(ScanError::Missing(_))));
    assert!(find_checkpoint(root, 42).is_none());
    println!("Missing -> None");

    fs::create_dir(root).unwrap();
    fs::create_dir(root.join("18446744073709551616")).unwrap();
    assert!(matches!(scan(root), Err(ScanError::NoHeights(_))));
    assert!(find_checkpoint(root, 42).is_none());
    println!("NoHeights (u64 overflow) -> None");

    let dir = root.join("42");
    fs::create_dir(&dir).unwrap();
    fs::create_dir(dir.join("CHECKPOINT_COMPLETE")).unwrap();
    assert!(matches!(scan(root), Err(ScanError::NoComplete(_))));
    assert!(find_checkpoint(root, 42).is_none());
    println!("NoComplete (directory marker) -> None");

    fs::write(dir.join("CHECKPOINT_COMPLETE_EVMSTATE"), []).unwrap();
    assert!(find_checkpoint(root, 41).is_none());
    assert_eq!(find_checkpoint(root, 42).unwrap().path, dir);
    println!("miss 41 -> None, exact 42 -> EVM row");
    for height in [0, 1 << 63, u64::MAX] {
        let row = root.join(height.to_string());
        fs::create_dir(&row).unwrap();
        fs::write(row.join("CHECKPOINT_COMPLETE"), []).unwrap();
        assert_eq!(find_checkpoint(root, height).unwrap().path, row);
        println!("exact {height} -> global row");
    }

    // The runner limits only this child to 32 descriptors. Keep stat viable
    // but force opendir to fail even on a machine running tests as root.
    let mut files = Vec::new();
    for _ in 0..32 {
        match fs::File::open(root) {
            Ok(file) => files.push(file),
            Err(error) => {
                assert_eq!(error.raw_os_error(), Some(24));
                break;
            }
        }
    }
    assert!(root.is_dir());
    assert!(matches!(scan(root), Err(ScanError::Listing(e)) if e.raw_os_error() == Some(24)));
    assert_eq!(candidates(root).unwrap_err().raw_os_error(), Some(24));
    assert!(find_checkpoint(root, 42).is_none());
    drop(files);
    assert_eq!(find_checkpoint(root, 42).unwrap().path, dir);
    println!("EMFILE -> Listing, candidates -> Err(24), lookup -> None, restored -> exact 42");
}
