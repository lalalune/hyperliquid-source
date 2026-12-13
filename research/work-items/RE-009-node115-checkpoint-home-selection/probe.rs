#![forbid(unsafe_code)]

use markers::{Home, checkpoint_dir, is_file};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let root = std::env::args().nth(1).unwrap();
    let home = Home(root.clone());
    assert!(markers::directories(&home).is_err());
    let outer = checkpoint_dir(&home);
    assert_eq!(outer, format!("{root}/checkpoint"));
    let height_dir = markers::prepare(&home, 123).unwrap();
    let db = node115_db::db_home::DbHome::new(Path::new(&root)).unwrap();
    for name in ["CHECKPOINT_COMPLETE", "CHECKPOINT_COMPLETE_EVMSTATE"] {
        let path = format!("{height_dir}/{name}");
        assert!(!is_file(&path));
        fs::create_dir(&path).unwrap();
        assert!(!is_file(&path));
        fs::remove_dir(&path).unwrap();
        fs::write(&path, b"fixture").unwrap();
        assert!(is_file(&path));
        assert_eq!(
            db.find_checkpoint_at(123).unwrap().path,
            Path::new(&height_dir)
        );
        let link = format!("{outer}/link");
        symlink(&path, &link).unwrap();
        assert!(is_file(&link));
        fs::remove_file(&path).unwrap();
        assert!(!is_file(&link));
        assert!(db.find_checkpoint_at(123).is_none());
        fs::remove_file(&link).unwrap();
    }
    let sub = Path::new(&outer).join("123");
    assert_eq!(sub, Path::new(&height_dir));
    fs::write(Path::new(&outer).join("456"), b"file").unwrap();
    assert_eq!(markers::directories(&home).unwrap(), [sub]);
    println!(
        "Both marker names passed missing, directory, file, file link and dangling link checks"
    );
}
