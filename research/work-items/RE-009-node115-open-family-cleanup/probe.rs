#![forbid(unsafe_code)]
use family_open::{index, inventory, open, reopen};
use rocksdb::Options;
use std::{fs, path::Path};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let root = std::env::args().nth(1).unwrap();
    fs::create_dir(&root).unwrap();
    let dir = format!("{root}/EvmState");
    let mut options = Options::default();
    options.create_if_missing(true);
    let error = reopen(&options, &dir).err().unwrap();
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::NotFound
    );
    assert!(!Path::new(&dir).exists());
    let db = open(&options, &dir).unwrap();
    db.put(b"Ea", b"one").unwrap();
    let names = index::by_name(inventory::names(&db));
    assert_eq!(names.len(), 1);
    assert_eq!(names["default"], 0);
    assert!(open(&options, &dir).is_err());
    drop(db);
    let mut next = reopen(&options, &dir).unwrap();
    assert_eq!(next.get(b"Ea").unwrap().unwrap(), b"one");
    next.create_cf("other", &Options::default()).unwrap();
    let names = index::by_name(inventory::names(&next));
    assert_eq!(names.len(), 2);
    assert!(names.contains_key("other"));
    drop(next);
    let err = open(&options, &dir).err().unwrap();
    assert!(err.to_string().contains("Column families not opened"));
    println!("missing directory, default family, lock, reopen and unexpected family passed");
    let file = format!("{root}/file");
    fs::write(&file, b"unchanged").unwrap();
    for path in [file.clone(), format!("{file}/child")] {
        let reason = open(&options, &path).err().unwrap().to_string();
        assert!(
            reason.starts_with("Failed to create RocksDB directory"),
            "{reason}"
        );
    }
    assert_eq!(fs::read(&file).unwrap(), b"unchanged");
    assert!(open(&options, &format!("{root}/bad\0path")).is_err());
    assert!(!Path::new(&format!("{root}/bad")).exists());
    println!("both directory errors, file preservation and embedded NUL passed");
}
