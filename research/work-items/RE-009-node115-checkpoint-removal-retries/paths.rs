#![forbid(unsafe_code)]

#[path = "../../../src/node115-db/rocksdb-checkpoint/retry.rs"]
mod retry;

use std::{fs, path::PathBuf};

fn main() {
    let root = PathBuf::from(std::env::args_os().nth(1).unwrap());
    fs::create_dir(&root).unwrap();
    let prefix = root.join("x".repeat(110)).join("y".repeat(150));
    for len in [383, 384] {
        let prefix_len = prefix.as_os_str().len() + 1;
        let dir = prefix.join("z".repeat(len - prefix_len));
        assert_eq!(dir.as_os_str().len(), len);
        fs::create_dir_all(dir.join("EvmState")).unwrap();
        fs::write(dir.join("EvmState/CURRENT"), b"stale").unwrap();
        retry::remove_stale(dir.to_str().unwrap()).unwrap();
        assert!(!dir.try_exists().unwrap());
        println!("removed nested stale fixture at {len} path bytes");
    }
    let file = root.join("file");
    fs::write(&file, b"untouched").unwrap();
    let err = retry::remove_stale(file.to_str().unwrap()).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotADirectory);
    assert_eq!(fs::read(&file).unwrap(), b"untouched");
    println!("persistent non-directory error preserved the file");
}
