#![forbid(unsafe_code)]
use hub_ownership::is_dir;
use std::{hint::black_box, path::Path};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn ensure_dirs(path: &str) -> anyhow::Result<()> {
    let dir = match Path::new(path).parent() {
        Some(parent) => parent.to_str().unwrap_or(path),
        None => path,
    };
    if !is_dir(dir) {
        std::fs::create_dir_all(dir)
            .map_err(|error| anyhow::anyhow!("ensure_dirs {dir}: {error}"))?;
    }
    Ok(())
}

fn main() {
    black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    black_box(anyhow::__private::format_err as fn(std::fmt::Arguments<'_>) -> _);
    assert!(std::fs::read_dir(".").unwrap().next().is_none());
    ensure_dirs("checkpoint/123/lt_hashes.json").unwrap();
    assert!(Path::new("checkpoint/123").is_dir());
    assert!(!Path::new("checkpoint/123/lt_hashes.json").exists());
    ensure_dirs("checkpoint/123/lt_hashes.json").unwrap();
    ensure_dirs("é//state///").unwrap();
    assert!(Path::new("é").is_dir() && !Path::new("é/state").exists());
    for path in ["", "/", ".", "state", "state/."] {
        ensure_dirs(path).unwrap();
        assert!(!Path::new("state").exists());
    }
    std::fs::write("occupied", b"saved").unwrap();
    let err = ensure_dirs("occupied/file").unwrap_err();
    assert!(err.to_string().starts_with("ensure_dirs occupied: "));
    assert_eq!(std::fs::read("occupied").unwrap(), b"saved");
    println!(
        "PASS nested checkpoint parent, repeat, UTF-8, separators, root, leaf and occupied parent"
    );
}
