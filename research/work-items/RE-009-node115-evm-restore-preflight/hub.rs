#![forbid(unsafe_code)]
use hub_ownership::{EvmHome, Owned, is_dir, open_directory};
use node115_db::rocks_db::RocksDbShard::EvmState;
use std::{collections::BTreeMap, fs, hint::black_box, sync::LazyLock};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "../../../src/node115-db/src/owned_db_home/build_mode.rs"]
mod build_mode;
static BUILD_MODE: LazyLock<String> = LazyLock::new(|| build_mode::build_mode(std::env::args()));
#[path = "../../../src/node115-db/rocksdb-checkpoint/retry.rs"]
mod retry;
#[inline(never)]
fn remove(dir: &&str, operation: &str, delays: Option<&[f64]>) -> anyhow::Result<()> {
    use anyhow::Context;
    let result = match delays {
        None => retry::remove_stale(dir),
        Some(times) => {
            let mut r = fs::remove_dir_all(dir);
            for &s in times {
                if r.is_ok() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_secs_f64(s));
                r = fs::remove_dir_all(dir);
            }
            r
        }
    };
    result.with_context(|| format!("{operation} {dir}"))
}
#[inline(never)]
fn preflight(input: Owned<EvmHome>) -> Owned<EvmHome> {
    let path = input.home.to_string();
    if is_dir(&path) {
        let _ = &*BUILD_MODE;
        for shard in [EvmState] {
            let stale = format!("{path}/{shard}");
            if is_dir(&stale) {
                let _ = remove(&stale.as_str(), "remove_dir", None);
            }
        }
    } else {
        let _ = &*BUILD_MODE;
    }
    input
}
fn reserve(root: &str) -> Owned<EvmHome> {
    let path = format!("{root}/{EvmState}");
    Owned {
        home: EvmHome(root.to_owned()),
        dirs: BTreeMap::from([(EvmState, open_directory(path))]),
    }
}

fn main() {
    use std::{path::Path, sync::Arc};
    let root = std::env::args().nth(1).unwrap();
    fs::create_dir(&root).unwrap();
    let nested = format!("{root}/home/");
    let home = Path::new(&nested);
    let path = home.join(EvmState.dir_name());
    let prepare = black_box(preflight as fn(Owned<EvmHome>) -> Owned<EvmHome>);
    let owner = reserve(&nested);
    let weak = Arc::downgrade(&owner.dirs[&EvmState]);
    let owner = prepare(owner);
    assert!(!home.exists());
    fs::create_dir(home).unwrap();
    let owner = prepare(owner);
    assert!(!path.exists());
    fs::write(&path, b"file").unwrap();
    let owner = prepare(owner);
    assert_eq!(fs::read(&path).unwrap(), b"file");
    fs::remove_file(&path).unwrap();
    let sibling = home.join("Exchange");
    fs::create_dir(&sibling).unwrap();
    fs::write(sibling.join("keep"), b"keep").unwrap();
    fs::create_dir_all(path.join("old/tree")).unwrap();
    fs::write(path.join("old/tree/a"), b"old").unwrap();
    let owner = prepare(owner);
    assert!(!path.exists());
    assert_eq!(fs::read(sibling.join("keep")).unwrap(), b"keep");
    assert_eq!(owner.home.0, nested);
    assert_eq!(owner.dirs[&EvmState].path(), format!("{nested}/EvmState"));
    assert!(weak.ptr_eq(&Arc::downgrade(&owner.dirs[&EvmState])));
    assert_eq!(weak.strong_count(), 1);
    std::os::unix::fs::symlink(&sibling, &path).unwrap();
    let owner = prepare(owner);
    assert!(!path.is_symlink());
    assert_eq!(fs::read(sibling.join("keep")).unwrap(), b"keep");
    drop(owner);
    assert!(weak.upgrade().is_none());
    drop(reserve(&nested));
    println!(
        "Missing home, absent shard, regular file, stale tree and directory link passed. Sibling and lease identity preserved."
    );
    let call = black_box(remove as fn(&&str, &str, Option<&[f64]>) -> anyhow::Result<()>);
    let err = call(&path.to_str().unwrap(), "remove_dir", Some(&[])).unwrap_err();
    assert!(err.to_string().contains("remove_dir"));
    println!(
        "Failed removal returned an error with the operation label. Final release permits reacquisition."
    );
}
