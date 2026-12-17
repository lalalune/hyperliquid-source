#![forbid(unsafe_code)]
use evm_open::{OwnedDatabase, OwnedHome};
use node115_db::{
    owned_db_home::OwnedDbDir,
    rocks_db::RocksDbShard::{self, EvmState, Exchange},
};
use rocksdb::{DB, Options};
use std::{
    fs,
    hint::black_box,
    mem::size_of,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    sync::Arc,
};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn rejects<T>(f: impl FnOnce() -> T, reason: &str) {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let result = catch_unwind(AssertUnwindSafe(f));
    std::panic::set_hook(prev);
    let Err(err) = result else {
        panic!("expected {reason}")
    };
    let message = err
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| err.downcast_ref::<&str>().copied())
        .unwrap();
    assert!(message.contains(reason), "{message}");
}

fn lifetime(root: &Path, shard: RocksDbShard) {
    let open =
        black_box(OwnedHome::open as fn(&OwnedHome, RocksDbShard, Option<usize>) -> OwnedDatabase);
    let path = root.join(shard.dir_name());
    let name = path.to_str().unwrap();
    let home = OwnedHome::new(root.to_str().unwrap().to_owned());
    let db = Arc::new(open(&home, shard, None));
    assert_eq!(db.db.path(), path);
    assert_eq!(db.owner.as_ref().unwrap().path(), name);
    let owner = Arc::downgrade(db.owner.as_ref().unwrap());
    assert_eq!(owner.strong_count(), 2);
    rejects(|| open(&home, shard, Some(1)), "lock");
    assert_eq!(owner.strong_count(), 2);
    drop(home);
    let last = db.clone();
    drop(db);
    assert_eq!(owner.strong_count(), 1);
    rejects(
        || OwnedDbDir::new(name.to_owned()),
        "Singleton already created",
    );
    let families = DB::list_cf(&Options::default(), last.db.path()).unwrap();
    assert_eq!(families, ["default"]);
    last.db.put(b"fixture", b"value").unwrap();
    drop(last);
    assert!(owner.upgrade().is_none());
    let reader = evm_open::reopen(name).unwrap();
    assert_eq!(reader.get(b"fixture").unwrap().unwrap(), b"value");
    drop(reader);
    let again = OwnedHome::new(root.to_str().unwrap().to_owned());
    let db = open(&again, shard, Some(0));
    assert_eq!(db.db.get(b"fixture").unwrap().unwrap(), b"value");
    println!(
        "{shard:?} default only, failed second open released its clone, last handle closed and reopened"
    );
}

fn main() {
    let arg = std::env::args_os().nth(1).unwrap();
    let root = Path::new(&arg);
    fs::create_dir(root).unwrap();
    assert_eq!(size_of::<DB>(), 80);
    assert_eq!(size_of::<OwnedDatabase>(), 88);
    assert_eq!(size_of::<Arc<OwnedDatabase>>(), 8);
    println!("database 80, owned result 88, outer Arc handle 8");
    let mut cases = 0;
    for gib in [
        None,
        Some(0),
        Some(1),
        Some(2),
        Some((1 << 34) - 1),
        Some(1 << 34),
        Some((1 << 54) - 1),
        Some(1 << 54),
        Some((1 << 54) + 1),
        Some(usize::MAX),
    ] {
        let expected = ((gib.unwrap_or(2) as u128) << 30).min(usize::MAX as u128) as usize;
        assert_eq!(evm_cache::capacity(black_box(gib)), expected);
        cases += 1;
    }
    println!("{cases} cache capacities checked without allocating large caches");
    lifetime(root, EvmState);
    let missing = root.join("missing");
    let problem = evm_open::reopen(missing.to_str().unwrap()).err().unwrap();
    assert_eq!(
        problem.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::NotFound
    );
    assert!(!missing.exists());
    let other = root.join("Exchange");
    let core = OwnedHome::new(other.to_str().unwrap().to_owned());
    rejects(|| evm_open::check_core(&core), "Exchange");
    drop(core.open(EvmState, Some(0)));
    drop(core);
    let invalid = root.join("badEvmState");
    let home = OwnedHome::new(invalid.to_str().unwrap().to_owned());
    evm_open::check_core(&home);
    rejects(|| home.open(Exchange, None), "no entry found");
    rejects(|| home.open(EvmState, None), "db_home contains db_bundle");
    assert!(!invalid.exists());
    println!("absent owner before group guard, no files on rejected homes");
    let file = root.join("file");
    fs::write(&file, b"unchanged").unwrap();
    let bad = OwnedHome::new(file.to_str().unwrap().to_owned());
    rejects(|| bad.open(EvmState, None), "Err");
    drop(bad);
    drop(OwnedDbDir::new(
        file.join("EvmState").to_str().unwrap().to_owned(),
    ));
    assert_eq!(fs::read(file).unwrap(), b"unchanged");
    let mut foreign = DB::open_default(root.join("EvmState")).unwrap();
    foreign
        .create_cf("EvmStateAccounts", &Options::default())
        .unwrap();
    drop(foreign);
    let home = OwnedHome::new(root.to_str().unwrap().to_owned());
    rejects(|| home.open(EvmState, None), "Column families not opened");
    assert_eq!(
        DB::list_cf(&Options::default(), root.join("EvmState"))
            .unwrap()
            .len(),
        2
    );
    println!("non-directory preserved, unexpected named family rejected and preserved");
}
