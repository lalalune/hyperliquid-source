#![forbid(unsafe_code)]
use node115_db::{
    owned_db_home::OwnedDbDir,
    rocks_db::RocksDbShard::{self, EvmState, Exchange, Rpc},
};
use node115_rocksdb_checkpoint::{OwnedDatabase, OwnedHome};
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

fn lifetime<const EVM: bool>(root: &Path, shard: RocksDbShard) {
    let open = black_box(
        OwnedHome::<EVM>::open as fn(&OwnedHome<EVM>, RocksDbShard, Option<usize>) -> OwnedDatabase,
    );
    let path = root.join(shard.dir_name());
    let name = path.to_str().unwrap();
    let home = OwnedHome::<EVM>::new(root.to_str().unwrap().to_owned());
    let db = Arc::new(open(&home, shard, None));
    assert_eq!(db.path(), path);
    assert_eq!(db.owner().unwrap().path(), name);
    let owner = Arc::downgrade(db.owner().unwrap());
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
    assert_eq!(DB::list_cf(&Options::default(), name).unwrap(), ["default"]);
    last.put(b"fixture", b"value").unwrap();
    drop(last);
    assert!(owner.upgrade().is_none());
    let again = OwnedHome::<EVM>::new(root.to_str().unwrap().to_owned());
    let db = open(&again, shard, Some(0));
    assert_eq!(db.get(b"fixture").unwrap().unwrap(), b"value");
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
    lifetime::<false>(root, Exchange);
    lifetime::<false>(root, Rpc);
    lifetime::<true>(root, EvmState);
    for shard in [Exchange, Rpc] {
        let invalid = root.join(format!("bad{shard}"));
        let home = OwnedHome::<false>::new(invalid.to_str().unwrap().to_owned());
        rejects(|| home.open(EvmState, None), "no entry found");
        rejects(|| home.open(Exchange, None), "db_home contains db_bundle");
        assert!(!invalid.exists());
    }
    let invalid = root.join("badEvmState");
    let home = OwnedHome::<true>::new(invalid.to_str().unwrap().to_owned());
    rejects(|| home.open(Exchange, None), "no entry found");
    rejects(|| home.open(EvmState, None), "db_home contains db_bundle");
    assert!(!invalid.exists());
    println!("absent owner before group guard, no files on rejected homes");
    let file = root.join("file");
    fs::write(&file, b"unchanged").unwrap();
    let bad = OwnedHome::<true>::new(file.to_str().unwrap().to_owned());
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
    let home = OwnedHome::<true>::new(root.to_str().unwrap().to_owned());
    rejects(|| home.open(EvmState, None), "Column families not opened");
    assert_eq!(
        DB::list_cf(&Options::default(), root.join("EvmState"))
            .unwrap()
            .len(),
        2
    );
    println!("non-directory preserved, unexpected named family rejected and preserved");
}
