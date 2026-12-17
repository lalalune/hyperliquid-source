#![forbid(unsafe_code)]
use node115_db::rocks_db::RocksDbShard::{self, EvmState, Exchange, Rpc};
use std::{collections::BTreeMap, fmt, hint::black_box, sync::Arc};

use hub_ownership::{Database, ensure_dirs, open_directory};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use hub_ownership::initialize_build_mode;
use hub_ownership::{CoreHome, EvmHome, Owned};
trait Shards<const N: usize> {
    const SHARDS: [RocksDbShard; N];
}
impl Shards<2> for CoreHome {
    const SHARDS: [RocksDbShard; 2] = [Exchange, Rpc];
}
impl Shards<1> for EvmHome {
    const SHARDS: [RocksDbShard; 1] = [EvmState];
}
struct Hub<H> {
    home: H,
    dbs: BTreeMap<RocksDbShard, Arc<Database>>,
}

#[inline(never)]
fn build_hub<H: fmt::Display + Clone + Shards<N>, const N: usize>(
    input: Owned<H>,
    cache: Option<u64>,
) -> Arc<Hub<H>> {
    initialize_build_mode();
    let path = input.home.to_string();
    ensure_dirs(&path).unwrap();
    let dbs = H::SHARDS
        .into_iter()
        .map(|s| (s, Arc::new(input.open(s, cache))))
        .collect();
    Arc::new(Hub {
        home: input.home.clone(),
        dbs,
    })
}

fn exercise<H: fmt::Display + Clone + Shards<N>, const N: usize>(
    home: H,
    shards: [RocksDbShard; N],
    cache: Option<u64>,
) {
    let path = format!("{home}");
    let dirs = shards
        .into_iter()
        .map(|s| (s, open_directory(format!("{path}/{s}"))))
        .collect();
    let hub = build_hub(Owned { home, dirs }, cache);
    assert_eq!(format!("{}", hub.home), path);
    assert_eq!(hub.dbs.len(), N);
    for shard in shards {
        let db = &hub.dbs[&shard];
        assert_eq!(db.store.shard(), shard);
        assert_eq!(
            db.config.cache_budget_bytes,
            cache.map_or(shard.profile().default_cache_bytes, |v| v << 30)
        );
        assert_eq!(Arc::strong_count(&db.owner), 1);
    }
    let survivor = hub.dbs[&shards[0]].clone();
    let weak = Arc::downgrade(&survivor.owner);
    drop(hub);
    assert_eq!(weak.strong_count(), 1);
    let released = survivor.release();
    assert!(released.ptr_eq(&weak));
    assert_eq!(weak.strong_count(), 0);
    drop(open_directory(format!("{path}/{}", shards[0])));
}
fn failures(root: &str) {
    let path = format!("{root}/missing-shard");
    let owner = open_directory(format!("{path}/Exchange"));
    let weak = Arc::downgrade(&owner);
    let input = Owned {
        home: CoreHome::Custom(path.clone()),
        dirs: BTreeMap::from([(Exchange, owner)]),
    };
    let failed = std::panic::catch_unwind(|| build_hub(input, None));
    assert!(failed.is_err());
    assert!(weak.upgrade().is_none());
    drop(open_directory(format!("{path}/Exchange")));

    let file = format!("{root}/file");
    std::fs::write(&file, b"fixture").unwrap();
    assert!(!hub_ownership::is_dir(&file));
    let err = ensure_dirs(&format!("{file}/child")).unwrap_err();
    assert!(
        err.to_string()
            .starts_with(&format!("ensure_dirs {file}: "))
    );
    let nested = format!("{root}/nested/sub");
    ensure_dirs(&format!("{nested}/leaf")).unwrap();
    assert!(hub_ownership::is_dir(&nested));
    assert!(!std::path::Path::new(&format!("{nested}/leaf")).exists());
    println!("missing Rpc released Exchange during unwind, file and parent controls passed");
}

fn main() {
    let root = std::env::args().nth(1).unwrap();
    assert_eq!(std::env::var("HOME").unwrap(), root);
    println!(
        "owned={} hub={} database={}",
        size_of::<Owned<CoreHome>>(),
        size_of::<Hub<EvmHome>>(),
        size_of::<Database>()
    );
    exercise(
        black_box(CoreHome::Default),
        [Exchange, Rpc],
        black_box(None),
    );
    exercise(
        black_box(CoreHome::Custom(format!("{root}/core"))),
        [Exchange, Rpc],
        black_box(Some(1)),
    );
    exercise(
        black_box(EvmHome(format!("{root}/evm"))),
        [EvmState],
        black_box(None),
    );
    failures(&root);
    println!("default, custom and EVM lifetimes verified");
}
