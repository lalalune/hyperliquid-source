// Clean-room model of the node 115 core L1 RocksDB open (0x57c6530, 2,948 B). MIT.
// Inferred from static disassembly only; names are ours.
// Types DbHome/EvmDb/Kind come from the EVM-state packet model.
use dbt::{DbHome, EvmDb, Kind};
use rocksdb::{BlockBasedOptions, Cache, Options, DB};

#[inline(never)]
pub fn open_core(home: &DbHome, kind: Kind, cache_gb: Option<u64>) -> EvmDb {
    let dir = { let d = home.dirs[&kind].clone(); home.check_core(); d };
    let mut bbo = BlockBasedOptions::default();
    let cache = Cache::new_lru_cache(cache_gb.unwrap_or(16).saturating_mul(1024).saturating_mul(1024 * 1024) as usize);
    bbo.set_block_cache(&cache);
    bbo.set_block_size(32 * 1024);
    let mut opts = Options::default();
    opts.create_if_missing(true);
    opts.set_write_buffer_size(128 * 1024 * 1024);
    opts.set_block_based_table_factory(&bbo);
    // Target: DB::open::<P> with P a borrowed PathBuf (ptr +0x18 / len +0x20 of the Arc payload).
    let db = DB::open(&opts, &*dir).unwrap();
    EvmDb { db, dir }
}

// Second user of the same DB::open::<&PathBuf> instance, standing in for 0x5a64aa0 -> 0x5828160.
pub mod other {
    use rocksdb::{Options, DB};
    pub fn open_other(o: &Options, p: &std::path::PathBuf) -> DB { DB::open(o, p).unwrap() }
}
