"""Typed profile and home bindings for the shared RocksDB owner."""
from pathlib import Path
import sys
repo, out = map(Path, sys.argv[1:3])
opt = set(sys.argv[3:])
if 'graph' not in opt:
    sys.exit()
probe = out / 'probe.rs'
source = probe.read_text(encoding="utf-8")
defs = """
use node115_db::owned_db_home::{OpenProfile, OwnedDbOpenConfig};
use node115_db::rocks_db::EVM_BLOCK_SIZE;
type Core = storage_guards::CoreHome;
type Evm = hub_ownership::EvmHome;

pub trait Profile: std::fmt::Display {
    const MODE: OpenProfile;
    const BLOCK: usize;
    const MEMBERS: &'static [RocksDbShard];
    fn cache(gib: Option<usize>) -> rocksdb::Cache;
    fn budget(gib: Option<usize>) -> usize;
    fn config(gib: Option<usize>) -> OwnedDbOpenConfig {
        OwnedDbOpenConfig::for_profile(Self::MODE, gib.is_some() as u8, gib.unwrap_or(0) as u64)
    }
    fn create(opts: &Options, path: &str) -> Result<DB, rocksdb::Error> {
        DB::open(opts, path)
    }
}

impl Profile for Core {
    const MODE: OpenProfile = OpenProfile::Slow;
    const BLOCK: usize = CORE_BLOCK_SIZE as usize;
    const MEMBERS: &'static [RocksDbShard] = &[RocksDbShard::Exchange, RocksDbShard::Rpc];
    #[inline(always)]
    fn cache(gib: Option<usize>) -> rocksdb::Cache { core_cache::cache(gib) }
    fn budget(gib: Option<usize>) -> usize { core_cache::capacity(gib) }
}
impl Profile for Evm {
    const MODE: OpenProfile = OpenProfile::Live;
    const BLOCK: usize = EVM_BLOCK_SIZE as usize;
    const MEMBERS: &'static [RocksDbShard] = &[RocksDbShard::EvmState];
    #[inline(always)]
    fn cache(gib: Option<usize>) -> rocksdb::Cache { evm_cache::cache(gib) }
    fn budget(gib: Option<usize>) -> usize { evm_cache::capacity(gib) }
}
pub fn verify_profile<H: Profile>(gib: Option<usize>) {
    let cfg = H::config(gib);
    assert_eq!(cfg.block_size as usize, H::BLOCK);
    assert_eq!(cfg.cache_budget_bytes as usize, H::budget(gib));
}
"""
if 'path' in opt:
    defs = defs.replace('fn budget(gib: Option<usize>) -> usize { evm_cache', '''
    #[inline(always)]
    fn create(opts: &Options, path: &str) -> Result<DB, rocksdb::Error> {
        DB::open(opts, std::path::Path::new(path))
    }
    fn budget(gib: Option<usize>) -> usize { evm_cache''')
source = source.replace('pub struct OwnedHome {',defs + '\npub struct OwnedHome<H=Core> {')
source = source.replace('impl OwnedHome {', 'impl<H: Profile> OwnedHome<H> {')
source = source.replace('home: storage_guards::CoreHome','home: H')
source = source.replace('for s in [RocksDbShard::Exchange, RocksDbShard::Rpc]', 'for &s in H::MEMBERS')
source = source.replace('OwnedHome::','OwnedHome::<Core>::')
source = source.replace('fn main() {','''fn main() {
    black_box(verify_profile::<Core> as *const ());
    black_box(verify_profile::<Evm> as *const ());
    black_box(OwnedHome::<Evm>::new as *const ());
    black_box(OwnedHome::<Evm>::open as *const ());
''')
probe.write_text(source, encoding="utf-8")
for path in (out/'db/src').glob('*.rs'):
    body=path.read_text(encoding="utf-8").replace('impl OwnedHome {', 'impl<H: Profile> OwnedHome<H> {')
    body=body.replace('for shard in [RocksDbShard::Exchange, RocksDbShard::Rpc]', 'for &shard in H::MEMBERS')
    body=body.replace('core_cache::cache(gib)', 'H::cache(gib)').replace('CORE_BLOCK_SIZE as usize','H::BLOCK')
    body=body.replace('DB::open(&options, dir.path())','H::create(&options,dir.path())')
    path.write_text(body, encoding="utf-8")
