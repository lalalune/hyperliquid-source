//! Independent reconstruction of the node #115 EVM table loader at 0x38c2690.
//! `EvmTables::load` is the compared body. Every other function is a stand-in
//! for a separate target function and only models its signature and layout.
use node_db::{force_config, opaque, read_hashes, Hub, LtHash};
use std::hint::black_box as keep;
use std::sync::Arc;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

pub struct Route<const KIND: u8>([u64; 31]);

/// One column family with its running hash: 0x908 bytes, hash at +0xf8.
#[repr(C)]
pub struct Table<const KIND: u8> {
    route: Route<KIND>,
    hash: LtHash,
}

impl<const KIND: u8> Drop for Route<KIND> {
    #[inline(never)]
    fn drop(&mut self) {
        opaque((KIND, &mut self.0))
    }
}

/// 0x1b20 bytes, database handle at +0x1b18.
#[repr(C)]
pub struct EvmTables {
    accounts: Table<26>,
    contracts: Table<27>,
    storage: Table<28>,
    db: Arc<Hub>,
}

pub struct Checkpoint {
    pub dir: String,
}

#[inline(never)]
fn open<const KIND: u8>(kind: u8, hub: &Hub) -> Route<KIND> {
    opaque((KIND, kind, hub))
}

#[inline(never)]
fn load_table<const KIND: u8>(route: Route<KIND>, cached: Option<LtHash>) -> Table<KIND> {
    opaque((KIND, route, cached))
}

#[inline]
fn hashes_path(dir: &str) -> String {
    format!("{dir}/lt_hashes.json")
}

impl EvmTables {
    #[inline(never)]
    fn write_hashes(&self, dir: &str) {
        opaque((self, dir))
    }

    /// Reads the cached hashes beside the checkpoint and loads each table. A
    /// table without a cached hash gets `None`, which makes `load_table` rebuild it.
    #[inline(never)]
    pub fn load(db: Arc<Hub>, checkpoint: &Checkpoint) -> Self {
        let path = hashes_path(&checkpoint.dir);
        let (accounts, contracts, storage) = match read_hashes(&path) {
            Ok(hashes) => {
                force_config();
                (
                    Some(hashes.accounts),
                    Some(hashes.contracts),
                    Some(hashes.storage),
                )
            }
            Err(_error) => (None, None, None),
        };
        let tables = Self {
            accounts: load_table(open::<26>(26, &db), accounts),
            contracts: load_table(open::<27>(27, &db), contracts),
            storage: load_table(open::<28>(28, &db), storage),
            db,
        };
        tables.write_hashes(&checkpoint.dir);
        tables
    }
}

fn main() {
    // Other callers keep every stub parameter live.
    let hub = Hub(Vec::new());
    let _ = (
        open::<26>(keep(0), &hub),
        open::<27>(keep(0), &hub),
        open::<28>(keep(0), &hub),
    );
    keep(EvmTables::load as fn(Arc<Hub>, &Checkpoint) -> EvmTables);
}
