use base_crate::*;
use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::{Arc, LazyLock};

static LAZY_FLAG: LazyLock<[u64; 3]> = LazyLock::new(|| {
    if black_box(false) {
        panic!("lazy");
    }
    black_box([0u64; 3])
});

include!("../../kind.rs");

pub struct DbHub {
    pub pad: [u64; 3],
    pub dbs: BTreeMap<RocksDbShard, Arc<RocksDb>>,
}

pub struct Table {
    pub prefix: Vec<u8>,
    pub db: Arc<RocksDb>,
    pub kind: DbKind,
}

pub struct DbTable<V> {
    pub cache: Option<BTreeMap<u64, V>>,
    pub table: Table,
    pub writer: Option<DhsWriter>,
}

impl<V> DbTable<V> {
    #[inline(never)]
    pub(crate) fn new(kind: DbKind, hub: &DbHub) -> Self {
        let shard = kind.shard();
        let _ = *LAZY_FLAG;
        let cache = match shard { RocksDbShard::EvmState => None, _ => if kind as u8 <= 20 { Some(BTreeMap::new()) } else { None } };
        let table = Table { prefix: kind.prefix().to_vec(), db: hub.dbs[&shard].clone(), kind };
        let aws = STATIC_CONFIG.aws_name;
        let skip = match aws {
            10 | 19 | 20 | 21 | 22 | 23 | 24 | 25 | 26 | 32 => true,
            _ => false,
        };
        let writer = if skip || kind < DbKind::EvmTxs || kind > DbKind::EvmBlocks {
            None
        } else {
            let name = format!("dhs/{kind:?}");
            Some(dhs_writer_new(home_relative(&name)))
        };
        DbTable { cache, table, writer }
    }
}

pub mod ma {
    use super::*;
    #[inline(never)]
    pub fn mk_a(kind: DbKind, hub: &DbHub) -> DbTable<u64> { DbTable::new(kind, hub) }
    #[inline(never)]
    pub fn mk_b(kind: DbKind, hub: &DbHub) -> DbTable<String> { DbTable::new(kind, hub) }
}
pub mod mb {
    use super::*;
    #[inline(never)]
    pub fn mk_a2(kind: DbKind, hub: &DbHub) -> DbTable<u64> { DbTable::new(kind, hub) }
    #[inline(never)]
    pub fn mk_b2(kind: DbKind, hub: &DbHub) -> DbTable<String> { DbTable::new(kind, hub) }
}
