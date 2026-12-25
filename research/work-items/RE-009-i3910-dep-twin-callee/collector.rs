//! Independent EVM shard collector model for node #115.
use node115_db::owned_db_home::OwnedDbDir;
use node115_db::rocks_db::RocksDbShard;
use std::sync::Arc;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Row = (RocksDbShard, Arc<OwnedDbDir>);

#[inline(always)]
fn row(root: &String, shard: RocksDbShard) -> Row {
    (shard, OwnedDbDir::new(format!("{}/{shard}", *root)))
}

/// The None niche of the three-way shard enum is 3. The observed caller
/// supplies Some(EvmState). Allocate before rendering the path.
#[no_mangle]
pub fn directory_rows(root: &String, shard: Option<RocksDbShard>) -> Vec<Row> {
    let mut result = match shard {
        None => Vec::new(),
        Some(_) => Vec::with_capacity(1),
    };
    result.extend(shard.into_iter().map(|tag| row(root, tag)));
    result
}

/// Same mapping using the standard collector at the other EVM hub.
#[no_mangle]
pub fn from_iter(root: &String, shard: Option<RocksDbShard>) -> Vec<Row> {
    shard.into_iter().map(|tag| row(root, tag)).collect()
}

/// Equal-length counterexample on the one-codegen-unit control build.
#[cfg(counterexample)]
#[no_mangle]
pub fn via_chain(root: &String, shard: Option<RocksDbShard>) -> Vec<Row> {
    std::iter::empty().chain(shard).map(|tag| row(root, tag)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::catch_unwind;
    use RocksDbShard::*;

    #[test]
    fn empty_iterator_skips_acquisition() {
        let root = String::from("contains-checkpoint");
        let empty = directory_rows(&root, None);
        assert!(empty.is_empty());
        assert_eq!(empty.capacity(), 0);
        assert!(catch_unwind(|| directory_rows(&root, Some(EvmState))).is_err());
    }

    #[test]
    fn one_owner_survives_until_the_last_handle() {
        for (tag, suffix) in [(Exchange, "Exchange"), (Rpc, "Rpc"), (EvmState, "EvmState")] {
            let root = String::from("evm-collector/β/");
            let rows = directory_rows(&root, Some(tag));
            assert_eq!((rows.len(), rows.capacity()), (1, 1));
            assert_eq!(rows[0].0, tag);
            assert_eq!(rows[0].1.path(), format!("evm-collector/β//{suffix}"));
            let saved = Arc::clone(&rows[0].1);
            drop(rows);
            assert!(catch_unwind(|| from_iter(&root, Some(tag))).is_err());
            drop(saved);
            assert_eq!(from_iter(&root, Some(tag))[0].0, tag);
        }
    }
}
