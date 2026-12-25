//! Stand-ins for the node's base crate helpers used by node/src/evm_kvs.rs. Bodies are stand-ins unless noted.
pub mod build_mode;
pub mod lu;
pub mod shard;

pub fn drop_db(db: std::sync::Arc<rocksdb::DB>) {
    drop(db)
}
