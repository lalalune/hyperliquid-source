//! Instances of the generic owner and hub types for the core shards.
use db::{db_hub::{CoreHome, DbHub}, owned_db_home::Owned};
use std::sync::Arc;

pub fn hub(home: CoreHome, cache_gib: Option<usize>) -> Arc<DbHub<CoreHome>> {
    DbHub::new(Owned::new(home), cache_gib)
}
