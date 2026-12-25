//! Instances of the generic owner and hub types for the EVM state.
use db::{db_home::DbHome, db_hub::DbHub, owned_db_home::Owned};
use std::sync::Arc;

pub fn hub(home: DbHome, cache_gib: Option<usize>) -> Arc<DbHub<DbHome>> {
    DbHub::new(Owned::new(home), cache_gib)
}
