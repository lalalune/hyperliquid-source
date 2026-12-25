#![forbid(unsafe_code)]
use crate::owned_db_home::OwnedDatabase;
use node115_db::{
    owned_db_home::OwnedDbDir,
    rocks_db::{EVM_BLOCK_SIZE, WRITE_BUFFER_BYTES},
};
use rocksdb::{BlockBasedOptions, DB, Options};
use std::sync::Arc;














































#[inline(always)]
pub(crate) fn open_owned(owner: Arc<OwnedDbDir>, gib: Option<usize>) -> OwnedDatabase {
    let mut blocks = BlockBasedOptions::default(); let cache = evm_cache::cache(gib); blocks.set_block_cache(&cache); blocks.set_block_size(EVM_BLOCK_SIZE as usize); let mut options = Options::default(); options.create_if_missing(true); options.set_write_buffer_size(WRITE_BUFFER_BYTES as usize); options.set_block_based_table_factory(&blocks);
      let db = DB::open(&options, owner.path()).unwrap();
    OwnedDatabase { db, owner: Some(owner) }
}

#[inline(never)]
pub fn reopen(root: &str) -> Result<DB, Box<dyn std::error::Error>> {
    std::fs::metadata(root).map_err(errors::report)?;
    DB::open(&Options::default(), root).map_err(Into::into)
}

mod errors {
    #[inline(never)]
    pub fn report(e: std::io::Error) -> Box<dyn std::error::Error> {
        Box::new(e)
    }
}
