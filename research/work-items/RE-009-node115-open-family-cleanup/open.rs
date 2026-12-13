#![forbid(unsafe_code)]
use rocksdb::{DB, Options};
use std::error::Error;
#[inline(never)]
pub fn open(opts: &Options, root: &str) -> Result<DB, rocksdb::Error> {
    DB::open(opts, root)
}
#[inline(never)]
pub fn reopen(opts: &Options, root: &str) -> Result<DB, Box<dyn Error>> {
    std::fs::metadata(root).map_err(errors::report)?;
    DB::open(opts, root).map_err(Into::into)
}
mod errors {
    use super::*;
    #[inline(never)]
    pub fn report(e: std::io::Error) -> Box<dyn Error> {
        Box::new(e)
    }
}
pub mod index {
    pub fn by_name(paths: Vec<String>) -> std::collections::BTreeMap<String, usize> {
        paths
            .into_iter()
            .enumerate()
            .map(|(i, name)| (name, i))
            .collect()
    }
}
pub mod inventory {
    use super::*;
    pub fn names(db: &DB) -> Vec<String> {
        DB::list_cf(&Options::default(), db.path()).unwrap()
    }
}
