#![forbid(unsafe_code)]
use std::fmt;
use std::hint::black_box;
use std::num::NonZeroUsize;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RocksDbShard {
    Exchange,
    Rpc,
    EvmState,
}

impl fmt::Display for RocksDbShard {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exchange => f.pad("Exchange"),
            Self::Rpc => f.pad("Rpc"),
            Self::EvmState => f.pad("EvmState"),
        }
    }
}

// Separate opaque call boundaries. Only caller code generation is measured.
#[inline(never)]
pub fn dir_exists(path: &str) -> bool {
    black_box(path);
    if black_box(false) {
        panic!("exists");
    }
    black_box(false)
}

#[inline(never)]
#[track_caller]
pub fn write_marker_file(path: &str) -> anyhow::Result<()> {
    black_box((path, std::panic::Location::caller()));
    if black_box(false) {
        return Err(anyhow::anyhow!("wmf"));
    }
    if black_box(false) {
        panic!("wmf");
    }
    Ok(())
}

#[inline(never)]
pub extern "C" fn rocksdb_checkpoint_destroy(ptr: NonZeroUsize) {
    black_box(ptr);
}

#[inline(always)]
pub fn publish_marker(path: &str) -> anyhow::Result<()> {
    write_marker_file(path)
}
