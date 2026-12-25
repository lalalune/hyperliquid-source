// MIT. Reuse the archive row model and preserve the blocking closure.
// The actual range scan remains out of line. This driver never executes.
#![allow(dead_code)]
mod evm;
mod row;
pub mod arch {
    pub use crate::row::BlockAndReceipts as Row;
    use std::sync::{Arc, Mutex};
    #[derive(Clone)]
    pub struct BlockReader {
        pub prefix: Vec<u8>,
        pub db: Arc<Mutex<Vec<u8>>>,
        pub kind: u8,
    }

    fn empty(_: &BlockReader, _: u64, _: u64) -> Vec<Row> {
        Vec::new()
    }

    impl BlockReader {
        #[inline(never)]
        pub fn range_query_inclusive(&self, start: u64, end: u64) -> Vec<Row> {
            std::hint::black_box(empty as fn(&Self, _, _) -> _)(self, start, end)
        }
    }
}

#[inline(never)]
pub fn spawn(reader: arch::BlockReader, start: u64, end: u64) -> tokio::task::JoinHandle<Vec<arch::Row>> {
    tokio::task::spawn_blocking(move || reader.range_query_inclusive(start, end))
}
