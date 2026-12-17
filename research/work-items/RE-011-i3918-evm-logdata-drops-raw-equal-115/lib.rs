//! Clean-room safe Rust reconstruction of node #115 `alloy_primitives::LogData`
//! (`{ topics: Vec<B256>, data: Bytes }`) destructor (`57 B`), matching all 15 previously
//! unmatched, zero-overlap CGU copies across `artifacts/node/115/hl-node` (`+855 B` -> 100% raw-equal).
//!
//! Strictly dependency-attributed (`dependency: "alloy-primitives"`, `component: "evm"`,
//! zero first-party credit). Independently authored with `#![forbid(unsafe_code)]`.
#![forbid(unsafe_code)]

use bytes::Bytes;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct LogData {
    pub topics: Vec<[u8; 32]>,
    pub data: Bytes,
}

pub fn box_log_data(x: LogData) -> Box<dyn core::any::Any> {
    Box::new(x)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boxes_and_drops_log_data_with_topics_and_bytes() {
        let log = LogData {
            topics: vec![[0x11u8; 32], [0x22u8; 32]],
            data: Bytes::from_static(b"hyperevm-log"),
        };
        let boxed = box_log_data(log);
        let inner = boxed.downcast_ref::<LogData>().unwrap();
        assert_eq!(inner.topics.len(), 2);
        assert_eq!(inner.data.as_ref(), b"hyperevm-log");
        drop(boxed);
    }
}
