#![forbid(unsafe_code)]
#[path = "../../../src/node115-db/archive-block/tests/support/mod.rs"]
mod support;

use node115_archive_block::{EvmBlockWire, wire::ArchiveRow};
use node115_db::db_hub::{DbKind, OfflineDbHub};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn read(input: &[u8]) -> Option<ArchiveRow> {
    ArchiveRow::decode(input).ok()
}

fn main() {
    let bytes = std::hint::black_box(support::archive());
    let mut bad = bytes.clone();
    let i = bad.windows(7).position(|v| v == b"Eip1559").unwrap();
    bad[i] = b'e';
    let mut hub = OfflineDbHub::new();
    let kind = DbKind::EvmBlocks;
    for (height, input) in [(255u64, &bytes), (256, &bad), (257, &bytes)] {
        hub.put_kind(kind, &height.to_be_bytes(), input.clone());
    }
    let table = hub
        .block_table(kind.shard_id(), kind.prefix_bytes().to_vec())
        .unwrap();
    let row = table.block(255, read).unwrap();
    let EvmBlockWire::Reth115(block) = &row.block;
    assert_eq!(block.body.transactions.len(), 1);
    assert_eq!(row.receipts[0].cumulative_gas_used, 256);
    assert_eq!(row.system_txs.len(), 1);
    assert_eq!(row.read_precompile_calls.0.len(), 1);
    assert_eq!(table.block(256, read), None);
    for reverse in [false, true] {
        let rows = table.range_query_inclusive(255, 257, reverse, Some(2), read);
        assert!(rows.iter().all(|(_, value)| value == &row));
        let keys: Vec<_> = rows.into_iter().map(|(key, _)| key).collect();
        assert_eq!(keys, if reverse { [257, 255] } else { [255, 257] });
    }
    println!(
        "{}-byte typed archive point read and both scans passed, corrupt transaction at 256 skipped",
        bytes.len()
    );
}
