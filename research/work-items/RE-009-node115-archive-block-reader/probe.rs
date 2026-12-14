#![forbid(unsafe_code)]
use node115_archive_block::{EvmArchiveBlock, EvmBlockWire};
use node115_db::db_hub::{DbKind, OfflineDbHub};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// The small integers distinguish positions and nested decode failures.
// No scalar in this test stands for an actual Ethereum block or receipt.
type Row = EvmArchiveBlock<u64, u8, u8, Vec<u8>, [u8; 20]>;

#[inline(never)]
fn read(input: &[u8]) -> Option<Row> {
    Row::decode(input).ok()
}

fn main() {
    let bytes = std::hint::black_box(b"\x95\x81\xa7Reth115\x01\x91\x02\x91\x03\x91\x04\xc0");
    let row = read(bytes).unwrap();
    assert_eq!(row.block, EvmBlockWire::Reth115(1));
    assert_eq!(row.receipts, [2]);
    assert_eq!(row.system_txs, [3]);
    assert_eq!(row.read_precompile_calls, [4]);
    assert_eq!(row.highest_precompile_address, None);
    let mut hub = OfflineDbHub::new();
    let kind = DbKind::EvmBlocks;
    let mapped = b"\x82\xa8receipts\x90\xa5block\x81\xa7Reth115\x05";
    let bad = b"\x94\x81\xa7Reth115\x01\x90\x90\x90";
    for (height, input) in [
        (255u64, bytes.as_slice()),
        (256, bad.as_slice()),
        (257, mapped.as_slice()),
    ] {
        hub.put_kind(kind, &height.to_be_bytes(), input.to_vec());
    }
    let table = hub
        .block_table(kind.shard_id(), kind.prefix_bytes().to_vec())
        .unwrap();
    assert_eq!(table.block(255, read), Some(row));
    assert_eq!(table.block(256, read), None);
    assert_eq!(table.block(258, read), None);
    assert_eq!(
        table.block(257, read).unwrap().block,
        EvmBlockWire::Reth115(5)
    );
    for reverse in [false, true] {
        let rows = table.range_query_inclusive(255, 257, reverse, Some(2), read);
        let keys: Vec<_> = rows.into_iter().map(|(height, _)| height).collect();
        assert_eq!(keys, if reverse { [257, 255] } else { [255, 257] });
    }
    println!(
        "archive envelope point and both inclusive scans skipped a short row between 255 and 257"
    );
}
