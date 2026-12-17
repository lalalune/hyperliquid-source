#![forbid(unsafe_code)]
#[path = "../../../src/node115-db/archive-block/tests/support/admission.rs"]
mod fixture;
use node115_archive_block::{
    EvmBlockWire,
    checked::CheckedArchiveRow,
    reader::{BlockReader, InvalidBlockHeight, Scan},
};
use node115_db::{db_hub::DbKind, rocks_db::RocksDbShard};
use node115_rocksdb_checkpoint::OwnedHome;
use std::{hint::black_box, sync::Arc};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn number(row: CheckedArchiveRow) -> u64 {
    let EvmBlockWire::Reth115(block) = row.block;
    block.header().number
}

fn main() {
    let home = std::env::args().nth(1).unwrap();
    let hub = OwnedHome::<false>::new(home.clone()).into_hub(Some(0));
    let db = &hub.dbs[&RocksDbShard::Rpc];
    let reader = BlockReader::new(&hub).unwrap();
    let kind = reader.kind();
    assert_eq!(kind, DbKind::EvmBlocks);
    assert_eq!(kind.prefix_bytes(), b"Eb");
    let key = |h: u64| kind.prefixed_key(&h.to_be_bytes());
    let weak = Arc::downgrade(db);
    let mut corrupt = fixture::empty_archive(1);
    corrupt[14] ^= 1;
    for (h, n) in [(0, 0), (255, 1), (258, 2), (u64::MAX, 3)] {
        db.put(key(h), fixture::empty_archive(n)).unwrap();
    }
    db.put(key(256), corrupt).unwrap();
    db.put(key(257), [0xc1]).unwrap();
    db.put([key(255), vec![1]].concat(), fixture::empty_archive(4))
        .unwrap();
    db.put(kind.prefixed_key(&[0; 7]), fixture::empty_archive(5))
        .unwrap();
    db.put(
        DbKind::EvmBlockNumbers.prefixed_key(&260u64.to_be_bytes()),
        fixture::empty_archive(6),
    )
    .unwrap();
    hub.dbs[&RocksDbShard::Exchange]
        .put(key(260), fixture::empty_archive(7))
        .unwrap();
    db.flush().unwrap();
    drop(hub);
    assert_eq!(weak.strong_count(), 1);
    let r = black_box(reader.clone());
    drop(reader);
    assert_eq!(number(r.block(black_box(255)).unwrap()), 1);
    for h in [256, 257, 259, 260] {
        assert_eq!(r.block(black_box(h)).unwrap_err(), InvalidBlockHeight(h));
    }
    let ids = |rows: Vec<_>| rows.into_iter().map(number).collect::<Vec<_>>();
    assert_eq!(ids(r.range_query_inclusive(255, 258)), [1, 2]);
    assert_eq!(ids(r.range_query_inclusive(258, 258)), [2]);
    assert!(r.range_query_inclusive(258, 255).is_empty());
    for reverse in [false, true] {
        for limit in [
            None,
            Some(0),
            Some(1),
            Some(2),
            Some(3),
            Some(4),
            Some(usize::MAX),
        ] {
            let mut all = vec![0, 1, 2, 3];
            if reverse {
                all.reverse();
            }
            all.truncate(limit.unwrap_or(4));
            assert_eq!(
                ids(r.scan(black_box(Scan {
                    start: 0,
                    end: u64::MAX,
                    reverse,
                    limit
                }))),
                all
            );
        }
    }
    drop(r);
    assert_eq!(weak.strong_count(), 0);
    let again = OwnedHome::<false>::new(home).into_hub(Some(0));
    let reopened = BlockReader::new(&again).unwrap();
    assert_eq!(
        ids(reopened.range_query_inclusive(0, u64::MAX)),
        [0, 1, 2, 3]
    );
    println!(
        "Eb/Rpc point, absent, bad seal, malformed row/key, namespace, shard, inclusive bounds, 14 scans, retained handle and reopen passed"
    );
}
