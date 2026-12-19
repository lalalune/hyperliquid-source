//! Runs src/node115-db/archive-block BlockReader::scan over the store and queries of verify.py
//! on a real RocksDB in a temporary home and prints one line per query (rust-scan.tsv).
#![forbid(unsafe_code)]
#[path = "../../../src/node115-db/archive-block/tests/support/admission.rs"]
mod fixture;
use node115_archive_block::{
    EvmBlockWire,
    checked::CheckedArchiveRow,
    reader::{BlockReader, Scan},
};
use node115_db::{db_hub::DbKind, rocks_db::RocksDbShard};
use node115_rocksdb_checkpoint::OwnedHome;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const U64: u64 = u64::MAX;

fn number(row: CheckedArchiveRow) -> u64 {
    let EvmBlockWire::Reth115(block) = row.block;
    block.header().number
}

fn be(h: u64) -> Vec<u8> {
    h.to_be_bytes().to_vec()
}

fn main() {
    let home = std::env::args().nth(1).expect("home directory");
    let hub = OwnedHome::<false>::new(home).into_hub(Some(0));
    let db = &hub.dbs[&RocksDbShard::Rpc];
    let reader = BlockReader::new(&hub).unwrap();
    assert_eq!(reader.kind(), DbKind::EvmBlocks);
    let p = DbKind::EvmBlocks.prefix_bytes().to_vec();
    assert_eq!(p, b"Eb");
    let k = |tail: Vec<u8>| [p.clone(), tail].concat();
    // (key, Some(block number) for a decodable archive, None for an undecodable value)
    let store: Vec<(Vec<u8>, Option<u8>)> = vec![
        ([b"Ea".to_vec(), be(5)].concat(), Some(90)),
        (p.clone(), Some(91)),
        (k(be(0)), Some(10)),
        (k(be(1)), None),
        (k(be(2)), Some(12)),
        (k([vec![0; 6], vec![3]].concat()), Some(13)),
        (k(be(3)), Some(23)),
        (k(be(4)), Some(14)),
        (k([be(4), vec![1]].concat()), Some(15)),
        (k(be(5)), None),
        (k(be(6)), Some(16)),
        (k(be(7)), None),
        (k(be(8)), None),
        (k(be(9)), None),
        (k(be(10)), Some(20)),
        (k(be(0x100)), Some(17)),
        (k(be(U64 - 1)), Some(18)),
        (k(be(U64)), Some(19)),
        ([b"Ec".to_vec(), be(0)].concat(), Some(92)),
    ];
    for (key, value) in &store {
        let bytes = match value {
            Some(n) => fixture::empty_archive(*n),
            None => vec![0xc1],
        };
        db.put(key, bytes).unwrap();
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        match value {
            Some(n) => println!("# store {hex} ok {n}"),
            None => println!("# store {hex} err"),
        }
    }
    db.flush().unwrap();
    let bounds = [0, 1, 3, 4, 5, 9, 10, 0xff, 0x100, U64 - 1, U64];
    let limits = [None, Some(0), Some(1), Some(2), Some(3), Some(5)];
    for start in bounds {
        for end in bounds {
            for reverse in [false, true] {
                for limit in limits {
                    let rows = reader.scan(black_box(Scan {
                        start,
                        end,
                        reverse,
                        limit,
                    }));
                    let ids: Vec<String> =
                        rows.into_iter().map(|r| number(r).to_string()).collect();
                    let limit = limit.map_or("-".to_string(), |l| l.to_string());
                    let rows = if ids.is_empty() {
                        "-".to_string()
                    } else {
                        ids.join(",")
                    };
                    println!("{start:x}\t{end:x}\t{}\t{limit}\t{rows}", reverse as u8);
                }
            }
        }
    }
}
