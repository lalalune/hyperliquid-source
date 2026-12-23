#![forbid(unsafe_code)]
#[path = "../../../src/node115-db/archive-block/index.rs"]
mod index;
mod projection;
use index::{ArchiveIndex, EvmTxLookup};
use node115_db::{db_hub::DbKind, rocks_db::RocksDbShard};
use node115_rocksdb_checkpoint::OwnedHome;
use std::{hint::black_box, sync::Arc};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let home = std::env::args().nth(1).unwrap();
    let hub = OwnedHome::<false>::new(home.clone()).into_hub(Some(0));
    let db = &hub.dbs[&RocksDbShard::Rpc];
    let weak = Arc::downgrade(db);
    let reader = black_box(projection::project(&hub));
    assert_eq!(
        reader.kinds(),
        [DbKind::EvmTxs, DbKind::EvmBlockNumbers, DbKind::EvmBlocks]
    );
    let h = std::array::from_fn::<_, 32, _>(|i| i as u8);
    let mut reverse = h;
    reverse.reverse();
    let tx = [b"Et".as_slice(), &h].concat();
    let en = [b"En".as_slice(), &h].concat();
    let expected = |block_number, index| {
        Some(EvmTxLookup {
            block_number,
            index,
        })
    };
    hub.dbs[&RocksDbShard::Exchange]
        .put(&tx, [0x92, 1, 2])
        .unwrap();
    hub.dbs[&RocksDbShard::Exchange].put(&en, [1]).unwrap();
    db.put(&tx[..33], [0x92, 1, 2]).unwrap();
    db.put([en.clone(), vec![0]].concat(), [1]).unwrap();
    assert_eq!(reader.transaction(&h), None);
    assert_eq!(reader.block_number(&h), None);
    for (value, out) in [
        (b"\x92\x01\x02".as_slice(), expected(1, 2)),
        (b"\x92\xcd\x01\x00\x7f\xc1", expected(256, 127)),
        (b"\x82\xa5index\x09\xabblockNumber\x08", expected(8, 9)),
        (
            b"\x83\xa1x\x91\x01\xabblockNumber\x07\xa5index\x02",
            expected(7, 2),
        ),
        (b"\x83\xa5index\x07\xabblockNumber\x02\xa5index\x03", None),
        (
            b"\x83\xabblockNumber\x07\xabblockNumber\x02\xa5index\x03",
            None,
        ),
        (b"\x81\xa5index\x01", None),
        (b"\x81\xabblockNumber\x01", None),
        (b"\x82\xacblock_number\x09\xa5index\x01", None),
        (b"\x92\xff\x01", None),
        (b"\x92\x01\xff", None),
        (b"\x92\x01\xcf\x00", None),
        (b"\x91\x01", None),
        (b"\x93\x01\x02\x03", None),
        (b"", None),
        (b"\xc1", None),
    ] {
        db.put(&tx, value).unwrap();
        assert_eq!(reader.transaction(&h), out, "{value:x?}");
    }
    for (value, out) in [
        (b"\x00".as_slice(), Some(0)),
        (b"\xcd\x01\x00\xc1", Some(256)),
        (b"\xd2\x00\x01\x00\x00", Some(65536)),
        (b"\xff", None),
        (b"\x92\x01\x02", None),
        (b"\xcf\x01", None),
        (b"\xc0", None),
        (b"", None),
        (b"\xc1", None),
    ] {
        db.put(&en, value).unwrap();
        assert_eq!(reader.block_number(&h), out, "{value:x?}");
    }
    let max = [0xcf, 255, 255, 255, 255, 255, 255, 255, 255];
    db.put(&en, max).unwrap();
    db.put(&tx, [&[0x92, 0][..], &max].concat()).unwrap();
    db.flush().unwrap();
    drop(hub);
    assert_eq!(weak.strong_count(), 3);
    assert_eq!(reader.block_number(&reverse), None);
    assert_eq!(reader.transaction(&reverse), None);
    assert_eq!(reader.block_number(&h), Some(u64::MAX));
    assert_eq!(reader.transaction(&h), expected(0, u64::MAX));
    drop(reader);
    assert_eq!(weak.strong_count(), 0);
    let reopened = OwnedHome::<false>::new(home).into_hub(Some(0));
    let again = ArchiveIndex::new(&reopened).unwrap();
    assert_eq!(again.block_number(&h), Some(u64::MAX));
    assert_eq!(again.transaction(&h), expected(0, u64::MAX));
    println!(
        "Et/En binary digests, shard, length, maps, positions, malformed values, retained handles and reopen passed"
    );
}
