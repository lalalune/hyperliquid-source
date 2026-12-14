#![forbid(unsafe_code)]
use node115_db::{block_reader::BlockTable, rocks_db::RocksDbShard};
use node115_rocksdb_checkpoint::OwnedHome;
use rocksdb::DB;
use std::{collections::BTreeMap, path::PathBuf};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn point<T>(
    db: &DB,
    table: &BlockTable<'_>,
    height: u64,
    decode: impl FnOnce(&[u8]) -> Option<T>,
) -> Option<T> {
    let pin = db.get_pinned(table.key(height)).ok()??;
    decode(&pin)
}

#[inline(never)]
fn scan<T>(
    db: &DB,
    table: &BlockTable<'_>,
    start: u64,
    end: u64,
    reverse: bool,
    limit: Option<usize>,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Vec<(u64, T)> {
    let mut result = Vec::new();
    if start > end || limit == Some(0) {
        return result;
    }
    let low = table.key(start);
    let high = table.key(end);
    let prefix = table.key_prefix();
    let mut rows = db.raw_iterator();
    let far = if reverse {
        rows.seek_for_prev(high);
        low
    } else {
        rows.seek(low);
        high
    };
    while rows.valid() {
        let Some(key) = rows.key() else {
            break;
        };
        let Some(suffix) = key.strip_prefix(prefix.as_slice()) else {
            break;
        };
        if (reverse && key < far.as_slice()) || (!reverse && key > far.as_slice()) {
            break;
        }
        let Some(value) = rows.value() else {
            break;
        };
        if let Ok(bytes) = <[u8; 8]>::try_from(suffix) {
            if let Some(row) = decode(value) {
                result.push((u64::from_be_bytes(bytes), row));
                if Some(result.len()) == limit {
                    break;
                }
            }
        }
        if reverse { rows.prev() } else { rows.next() }
    }
    result
}

fn decode(v: &[u8]) -> Option<u8> {
    if let [b] = v { Some(*b) } else { None }
}

fn main() {
    let root = PathBuf::from(std::env::args_os().nth(1).unwrap());
    std::fs::create_dir(&root).unwrap();
    let home = OwnedHome::<false>::new(root.to_str().unwrap().to_owned());
    let db = home.open(RocksDbShard::Rpc, None);
    let mut entries = BTreeMap::new();
    let prefix = b"\0\xff";
    let key = |height: u64| [&prefix[..], &height.to_be_bytes()].concat();
    for (i, height) in [0, 1, 2, 255, 256, 257, 1 << 63, u64::MAX]
        .into_iter()
        .enumerate()
    {
        entries.insert(
            key(height),
            if height == 255 {
                vec![1, 2]
            } else {
                vec![i as u8]
            },
        );
    }
    entries.insert([&key(2)[..], b"x"].concat(), vec![44]);
    entries.insert(key(256)[..9].to_vec(), vec![55]);
    entries.insert(b"\0\xfe".to_vec(), vec![66]);
    entries.insert(b"\x01".to_vec(), vec![77]);
    for (k, v) in &entries {
        db.put(k, v).unwrap();
    }
    let table = BlockTable::new(prefix.to_vec(), &entries);
    let heights = [
        0,
        1,
        2,
        3,
        254,
        255,
        256,
        257,
        258,
        1 << 63,
        u64::MAX - 1,
        u64::MAX,
    ];
    let mut count = 0;
    for start in heights {
        assert_eq!(
            point(&db, &table, start, decode),
            table.block(start, decode)
        );
        for end in heights {
            for reverse in [false, true] {
                for limit in [None, Some(0), Some(1), Some(2), Some(4), Some(usize::MAX)] {
                    assert_eq!(
                        scan(&db, &table, start, end, reverse, limit, decode),
                        table.range_query_inclusive(start, end, reverse, limit, decode)
                    );
                    count += 1;
                }
            }
        }
    }
    assert_eq!(
        scan(&db, &table, 2, 256, false, None, decode),
        [(2, 2), (256, 4)]
    );
    assert_eq!(scan(&db, &table, 2, 256, true, Some(1), decode), [(256, 4)]);
    assert_eq!(point(&db, &table, 255, decode), None);
    assert_eq!(point(&db, &table, 3, decode), None);
    assert_eq!(point(&db, &table, u64::MAX, decode), Some(7));
    let pin = db.get_pinned(key(2)).unwrap().unwrap();
    db.put(key(2), [99]).unwrap();
    assert_eq!(pin.as_ref(), &[2]);
    assert_eq!(point(&db, &table, 2, decode), Some(99));
    drop(pin);
    println!(
        "{} native points and {count} scans agreed with the ordered fixture",
        heights.len()
    );
    println!(
        "malformed suffixes and values, inclusive endpoints, pin lifetime and overwrite passed"
    );
}
