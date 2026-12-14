#![forbid(unsafe_code)]
#[path = "../../../src/node115-db/src/block_reader/table.rs"]
mod table;
use node115_db::db_hub::OfflineDbHub;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let mut hub = OfflineDbHub::new();
    hub.put(1, vec![], vec![]);
    let entries = std::collections::BTreeMap::new();
    let mut count = 0;
    for n in [0, 1, 2, 7, 8, 15, 16, 31, 32, 255] {
        let prefix = vec![0xc1; n];
        let reader = hub.block_table(1, prefix.clone()).unwrap();
        let parts = (0..n).map(|_| vec![0xc1]).collect::<Vec<_>>();
        let split = table::BlockTable::new(black_box(&parts).concat(), &entries);
        scan::check_prefix(&split, &prefix);
        assert!(split.block(0, Some).is_none());
        assert!(
            split
                .range_query_inclusive(0, u64::MAX, false, None, Some)
                .is_empty()
        );
        for height in [
            0,
            1,
            255,
            256,
            0x0102030405060708,
            0x8000000000000000,
            u64::MAX,
        ] {
            let bytes = split.key(black_box(height));
            assert_eq!(reader.key(black_box(height)), bytes);
            assert_eq!(&bytes[..n], prefix);
            assert_eq!(bytes.len(), n + 8);
            println!("{} {height} {:02x?}", n, &bytes[n..]);
            count += 1;
        }
    }
    assert_eq!(count, 70);
}

mod scan {
    use super::table::BlockTable;

    #[inline(never)]
    pub fn check_prefix(table: &BlockTable<'_>, expected: &[u8]) {
        assert_eq!(table.key_prefix(), expected);
    }
}
