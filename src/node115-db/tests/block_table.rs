use node115_db::db_hub::OfflineDbHub;

#[test]
fn point_and_range_share_big_endian_keys_and_a_namespace() {
    let mut hub = OfflineDbHub::new();
    assert!(hub.block_table(7, b"ab".to_vec()).is_none());
    // Deliberately choose a synthetic table, independent of the native prefix.
    let key = b"ab\x01\x23\x45\x67\x89\xab\xcd\xef";
    let height = 0x0123_4567_89ab_cdef;
    hub.put(7, key.to_vec(), b"block".to_vec());
    hub.put(8, key.to_vec(), b"other".to_vec());
    hub.put(
        7,
        b"ab\xff\xff\xff\xff\xff\xff\xff\xff".to_vec(),
        b"last".to_vec(),
    );
    let table = hub.block_table(7, b"ab".to_vec()).unwrap();
    assert_eq!(table.key(height), key);
    assert_eq!(table.block(height, Some), Some(&b"block"[..]));
    assert_eq!(table.block(height, |_| None::<()>), None);
    assert_eq!(
        table.block(height - 1, |_| panic!("absent key")),
        None::<()>
    );
    assert_eq!(
        table.range_query_inclusive(height, height, true, None, Some),
        [(height, &b"block"[..])]
    );
    assert_eq!(
        table.range_query_inclusive(height, u64::MAX, false, None, Some),
        [(height, &b"block"[..]), (u64::MAX, &b"last"[..])]
    );
    let other = hub.block_table(7, b"ac".to_vec()).unwrap();
    assert_eq!(other.block(height, Some), None);
}

#[test]
fn only_successful_rows_consume_the_limit_in_either_direction() {
    let mut hub = OfflineDbHub::new();
    for n in [0u64, 1, 255, 256, 257, u64::MAX] {
        let mut key = vec![0xf1];
        key.extend(n.to_be_bytes());
        hub.put(0, key, vec![(n != 1 && n != 256) as u8]);
    }
    // Both lengths sort between the requested bounds but cannot decode to u64.
    hub.put(0, vec![0xf1, 0x01], vec![2]);
    let mut long = vec![0xf1];
    long.extend([0u8; 9]);
    hub.put(0, long, vec![2]);
    hub.put(0, vec![0xf0], vec![2]);
    hub.put(0, vec![0xf2], vec![2]);
    let table = hub.block_table(0, vec![0xf1]).unwrap();
    let decode = |v: &[u8]| match v {
        [0] => None,
        [1] => Some(()),
        _ => panic!("invalid key reached decoder"),
    };
    assert_eq!(
        table.range_query_inclusive(0, u64::MAX, false, Some(3), decode),
        [(0, ()), (255, ()), (257, ())]
    );
    assert_eq!(
        table.range_query_inclusive(0, u64::MAX, true, Some(3), decode),
        [(u64::MAX, ()), (257, ()), (255, ())]
    );
    assert_eq!(
        table.range_query_inclusive(1, 256, true, None, decode),
        [(255, ())]
    );
    for (lo, hi, limit) in [(1, 0, None), (0, u64::MAX, Some(0))] {
        let rows: Vec<(u64, ())> = table.range_query_inclusive(lo, hi, false, limit, |_| panic!());
        assert!(rows.is_empty());
    }
}

#[test]
fn empty_prefix_and_equal_endpoints_preserve_zero_height() {
    let mut hub = OfflineDbHub::new();
    hub.put(0, vec![0; 8], vec![]);
    let table = hub.block_table(0, Vec::new()).unwrap();
    assert_eq!(
        table.range_query_inclusive(0, 0, false, Some(1), Some),
        [(0, &[][..])]
    );
}
