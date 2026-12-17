use node115_db::db_hub::storage_scan::storage_rebuild_rows;

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn replays_rows_from_a_reopened_two_flush_database() {
    let export = include_str!(
        "../../../research/work-items/RE-011-node115-storage-rebuild-rows/expected.txt"
    );
    let rows: Vec<_> = export
        .lines()
        .map(|l| {
            let (key, value) = l.split_once(' ').unwrap();
            (bytes(key), bytes(value))
        })
        .collect();
    assert_eq!(rows.len(), 7);
    let results: Vec<_> = storage_rebuild_rows(
        b"Es",
        rows.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
    )
    .collect();
    assert_eq!(results.len(), 3);
    for (row, (identity, first_value)) in results.iter().zip([(1u8, 80u8), (4, 64), (5, 128)]) {
        assert_eq!(row.address, core::array::from_fn(|i| identity + i as u8));
        for (limbs, first) in [(row.slot, identity + 20), (row.value, first_value)] {
            let physical: Vec<_> = limbs.iter().rev().flat_map(|v| v.to_be_bytes()).collect();
            assert_eq!(physical, (first..first + 32).collect::<Vec<_>>());
        }
    }
    let seek_rows = [
        (&b"Et"[..], &b""[..]),
        (rows[1].0.as_slice(), rows[1].1.as_slice()),
    ];
    let mut past_prefix = storage_rebuild_rows(b"Es", seek_rows);
    assert!(past_prefix.next().is_none());
    assert!(past_prefix.next().is_none());
}
