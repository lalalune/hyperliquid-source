use node115_db::block_reader::data_entries::{DataBlockError, read_data_entries};
fn fixtures() -> Vec<Vec<u8>> {
    include_str!("../../../research/work-items/RE-009-sst-restart-block-115/expected.txt")
        .lines()
        .map(|row| {
            row.split_once("wire=")
                .unwrap()
                .1
                .as_bytes()
                .chunks_exact(2)
                .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
                .collect()
        })
        .collect()
}
#[test]
fn decodes_native_builder_rows_at_three_restart_intervals_and_empty() {
    let blocks = fixtures();
    for block in &blocks[..3] {
        let rows = read_data_entries(block).unwrap();
        assert_eq!(rows.len(), 4);
        for ((key, value), s) in rows.iter().zip(["apple", "apply", "banana", "band"]) {
            assert_eq!(key, s.as_bytes());
            assert_eq!(*value, &s.as_bytes()[..1]);
        }
    }
    assert!(read_data_entries(&blocks[3]).unwrap().is_empty());
}
#[test]
fn rejects_nonboundary_restarts_and_an_impossible_shared_prefix() {
    let mut block = fixtures().remove(1);
    let offset = block.len() - 8;
    block[offset] = 1;
    assert_eq!(read_data_entries(&block), Err(DataBlockError::Restart));
    block[offset] = 14;
    block[9] = 6;
    assert_eq!(read_data_entries(&block), Err(DataBlockError::Entry));
}

#[test]
fn reconstructs_rows_before_table_key_order_validation() {
    // Two entries sharing the entire first key, then one restart at offset 0.
    let block = [0, 1, 1, b'a', b'x', 1, 0, 1, b'y', 0, 0, 0, 0, 1, 0, 0, 0];
    let rows = read_data_entries(&block).unwrap();
    assert_eq!(
        rows,
        [(b"a".to_vec(), &b"x"[..]), (b"a".to_vec(), &b"y"[..])]
    );
}
