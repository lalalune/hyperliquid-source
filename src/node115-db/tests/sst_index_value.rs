use node115_db::{
    block_reader::index_value::{IndexEntry, IndexError},
    rocks_db::BlockHandle,
};
#[test]
fn reads_published_absolute_and_delta_rows_with_and_without_first_key() {
    for row in
        include_str!("../../../research/work-items/RE-009-sst-index-value-115/expected.txt").lines()
    {
        let f: Vec<_> = row.split_whitespace().collect();
        let prev = (f[0] == "1").then_some(BlockHandle {
            offset: 300,
            size: 70,
        });
        let has_key = f[1] == "1";
        let mut bytes: Vec<_> = f[4]
            .as_bytes()
            .chunks_exact(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect();
        bytes.push(0xfe);
        let (entry, tail) = IndexEntry::read(&bytes, prev, has_key).unwrap();
        assert_eq!(
            entry.handle,
            BlockHandle {
                offset: f[2].parse().unwrap(),
                size: f[3].parse().unwrap()
            }
        );
        assert_eq!(entry.first_internal_key, has_key.then_some(&b"k\0x"[..]));
        assert_eq!(tail, [0xfe]);
    }
}
#[test]
fn distinguishes_missing_absolute_delta_and_key_inputs() {
    let prev = Some(BlockHandle { offset: 2, size: 1 });
    assert_eq!(IndexEntry::read(&[], None, false), Err(IndexError::Handle));
    assert_eq!(
        IndexEntry::read(&[0x80], prev, false),
        Err(IndexError::Delta)
    );
    assert_eq!(
        IndexEntry::read(&[0, 3, 0], prev, true),
        Err(IndexError::FirstKey)
    );
}

#[test]
fn preserves_reference_varint32_first_key_width() {
    let previous = Some(BlockHandle { offset: 2, size: 1 });
    let (entry, tail) = IndexEntry::read(
        &[0, 0x83, 0x80, 0x80, 0x80, 0x10, b'k', 0, b'x', 0xfe],
        previous,
        true,
    )
    .unwrap();
    assert_eq!(entry.first_internal_key, Some(&[b'k', 0, b'x'][..]));
    assert_eq!(tail, [0xfe]);

    assert_eq!(
        IndexEntry::read(
            &[0, 0x83, 0x80, 0x80, 0x80, 0x90, 0, b'k', 0, b'x'],
            previous,
            true
        ),
        Err(IndexError::FirstKey)
    );
}
