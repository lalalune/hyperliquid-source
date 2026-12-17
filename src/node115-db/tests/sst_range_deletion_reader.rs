use node115_db::block_reader::range_deletions::{
    RangeError, covering_sequence, decode_range_deletions,
};
const SAMPLE: &str =
    include_str!("../../../research/work-items/RE-009-sst-range-deletion-reader-115/expected.txt");
fn bytes() -> Vec<u8> {
    let text = SAMPLE
        .lines()
        .next()
        .unwrap()
        .strip_prefix("range=")
        .unwrap();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
#[test]
fn physical_intervals_match_all_held_snapshot_reads() {
    let stored = bytes();
    let rows = decode_range_deletions(&stored).unwrap();
    let intervals: Vec<_> = rows
        .iter()
        .map(|row| (row.start[0], row.end[0], row.sequence))
        .collect();
    assert_eq!(
        intervals,
        [
            (b'a', b'c', 8),
            (b'c', b'e', 9),
            (b'c', b'e', 8),
            (b'e', b'g', 9)
        ]
    );
    for row in SAMPLE.lines().skip(1) {
        let (cutoff, expected) = row.split_once(' ').unwrap();
        let cutoff = cutoff.parse().unwrap();
        let values: Vec<_> = (b'a'..=b'g')
            .map(|key| {
                let (point, value) = if key == b'd' && cutoff >= 10 {
                    (10, b'R')
                } else {
                    (u64::from(key - b'a' + 1), key)
                };
                if covering_sequence(&rows, &[key], cutoff).is_some_and(|delete| point < delete) {
                    b'-'
                } else {
                    value
                }
            })
            .collect();
        assert_eq!(values, expected.as_bytes());
    }
}
#[test]
fn bad_offsets_type_and_endpoints_fail() {
    let mut data = bytes();
    let end = data.len();
    data[end - 16] ^= 1;
    assert_eq!(
        decode_range_deletions(&data),
        Err(RangeError::RestartDirectory)
    );
    let mut data = bytes();
    data[4] = 1;
    assert_eq!(decode_range_deletions(&data), Err(RangeError::InternalKey));
    let mut data = bytes();
    data[12] = b'a';
    assert_eq!(decode_range_deletions(&data), Err(RangeError::EmptyRange));
}
