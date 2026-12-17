// RE-005 / #3929, Peers tag 1. The caller has already charged four units.
// The vector helper at 0x232cd90 refunds 24 before calling 0x26e5710.
use node115_gossip_address_vector::{Error, ReadError, Record, decode_prefix};

const LIMIT: u64 = 10_000;
const OUTER: u64 = 4;
const LAST: u64 = 415;

// Use the widest accepted count, tag and scalar forms, including nonminimal
// zero tags. The byte cursor and the reader charge then diverge on every row.
fn full_vector() -> Vec<u8> {
    let mut bytes = vec![253];
    bytes.extend(416u64.to_le_bytes());
    for i in 0..=LAST {
        bytes.extend([252, 0, 0, 0, 0]);
        bytes.extend((i as u32).to_le_bytes());
        bytes.extend([(i & 1) as u8, 253]);
        bytes.extend((u64::MAX - i).to_le_bytes());
    }
    bytes
}

#[test]
fn widest_rows_fit_but_one_more_count_stops_before_the_first_tag() {
    let mut bytes = full_vector();
    assert_eq!(bytes.len(), 9 + 416 * 19);
    bytes.extend([0xfe, 0xff]);
    let result = decode_prefix(&bytes, Some(LIMIT), OUTER);
    assert_eq!(result.charged, 5420);
    assert_eq!(result.remaining, [0xfe, 0xff]);
    let records = result.result.unwrap();
    assert_eq!(records.len(), 416);
    for (i, row) in records.iter().enumerate() {
        assert_eq!(
            *row,
            Record {
                fixed: i as u64,
                flag: i % 2 == 1,
                value: u64::MAX - i as u64,
            }
        );
    }

    // Only the count changes. Even an invalid first tag must lose to precharge.
    bytes[1..9].copy_from_slice(&417u64.to_le_bytes());
    for tag in [252, 255] {
        bytes[9] = tag;
        let result = decode_prefix(&bytes, Some(LIMIT), OUTER);
        assert_eq!(result.result, Err(Error::Read(ReadError::Limit)));
        assert_eq!((result.charged, result.remaining), (10020, &bytes[9..]));
    }
}

#[test]
fn last_scalar_preserves_the_final_charge_across_the_short_read_boundary() {
    let mut bytes = full_vector();
    let marker = bytes.len() - 9;
    for available in 0..=7 {
        let short = &bytes[..marker + 1 + available];
        let result = decode_prefix(short, Some(LIMIT), OUTER);
        assert_eq!(
            result.result,
            Err(Error::Read(ReadError::UnexpectedEnd {
                additional: 8 - available as u64,
            }))
        );
        assert_eq!(
            (result.charged, result.remaining),
            (5420, &short[marker + 1..])
        );
    }
    // A bad scalar marker is consumed only on the short path. Both readers
    // use expected_raw 5 here, unlike the count reader.
    for (bad, found_raw) in [(254, 4), (255, 12)] {
        bytes[marker] = bad;
        for (len, consumed) in [(8, 1), (9, 0)] {
            let input = &bytes[..marker + len];
            let result = decode_prefix(input, Some(LIMIT), OUTER);
            assert_eq!(
                result.result,
                Err(Error::Read(ReadError::Invalid {
                    expected_raw: 5,
                    found_raw
                }))
            );
            assert_eq!(
                (result.charged, result.remaining),
                (5420, &input[marker + consumed..])
            );
        }
    }
}
