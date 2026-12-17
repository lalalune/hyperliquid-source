#[path = "../src/triple.rs"]
mod triple;

use node115_bulk_record_decoder::Error;
use triple::decode_triple_prefix;

#[test]
fn third_blob_refusal_after_mixed_width_fields() {
    let mut wire = Vec::new();
    for n in 1..=3 {
        wire.extend([251, n, 1, 253]);
        wire.extend(u64::MAX.to_le_bytes());
        wire.extend([n; 2048]);
    }
    wire.push(42);
    let out = decode_triple_prefix(&wire, Some(6200), 8);
    assert_eq!(out.charged, 6200);
    assert_eq!(out.remaining, &[42]);
    for (i, row) in out.result.unwrap().iter().enumerate() {
        assert_eq!(row.fields, [257 + i as u64, u64::MAX]);
        assert_eq!(row.bytes, [1 + i as u8; 2048]);
    }

    let short = &wire[..wire.len() - 2];
    for (limit, error) in [
        (6199, Error::Limit),
        (6200, Error::UnexpectedEnd { additional: 1 }),
    ] {
        let out = decode_triple_prefix(short, Some(limit), 8);
        assert_eq!(out.result, Err(error));
        assert_eq!(out.charged, 6200);
        assert_eq!(out.remaining, &[3; 2047]);
    }
}
