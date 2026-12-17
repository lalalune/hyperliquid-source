use node115_bulk_record_decoder::{decode_prefix, Error};
// 0x5968840 calls 0x58214b0 after both scalar fields.
#[test]
fn fixed_copy_precharges_but_never_consumes_a_short_prefix() {
    let mut input = [0xa5; 2051];
    input[..2].copy_from_slice(&[42, 250]);
    input[2049] = 7;
    let ok = decode_prefix(&input, Some(2064), 0);
    let record = ok.result.unwrap();
    assert_eq!(record.fields, [42, 250]);
    assert_eq!(record.bytes, input[2..2050]);
    assert_eq!((ok.remaining, ok.charged), (&input[2050..], 2064));
    for (limit, error) in [
        (2063, Error::Limit),
        (2064, Error::UnexpectedEnd { additional: 1 }),
    ] {
        let short = decode_prefix(&input[..2049], Some(limit), 0);
        assert_eq!(short.result, Err(error));
        assert_eq!((short.remaining, short.charged), (&input[2..2049], 2064));
    }
}
#[test]
fn second_field_uses_expected_five_on_both_paths() {
    for len in [9, 10] {
        let mut input = [0; 10];
        input[1] = 255;
        let row = decode_prefix(&input[..len], Some(16), 0);
        assert_eq!(
            row.result,
            Err(Error::Invalid {
                expected_raw: 5,
                found_raw: 12
            })
        );
        assert_eq!(row.remaining, &input[if len == 9 { 2 } else { 1 }..len]);
    }
}
