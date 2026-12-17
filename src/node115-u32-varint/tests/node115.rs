use node115_u32_varint::{read_u32, ReadError::*};

// RE-005-node115-u32-reader-rust, wrappers 0x2cd79c0 and 0x5821150.
#[test]
fn short_path_consumes_marker_before_invalid_or_incomplete_payload() {
    for (marker, found_raw) in [(253, 3), (254, 4), (255, 12)] {
        let bytes = [marker, 1, 2, 3, 4];
        for (len, advance) in [(4, 1), (5, 0)] {
            let mut rest = &bytes[..len];
            let mut charged = 3;
            assert_eq!(
                read_u32(&mut rest, 1, 7, &mut charged),
                Err(Invalid { found_raw })
            );
            assert_eq!((rest, charged), (&bytes[advance..len], 7));
        }
    }
    let mut rest = &[252, 1, 2, 3][..];
    assert_eq!(
        read_u32(&mut rest, 0, 0, &mut 0),
        Err(UnexpectedEnd { additional: 1 })
    );
    assert_eq!(rest, [1, 2, 3]);
}
#[test]
fn overflow_precedes_store_but_limit_follows_it() {
    for (mut charged, expected) in [(3, 7), (u64::MAX - 3, u64::MAX - 3)] {
        let mut rest = &[251, 1, 0, 77][..];
        assert_eq!(read_u32(&mut rest, 1, 6, &mut charged), Err(Limit));
        assert_eq!((charged, rest), (expected, &[251, 1, 0, 77][..]));
        assert_eq!(read_u32(&mut rest, 2, 0, &mut charged), Ok(1));
        assert_eq!((charged, rest), (expected, &[77][..]));
    }
}
