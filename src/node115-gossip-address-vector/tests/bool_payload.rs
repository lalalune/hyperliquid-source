#[path = "../src/diagnostic.rs"]
mod diagnostic;
use diagnostic::decode_detailed;
use node115_gossip_address_vector::{Error, ReadError};

#[test]
fn second_row_preserves_only_a_rejected_flag() {
    // First row succeeds. A nonminimal zero tag precedes the second fixed field.
    let mut wire = [2, 0, 1, 2, 3, 4, 1, 7, 251, 0, 0, 5, 6, 7, 8, 0, 9, 255];
    for flag in 0..=255 {
        wire[15] = flag;
        let (out, rejected) = decode_detailed(&wire, Some(60), 4);
        if flag <= 1 {
            assert_eq!(out.result.unwrap()[1].flag, flag == 1);
            assert_eq!(rejected, None);
            assert_eq!((out.remaining, out.charged), (&wire[17..], 38));
        } else {
            assert_eq!(out.result, Err(Error::InvalidBool));
            assert_eq!(rejected, Some(flag));
            assert_eq!((out.remaining, out.charged), (&wire[16..], 30));
        }
    }
    for end in [15, 16] {
        wire[15] = 1;
        let (out, rejected) = decode_detailed(&wire[..end], Some(60), 4);
        assert_eq!(rejected, None);
        assert_eq!(
            out.result,
            Err(Error::Read(ReadError::UnexpectedEnd { additional: 1 }))
        );
        assert_eq!(out.charged, if end == 15 { 30 } else { 38 });
    }
    wire[16] = 254;
    let (out, rejected) = decode_detailed(&wire, Some(60), 4);
    assert!(matches!(
        out.result,
        Err(Error::Read(ReadError::Invalid { .. }))
    ));
    assert_eq!(rejected, None);
}
