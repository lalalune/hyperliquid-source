#[path = "../claimed.rs"]
mod claimed;

use claimed::{read_claimed_i64, ClaimError};
use node115_signed_scalar::{Cursor, DecodeError};

#[test]
fn claim_precedes_marker_and_distinguishes_overflow() {
    let mut cursor = Cursor::new(&[255]);
    let mut count = u64::MAX - 8;
    assert_eq!(
        read_claimed_i64(&mut cursor, &mut count, Some(u64::MAX - 1)),
        Err(ClaimError::LimitExceeded)
    );
    assert_eq!(count, u64::MAX);
    assert_eq!(
        read_claimed_i64(&mut cursor, &mut count, Some(u64::MAX)),
        Err(ClaimError::LimitExceeded)
    );
    assert_eq!(count, u64::MAX);
    assert_eq!(cursor.remaining(), &[255]);
    assert_eq!(
        read_claimed_i64(&mut cursor, &mut count, None),
        Err(ClaimError::Scalar(DecodeError::UnexpectedType {
            expected: 9,
            actual: 12
        }))
    );
    assert_eq!(count, u64::MAX);
    assert!(cursor.remaining().is_empty());
}

#[test]
fn short_read_keeps_full_charge_and_unread_payload() {
    let mut cursor = Cursor::new(&[253, 1]);
    let mut count = 4;
    assert_eq!(
        read_claimed_i64(&mut cursor, &mut count, Some(12)),
        Err(ClaimError::Scalar(DecodeError::Shortfall { additional: 7 }))
    );
    assert_eq!(count, 12);
    assert_eq!(cursor.remaining(), &[1]);
    assert_eq!(read_claimed_i64(&mut cursor, &mut count, Some(20)), Ok(-1));
    assert_eq!(count, 20);
}
