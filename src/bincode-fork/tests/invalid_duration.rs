//! Node #115 stores `InvalidDuration::secs` unsigned: its vtable at 0x64032a8 names the
//! unsigned 64-bit formatter 0x1607e10, and the codec CGU contains no signed one.

use std::time::Duration;

use bincode_fork::{DecodeError, decode_from_slice, encode_to_vec, standard};

#[test]
fn seconds_above_the_signed_range_are_reported_unsigned() {
    for secs in [0, i64::MAX as u64, i64::MAX as u64 + 1, u64::MAX] {
        let wire = encode_to_vec((secs, 1_000_000_000u32), standard()).unwrap();
        let err = decode_from_slice::<Duration>(&wire, standard()).unwrap_err();
        assert_eq!(err, DecodeError::InvalidDuration { secs, nanos: 1_000_000_000 });
        assert_eq!(
            format!("{err:?}"),
            format!("InvalidDuration {{ secs: {secs}, nanos: 1000000000 }}")
        );
    }
}

#[test]
fn the_largest_valid_nanosecond_count_is_accepted() {
    let wire = encode_to_vec((u64::MAX, 999_999_999u32), standard()).unwrap();
    assert_eq!(
        decode_from_slice::<Duration>(&wire, standard()).unwrap(),
        (Duration::new(u64::MAX, 999_999_999), wire.len())
    );
}
