#![forbid(unsafe_code)]

use node115_staking_field_visitors::{c_staking, epoch_delegation, staking, JsonErr, RmpErr};

#[test]
fn epoch_delegation_short_and_long_aliases_map_to_identical_variants() {
    for (short, long, expected) in [
        ("c", "current", epoch_delegation::Field::Current),
        ("m", "lazy_min", epoch_delegation::Field::LazyMin),
        ("e", "lazy_epoch_round", epoch_delegation::Field::LazyEpochRound),
    ] {
        assert_eq!(epoch_delegation::visit_str_rmp(short), Ok(expected));
        assert_eq!(epoch_delegation::visit_str_rmp(long), Ok(expected));
        assert_eq!(epoch_delegation::visit_bytes_json(short.as_bytes()), Ok(expected));
        assert_eq!(epoch_delegation::visit_bytes_json(long.as_bytes()), Ok(expected));
    }
}

#[test]
fn case_sensitivity_whitespace_and_nul_suffix_are_ignored() {
    for bad in ["Stakes", "STAKES", " stakes", "stakes ", "stakes\0", "c\0"] {
        assert_eq!(c_staking::visit_str_rmp(bad), Ok(c_staking::Field::Ignore));
        assert_eq!(c_staking::visit_str_json(bad), Ok(c_staking::Field::Ignore));
        assert_eq!(c_staking::visit_bytes_rmp(bad.as_bytes()), Ok(c_staking::Field::Ignore));
        assert_eq!(c_staking::visit_bytes_json(bad.as_bytes()), Ok(c_staking::Field::Ignore));
    }
}

#[test]
fn key_from_bytes_rmp_truncation_and_oversized_length_preserve_out_slot() {
    let mut out: Result<staking::Field, RmpErr> = Ok(staking::Field::CurEpoch);
    // Oversized u32 length beyond buffer leaves `out` untouched.
    staking::key_from_bytes_rmp(b"active_epoch", 13, &mut out);
    assert_eq!(out, Ok(staking::Field::CurEpoch));

    // Exact prefix slice inside larger buffer matches cleanly.
    staking::key_from_bytes_rmp(b"active_epoch_trailing", 12, &mut out);
    assert_eq!(out, Ok(staking::Field::ActiveEpoch));

    // Zero-length slice selects Ignore.
    staking::key_from_bytes_rmp(b"active_epoch", 0, &mut out);
    assert_eq!(out, Ok(staking::Field::Ignore));

    // Non-UTF-8 raw bytes never return Err; they map to Ignore.
    let mut jout: Result<staking::Field, JsonErr> = Ok(staking::Field::CurEpoch);
    staking::key_from_str_json("unknown_key", &mut jout);
    assert_eq!(jout, Ok(staking::Field::Ignore));
    assert_eq!(staking::visit_bytes_rmp(&[0x80, 0xff, 0xfe]), Ok(staking::Field::Ignore));
}
