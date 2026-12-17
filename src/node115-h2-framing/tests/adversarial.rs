//! Adversarial #3911 boundary tests for node115-h2-framing.

use node115_h2_framing::{Config, State, Status, adjusted_cap, decode, h2_limits};

#[test]
fn h2_limits_bounds_and_continuation_floor() {
    assert_eq!(h2_limits(16_383), None);
    assert_eq!(h2_limits(16_777_216), None);

    // Min valid frame size 16_384: quotient = 1024, continuations = 1024 + 256 = 1280
    let (cfg_min, cont_min) = h2_limits(16_384).unwrap();
    assert_eq!(cfg_min.maximum, 16_384);
    assert_eq!(cfg_min.field_bytes, 3);
    assert_eq!(cfg_min.adjustment, 9);
    assert_eq!(cfg_min.skip, Some(0));
    assert!(cfg_min.big_endian);
    assert_eq!(cont_min, 1280);

    // Max valid frame size 16_777_215: quotient = 1 -> clamped to floor 5
    let (cfg_max, cont_max) = h2_limits(16_777_215).unwrap();
    assert_eq!(cfg_max.maximum, 16_777_215);
    assert_eq!(cont_max, 5);
}

#[test]
fn adjusted_cap_handles_width_bounds_and_signed_saturation() {
    assert_eq!(adjusted_cap(9, 0, u64::MAX), None);
    assert_eq!(adjusted_cap(0, 0, 100), Some(0));
    assert_eq!(adjusted_cap(1, 10, 500), Some(265));
    assert_eq!(adjusted_cap(1, -300, 500), Some(0));
    assert_eq!(adjusted_cap(8, i64::MAX, u64::MAX), Some(u64::MAX));
    assert_eq!(
        adjusted_cap(8, i64::MIN, u64::MAX),
        Some(u64::MAX - i64::MIN.unsigned_abs())
    );
}

#[test]
fn little_endian_coalesced_frames_and_boundary_statuses() {
    let cfg = Config {
        maximum: 100,
        field_bytes: 2,
        offset: 1,
        adjustment: 0,
        skip: None,
        big_endian: false,
    };
    // Two coalesced frames: [pad=0xEE, len_le=2, 'A', 'B', pad=0xFF, len_le=1, 'C']
    let wire = [0xEE, 2, 0, b'A', b'B', 0xFF, 1, 0, b'C'];
    let d1 = decode(cfg, State::Head, &wire);
    assert_eq!(d1.status, Status::Frame);
    assert_eq!(d1.consumed, 5);
    assert_eq!(d1.frame_length, 2);
    assert_eq!(d1.reserve_header, 0);
    let d2 = decode(cfg, d1.state, &wire[d1.consumed as usize..]);
    assert_eq!(d2.status, Status::Frame);
    assert_eq!(d2.consumed, 4);
    assert_eq!(d2.frame_length, 1);
    assert_eq!(d2.reserve_header, 3);

    // Field width > 8 -> FieldWidthBoundary
    let wide = Config { field_bytes: 9, ..cfg };
    assert_eq!(decode(wide, State::Head, &[0u8; 16]).status, Status::FieldWidthBoundary);

    // Adjustment underflow (negative adjustment > value) -> AdjustmentOverflow
    let underflow = Config { adjustment: -5, ..cfg };
    assert_eq!(decode(underflow, State::Head, &[0, 4, 0, 0, 0]).status, Status::AdjustmentOverflow);
}
