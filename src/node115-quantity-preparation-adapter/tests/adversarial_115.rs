//! Node #115 boundary and adversarial tests for `node115-quantity-preparation-adapter` (Issue #3908).
#![forbid(unsafe_code)]

use node115_quantity_preparation_adapter::pdi_range::{
    MAX_RANGE_COUNT, MULTIPLIER, PdiRange, PdiRangeError,
};
use node115_quantity_preparation_adapter::{
    PreparedQuantity, UnsupportedDomain, prepare_quantity,
};

#[test]
fn prepare_quantity_zero_and_trailing_zero_strip_cap() {
    let z = prepare_quantity(0).expect("zero accepted");
    assert_eq!(z, PreparedQuantity { coefficient: 0, scale: 0 });
    assert_eq!(z.prepared_words(), [0, 0, 0, 0]);

    // Exactly 8 trailing zeros -> scale drops to 0.
    let e8 = prepare_quantity(100_000_000).expect("10^8");
    assert_eq!(e8, PreparedQuantity { coefficient: 1, scale: 0 });
    assert_eq!(e8.prepared_words(), [0, 0, 1, 0]);

    // 9 and 10 trailing zeros -> strip stops at scale 0, keeping excess zeros in coefficient.
    assert_eq!(
        prepare_quantity(1_000_000_000),
        Ok(PreparedQuantity { coefficient: 10, scale: 0 })
    );
    assert_eq!(
        prepare_quantity(10_000_000_000),
        Ok(PreparedQuantity { coefficient: 100, scale: 0 })
    );

    // Odd value preserves full scale 8 and exact word packing.
    let max_valid = (1u64 << 63) - 1;
    let p = prepare_quantity(max_valid).expect("max low-63-bit scalar");
    assert_eq!(p.coefficient, max_valid);
    assert_eq!(p.scale, 8);
    assert_eq!(
        p.prepared_words(),
        [8 << 16, 0, max_valid as u32, (max_valid >> 32) as u32]
    );
}

#[test]
fn prepare_quantity_rejects_sign_bit_set_domain() {
    for bad in [1u64 << 63, (1u64 << 63) + 1, u64::MAX - 1, u64::MAX] {
        assert_eq!(prepare_quantity(bad), Err(UnsupportedDomain));
    }
}

#[test]
fn pdi_range_allocation_bound_and_inverted_empty() {
    assert_eq!(MULTIPLIER, 10_000);
    assert_eq!(MAX_RANGE_COUNT, (1u64 << 60) - 1);

    let ok = PdiRange::new(0, MAX_RANGE_COUNT, 0).expect("max allowed count");
    assert_eq!(ok.len(), MAX_RANGE_COUNT);
    assert!(!ok.is_empty());

    assert_eq!(
        PdiRange::new(0, MAX_RANGE_COUNT + 1, 0),
        Err(PdiRangeError::RangeTooLong)
    );

    let empty = PdiRange::new(50, 10, 7).expect("inverted range saturates to empty");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.get(0), Err(PdiRangeError::IndexOutOfRange));
    assert_eq!(empty.iter().next(), None);
}

#[test]
fn pdi_range_overflow_and_fused_iterator_termination() {
    let mul_ovf_base = (u64::MAX / MULTIPLIER) + 1;
    let r_mul = PdiRange::new(0, 3, mul_ovf_base).expect("range constructed");
    assert_eq!(r_mul.get(0), Err(PdiRangeError::MultiplyOverflow));
    let mut it = r_mul.iter();
    assert_eq!(it.next(), Some(Err(PdiRangeError::MultiplyOverflow)));
    // Iterator must fuse to None immediately after returning an error.
    assert_eq!(it.next(), None);
    assert_eq!(it.next(), None);

    let r_add = PdiRange::new(u64::MAX - 1, u64::MAX, 1).expect("range constructed");
    assert_eq!(r_add.get(0), Err(PdiRangeError::AddOverflow));
}
