use node115_assets::pdi_collect::PdiCollectMeta;

#[test]
fn range_and_namespace_boundaries() {
    let m = PdiCollectMeta::new(2);
    assert_eq!(m.collect(9999, 10002), [29999, 30000, 30001]);
    assert_eq!(PdiCollectMeta::new(u64::MAX).collect(4, 4), []);
    assert_eq!(PdiCollectMeta::new(u64::MAX).collect(5, 4), []);
}

#[test]
fn exact_arithmetic_boundary() {
    let m = PdiCollectMeta::new(u64::MAX / 10000);
    let rem = u64::MAX % 10000;
    assert_eq!(m.collect(rem, rem + 1), [u64::MAX]);
}

#[test]
#[should_panic(expected = "multiply with overflow")]
fn multiplication_overflow() {
    PdiCollectMeta::new(u64::MAX / 10000 + 1).collect(0, 1);
}

#[test]
#[should_panic(expected = "add with overflow")]
fn late_addition_overflow() {
    let rem = u64::MAX % 10000;
    PdiCollectMeta::new(u64::MAX / 10000).collect(rem, rem + 2);
}

// Target 0x22b318a checks n >> 61; 0x22b319b also rejects sizes
// above isize::MAX rounded down to an eight-byte boundary. Both paths
// precede malloc and the load/multiply of the metadata PDI.
#[test]
#[should_panic(expected = "capacity overflow")]
fn signed_allocation_limit_precedes_arithmetic() {
    PdiCollectMeta::new(u64::MAX).collect(0, 1 << 60);
}

#[test]
#[should_panic(expected = "capacity overflow")]
fn wrapped_byte_count_precedes_arithmetic() {
    PdiCollectMeta::new(u64::MAX).collect(0, 1 << 61);
}
