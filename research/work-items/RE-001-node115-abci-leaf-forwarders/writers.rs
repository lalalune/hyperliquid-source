// Keep the leaf ABI and access to the private Node fields from the existing probe.
include!("../RE-001-node115-abci-buffered-leaves/leaves.rs");

#[no_mangle]
pub fn empty(_: &(), out: &mut Node) -> u8 {
    if out.tag == i64::MIN {
        4
    } else {
        0
    }
}

#[no_mangle]
pub fn text(value: &String, out: &mut Node) -> u8 {
    if out.tag != i64::MIN {
        return 0;
    }
    store(out.stream, value);
    4
}

// Only the descriptor size, alignment and fields read by cached/from_variant
// are modeled. The rest of each payload has no assigned semantics.
#[repr(C)]
pub struct CachedRecord(pub Record, [u8; 72]);

#[no_mangle]
pub fn record(value: &CachedRecord, out: &mut Node) -> u8 {
    cached(&value.0, out)
}

#[repr(C, align(16))]
pub struct AlignedState(pub State);

#[no_mangle]
pub fn variant(value: &AlignedState, out: &mut Node) -> u8 {
    from_variant(&value.0, out)
}
