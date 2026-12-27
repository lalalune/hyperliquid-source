// RE-006 #3915. Projection of the occupied resting slot only.
#[repr(C)]
pub struct Rest {
    prefix: [u64; 22],
    price: u64,
    inner: [u8; 26],
    side: bool,
    tail: [u8; 61],
}

const _: () = {
    assert!(size_of::<Rest>() == 0x110);
    assert!(std::mem::offset_of!(Rest, side) == 0xd2);
};

// Two observations of the same index, separated by level maintenance.
// Both references are read-only. Distinct values permit provenance tests.
#[no_mangle]
pub fn sides(_before: &Rest, removed: &Rest) -> (bool, bool) {
    let event = removed.side;
    #[cfg(original)]
    let release = removed.side;
    #[cfg(not(original))]
    let release = _before.side;
    (event, release)
}
