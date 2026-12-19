//! Stand-in for the critical-message boundary (node 0x150b310, called through the GOT). The argument
//! ABI follows RE-001-node115-foundation-file-value/report.rs; unlike that witness this one can unwind,
//! as the node's landing pad around the call requires. No logger implementation is claimed.
#[repr(C)]
pub struct Fields(pub Option<&'static str>, pub u8, pub u8, pub u8, pub u8, pub u8, pub u8);

#[inline(never)]
#[track_caller]
pub fn report(fields: Fields, msg: std::fmt::Arguments<'_>) {
    let location = std::panic::Location::caller();
    if std::hint::black_box(fields.1) == 0xff {
        panic!("{msg} at {location}");
    }
    std::hint::black_box((fields, msg, location));
}
