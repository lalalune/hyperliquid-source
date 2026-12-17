// ABI witness for the reporting boundary. The first pointer is absent and
// the six observed bytes are zero. No logger implementation is claimed.
#[repr(C)]
pub struct Fields(
    pub Option<&'static str>,
    pub u8,
    pub u8,
    pub u8,
    pub u8,
    pub u8,
    pub u8,
);

#[inline(never)]
#[track_caller]
pub fn report(fields: Fields, msg: std::fmt::Arguments<'_>) {
    std::hint::black_box((fields, msg, std::panic::Location::caller()));
}
