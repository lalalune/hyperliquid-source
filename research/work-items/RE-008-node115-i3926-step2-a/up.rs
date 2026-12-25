// MIT. A separate crate keeps the registry release behind a GOT reference.
// The callback models an opaque, potentially unwinding release.
#![forbid(unsafe_code)]
#[repr(C)]
pub struct Registration(pub [u64; 4], pub fn(u64));

impl Drop for Registration {
    #[inline(never)]
    fn drop(&mut self) {
        (self.1)(self.0[0]);
    }
}
