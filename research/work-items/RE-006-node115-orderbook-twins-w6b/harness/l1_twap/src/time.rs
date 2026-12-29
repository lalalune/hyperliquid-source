//! Pure-std 12-byte (align 4, niche-bearing) timestamp stand-in matching `chrono::NaiveDateTime` layout. MIT.
use std::num::NonZeroI32;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Time {
    pub date: NonZeroI32,
    pub secs: u32,
    pub nanos: u32,
}
impl Default for Time {
    fn default() -> Self {
        Self { date: NonZeroI32::MIN, secs: 0, nanos: 0 }
    }
}
const _: () = {
    assert!(std::mem::size_of::<Time>() == 12);
    assert!(std::mem::align_of::<Time>() == 4);
    assert!(std::mem::size_of::<Option<Time>>() == 12);
};
