pub use super::{State, User};
pub type Check = Result<(), Error>;
/// 112 bytes. The other variants only set size and tag range.
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Mismatch = 0x199,
    Last = 0x1a1,
}
pub struct Order {
    pub flag: Option<User>,
    pub user: User,
    pub sides: Sides,
    pub extra: Extra,
}
pub struct Sides {
    pub a: Option<usize>,
    pub b: Option<usize>,
    pub index: usize,
    pub amount: u64,
}

/// Observed on mismatch and unwind. Only the call at +32 is identified.
#[repr(C)]
pub struct Cleanup {
    pub(super) pad: [usize; 4],
    pub(super) finish: fn(&mut [u64; 8], u64, u64),
}
#[repr(C)]
pub struct Guard {
    pub(super) table: &'static Cleanup,
    pub(super) a: u64,
    pub(super) b: u64,
    pub(super) data: [u64; 8],
}
impl Drop for Guard {
    fn drop(&mut self) {
        (self.table.finish)(&mut self.data, self.a, self.b);
    }
}
pub type Extra = Option<Guard>;
#[repr(C)]
pub struct Action {
    pub texts: [String; 6],
    pub number: u64,
}
pub struct Texts<'a>(pub [&'a String; 6]);
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Order>() == 184);
    assert!(offset_of!(Order, user) == 136);
    assert!(offset_of!(Order, flag) == 156);
    assert!(offset_of!(Order, extra) == 48);
};
