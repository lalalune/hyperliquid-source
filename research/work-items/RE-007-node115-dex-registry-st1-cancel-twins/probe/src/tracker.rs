use crate::err::L1Err;
use crate::clearinghouses::{Clearinghouse, Head, St2};
#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);
#[repr(C)]
pub struct KA { pub s: Option<String>, pub x: u64, pub t: Option<String> }
pub enum Kind { A(KA), B(u64) }
#[repr(C)]
pub struct Arg { pub kind: Kind, pub asset: u64, pub c: [u64; 3] }
#[cfg(not(fill_plain))]
/// The element drop calls through a vtable, so it may unwind.
pub struct Fill { pub s: String, pub d: Box<dyn core::any::Any>, pub pad: [u8; 0x2b8 - 40] }
/// Control: an element whose drop is known not to unwind.
#[cfg(fill_plain)]
pub struct Fill { pub s: String, pub pad: [u8; 0x2b8 - 24] }
pub struct Tracker { pub pad: [u8; 0x78] }
impl Tracker {
    #[inline(never)]
    pub fn apply<F: FnOnce(&mut Tracker) -> Result<(), L1Err>>(&mut self, f: F) -> Result<(), L1Err> {
        if core::hint::black_box(self.pad[0]) == 3 { return Err(L1Err::Last); }
        f(self)
    }
}
#[inline(never)]
pub fn finish(fills: Vec<Fill>, dex: usize, st: &St2) {
    core::hint::black_box((&fills, dex, st.head.pad[0]));
}
#[inline(never)]
pub fn work(t: &mut Tracker, user: User, arg: Arg, px: &u64, ch: &Clearinghouse, st: &Head, fills: &mut Vec<Fill>, fee: u64) -> Result<(), L1Err> {
    core::hint::black_box((t.pad[0], &arg, px, ch.pad0[1], st.pad[0], fills.len(), fee, user.0));
    Ok(())
}
