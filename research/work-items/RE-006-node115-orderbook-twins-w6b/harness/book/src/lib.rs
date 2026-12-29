#![forbid(unsafe_code)]
//! Two-sided order-book pair helper (`Pair::emap_ref`, matched against `0x22f6d50`). MIT.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Side {
    Bid = 0,
    Ask = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pair<T>(pub [T; 2]);

impl<T> Pair<T> {
    #[inline(never)]
    pub fn emap_ref<U>(&self, mut f: impl FnMut(Side, &T) -> U) -> Pair<U> {
        let a = f(Side::Bid, &self.0[0]);
        let b = f(Side::Ask, &self.0[1]);
        Pair([a, b])
    }
}
