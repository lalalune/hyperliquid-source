//! Orders that wait for a price. Field and type names are inferred; offsets are the node's.
use crate::clearinghouse::User;
use std::mem::offset_of;

pub type Px = std::num::NonZeroU64;

#[derive(Clone)]
pub struct Linked {
    pub w18: u64,
    pub user: User,
    pub legs: Vec<[u64; 4]>,
}
#[derive(Clone)]
pub enum Group {
    None,
    Peer(u64),
    Other(u64),
}
#[derive(Clone)]
#[repr(C)]
pub struct Links {
    pub parent: Option<u64>,
    pub group: Group,
    pub children: Vec<u64>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Side {
    B = 0,
    A = 1,
}
#[repr(C)]
pub struct Terms {
    pub sz: Option<u64>,
    pub links: Links,
    pub w48: Option<u64>,
    pub linked: Option<Linked>,
    pub limit_px: Px,
    pub b98: u64,
    pub reduce_only: bool,
    pub cloid: Option<[u8; 16]>,
    pub side: Side,
}
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum When {
    Above,
    Below,
}
#[derive(Clone, Copy)]
pub enum Offset {
    /// In units of 1 / 100,000.
    Percent(u64),
    Amount(u64),
}
#[repr(C)]
pub struct Trigger {
    pub terms: Terms,
    pub px: Px,
    pub market: bool,
    pub when: When,
    pub y: u64,
}
#[repr(C)]
pub struct Trailing {
    pub terms: Terms,
    pub offset: Offset,
    pub start: Option<Px>,
    pub best: Option<Px>,
}
pub enum Waiting {
    Trigger(Trigger),
    Trailing(Trailing),
}

impl Trigger {
    /// Exported: stands for a function of another unit.
    #[no_mangle]
    pub fn hit(&self, px: Px) -> bool {
        if self.terms.links.parent.is_some() {
            return false;
        }
        let (sell, level) = (self.terms.side == Side::A, self.px);
        match self.when {
            When::Below => reached(level, px, sell),
            When::Above => reached(px, level, sell),
        }
    }
}
/// `px` is at `level` or on the far side of it: at or above for a sale, at or below for a purchase.
#[inline]
pub fn reached(px: Px, level: Px, sell: bool) -> bool {
    px == level || (px < level) != sell
}

const _: () = {
    assert!(size_of::<Terms>() == 0xb8 && size_of::<Waiting>() == 0xd8);
    assert!(offset_of!(Terms, limit_px) == 0x90 && offset_of!(Terms, reduce_only) == 0xa0 && offset_of!(Terms, side) == 0xb2);
    assert!(offset_of!(Trailing, offset) == 0xb8 && offset_of!(Trailing, best) == 0xd0 && offset_of!(Trigger, when) == 0xc1);
};
