//! The planned spot order.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Side {
    Buy,
    Sell,
}
#[repr(C)]
pub struct SpotOrder {
    pub sz: Option<u64>,
    pub tif: u8,
    _p: [u8; 8],
    pub limit: u8,
    pub px: u64,
    pub spot: usize,
    pub side: Side,
}
const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(SpotOrder, tif) == 0x10 && at!(SpotOrder, limit) == 0x19 && at!(SpotOrder, px) == 0x20);
    assert!(at!(SpotOrder, spot) == 0x28 && at!(SpotOrder, side) == 0x30);
};
