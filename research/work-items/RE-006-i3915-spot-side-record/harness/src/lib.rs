//! RE-006, #3915: one participant's record of a spot fill on node #115. MIT.
//! The order, the metadata and the user state project only the fields that `build` uses.
pub mod jemalloc;
pub mod state;
pub use state::*;

pub type Address = [u8; 20];
pub type Client = Option<[u8; 16]>;
#[derive(Clone, Copy)]
pub struct BuilderShare {
    pub builder: Address,
    pub share: u64,
}
/// Field order of `src/action-wire/src/user/orders.rs`.
#[derive(Clone)]
pub struct Builder {
    pub builder: Address,
    pub fee: u64,
    pub shares: Vec<BuilderShare>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Side {
    Bid,
    Ask,
}
#[repr(C)]
pub struct Order {
    pub prefix: [u64; 15],
    pub builder: Option<Builder>,
    pub other: [u8; 17],
    pub client: Client,
    pub side: Side,
    pub tail: [u8; 29],
    pub oid: u64,
    pub user: Address,
    pub rest: [u8; 4],
}

unsafe extern "Rust" {
    fn quote_a(bid: u32, asset: usize, price: u64, size: u64, house: &u64) -> Result<u64, Error>;
    fn quote_b(bid: u32, asset: usize, price: u64, size: u64, house: &u64) -> Result<u64, Error>;
    fn quote_c(bid: u32, asset: usize, price: u64, size: u64, house: &u64) -> Result<u64, Error>;
    fn dispose(e: &mut Error);
}
#[repr(C)]
pub struct Context<'a> {
    pub users: &'a [Address; 2],
    pub house: &'a Clearinghouse,
    pub asset: &'a usize,
    pub maker: &'a Order,
    pub priority: &'a Option<u32>,
    pub price: &'a u64,
    pub size: &'a u64,
    pub exchange: &'a u64,
    pub oid: &'a u64,
    pub extra: &'a Option<u64>,
    pub client: &'a Client,
    pub builder: &'a Option<Builder>,
}
/// Size, alignment and success niche of the node's error only.
#[repr(u16)]
pub enum Error {
    Payload([u128; 6]),
    Missing = 0x10a,
    Last = 0x1a1,
}
impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { dispose(self) }
    }
}
#[inline(never)]
pub fn charge<const OWNER: u8>(bid: u32, asset: usize, price: u64, size: u64, exchange: &u64) -> Result<u64, Error> {
    unsafe {
        match OWNER {
            0 => quote_a(bid, asset, price, size, exchange),
            1 => quote_b(bid, asset, price, size, exchange),
            _ => quote_c(bid, asset, price, size, exchange),
        }
    }
}
pub struct Record {
    pub user: Address,
    pub before: Option<[u64; 2]>,
    pub oid: u64,
    pub extra: Option<u64>,
    pub client: Client,
    pub builder: Option<Builder>,
    pub state: Option<Option<[u64; 16]>>,
    pub priority: Option<u64>,
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<BuilderShare>() == 32 && size_of::<Builder>() == 56 && size_of::<Result<u64, Error>>() == 112);
    assert!(size_of::<Order>() == 0x110 && offset_of!(Order, side) == 0xd2);
    assert!(offset_of!(Order, builder) == 0x78 && offset_of!(Order, oid) == 0xf0);
    assert!(offset_of!(Clearinghouse, pairs) == 0x10 && offset_of!(Clearinghouse, users) == 0x370 && size_of::<Context>() == 96);
    assert!(size_of::<Record>() == 0x128 && offset_of!(Record, before) == 0 && offset_of!(Record, extra) == 0x18);
    assert!(offset_of!(Record, priority) == 0x28 && offset_of!(Record, state) == 0x38 && offset_of!(Record, builder) == 0xc0);
    assert!(offset_of!(Record, oid) == 0xf8 && offset_of!(Record, user) == 0x100 && offset_of!(Record, client) == 0x114);
};
include!("record.rs");
#[inline(never)]
pub fn first(c: &Context) -> [Record; 2] {
    both::<0>(c)
}
#[inline(never)]
pub fn second(c: &Context) -> [Record; 2] {
    both::<1>(c)
}
