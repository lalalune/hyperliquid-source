//! RE-006, #3915, timed per-maker side construction on node #115.
//! MIT. The typed order and context project only fields used by build.
//! The allocator is from RE-006-node115-orderbook-fde-rebuild/lib_jem.rs.
//! Only the code-comparison build uses its unresolved call boundaries.
#[cfg(not(model))]
pub mod jemalloc_shim {
    use core::alloc::{GlobalAlloc, Layout};

    // The symbols carry the tikv-jemalloc-sys prefix. LLVM models a plain malloc declaration as
    // the C allocator, which cannot touch caller memory, and then sinks field copies across it;
    // the prefixed symbols are opaque, so copies are made before the call as in node 115
    // (observed in 0x22eea60, which reads the order user bytes before its first malloc).
    unsafe extern "C" {
        #[link_name = "_rjem_malloc"]
        fn malloc(size: usize) -> *mut u8;
        #[link_name = "_rjem_mallocx"]
        fn mallocx(size: usize, flags: i32) -> *mut u8;
        #[link_name = "_rjem_sdallocx"]
        fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }

    const MIN_ALIGN: usize = 16;

    #[inline]
    fn flags(align: usize, size: usize) -> i32 {
        if align <= MIN_ALIGN && align <= size {
            0
        } else {
            align.trailing_zeros() as i32
        }
    }

    pub struct Jemalloc;

    // SAFETY: forwards to the C allocator ABI; the build only inspects code, nothing runs.
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            match flags(l.align(), l.size()) {
                0 => unsafe { malloc(l.size()) },
                f => unsafe { mallocx(l.size(), f) },
            }
        }

        #[inline]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { sdallocx(p, l.size(), flags(l.align(), l.size())) }
        }
    }

    #[global_allocator]
    static ALLOC: Jemalloc = Jemalloc;
}

// Builder field order follows src/action-wire/src/user/orders.rs.
pub type Address = [u8; 20];
pub type Client = Option<[u8; 16]>;
#[derive(Clone, Copy)]
pub struct BuilderShare {
    pub builder: Address,
    pub share: u64,
}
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
#[repr(C)]
pub struct Context<'a> {
    pub users: &'a [Address; 2],
    pub house: &'a u64,
    pub asset: &'a u64,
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
// Size, alignment and success niche only. No reconstruction of the error payload.
#[repr(u16)]
pub enum Error {
    Payload([u128; 6]),
    Missing = 0x10a,
    Last = 0x1a1,
}
#[cfg(not(model))]
unsafe extern "Rust" {
    pub fn position(house: &u64, user: Address, asset: u64) -> i64;
    fn quote(bid: u32, asset: u64, price: u64, size: u64, exchange: &u64) -> Result<u64, Error>;
    fn quote_central(
        bid: u32,
        asset: u64,
        price: u64,
        size: u64,
        exchange: &u64,
    ) -> Result<u64, Error>;
    fn quote_shifted(
        bid: u32,
        asset: u64,
        price: u64,
        size: u64,
        exchange: &u64,
    ) -> Result<u64, Error>;
    fn dispose(e: &mut Error);
}
#[inline(never)]
pub fn charge<const OWNER: u8>(
    bid: u32,
    asset: u64,
    price: u64,
    size: u64,
    exchange: &u64,
) -> Result<u64, Error> {
    unsafe {
        if OWNER == 2 {
            quote_central(bid, asset, price, size, exchange)
        } else if OWNER == 1 {
            quote_shifted(bid, asset, price, size, exchange)
        } else {
            quote(bid, asset, price, size, exchange)
        }
    }
}
impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { dispose(self) }
    }
}
// Layout witnesses. Only state=None is observed here.
pub struct Record {
    pub user: Address,
    pub before: Option<i64>,
    pub oid: u64,
    pub extra: Option<u64>,
    pub client: Client,
    pub builder: Option<Builder>,
    pub state: Option<Option<[u64; 16]>>,
    pub priority: Option<u64>,
}
include!("construct.rs");
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<BuilderShare>() == 32 && size_of::<Builder>() == 56);
    assert!(size_of::<Result<u64, Error>>() == 112);
    assert!(size_of::<Order>() == 0x110 && offset_of!(Order, side) == 0xd2);
    assert!(offset_of!(Order, builder) == 0x78 && offset_of!(Order, oid) == 0xf0);
    assert!(size_of::<Context>() == 96);
    assert!(size_of::<Record>() == 0x120 && offset_of!(Record, priority) == 0x20);
    assert!(offset_of!(Record, builder) == 0xb8 && offset_of!(Record, user) == 0xf8);
};
#[cfg(model)]
include!("fixtures.rs");
#[inline(never)]
pub fn ordinary(c: &Context) -> [Record; 2] {
    pair::<0>(c)
}
#[inline(never)]
pub fn shifted(c: &Context) -> [Record; 2] {
    pair::<1>(c)
}
