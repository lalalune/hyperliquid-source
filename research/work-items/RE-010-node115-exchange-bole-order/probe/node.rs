//! Types and the order entry point that live outside the crate of the rebuilt body.
#[derive(Clone, Copy)]
pub struct Time(pub u32, pub u32, pub u32);

#[derive(Clone, Copy)]
pub struct Address(pub [u8; 20]);

#[derive(Clone, Copy)]
pub enum Side {
    Ask,
    Bid,
}

/// Only the discriminant of the last variant is observed.
#[repr(C, u64)]
#[derive(Clone, Copy)]
pub enum Kind {
    A([u64; 16]),
    B,
    C,
}

#[repr(C)]
pub struct OrderInfo {
    pub a: Option<(u64, u64)>,
    pub b: Option<u64>,
    pub c: Option<u64>,
    pub kind: Kind,
    pub e: Option<(String, [u64; 4])>,
    pub oid: u64,
    pub user: Address,
    pub client_id: Option<[u8; 16]>,
}

#[repr(C)]
pub struct Placed {
    pub head: Option<[u64; 77]>,
    pub unused: u64,
    pub tail: [u64; 2],
}

#[repr(C)]
pub struct Token {
    pub a: [u64; 10],
    pub spots: Vec<u64>,
    pub b: [u64; 30],
}

#[repr(C)]
pub struct Spot {
    pub base: u64,
    pub quote: u64,
    pub rest: [u64; 2],
}

#[repr(C)]
pub struct SpotMeta {
    pub spots: Vec<Spot>,
    pub tokens: Vec<Token>,
}

/// Stand-in for the callee behind the slot 0x64e7f30.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
#[track_caller]
pub fn place_order(
    spot: usize,
    time: Time,
    side: Side,
    limit: u64,
    size: u64,
    infos: [OrderInfo; 2],
    meta: &SpotMeta,
) -> Option<Placed> {
    let caller = std::panic::Location::caller();
    std::hint::black_box((spot, &time, side as u8, limit, size, &infos, meta, caller));
    None
}
