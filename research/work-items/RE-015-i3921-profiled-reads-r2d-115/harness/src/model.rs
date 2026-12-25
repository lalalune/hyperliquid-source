//! Protected data and replies. Only sizes, offsets, alignment and ownership are modeled; the readers are placeholders.
use sampler::Address;
use std::{hint::black_box, sync::{Arc, LazyLock}};

/// Forced after a read that waited and held for more than three seconds. Its own module makes it its own codegen unit.
pub static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

/// 0x470-byte state: the chain box sits at +0x450.
#[repr(C)]
pub struct State {
    pub opaque: [u64; 138],
    pub chain: Box<Chain>,
    pub tail: [u64; 3],
}
#[repr(C)]
pub struct Chain {
    pub pad0: [u8; 0x60],
    pub time: sampler::Time,
    pub pad1: [u8; 0x14],
    pub native: Option<usize>,
    pub spot: sampler::Spot,
    pub pad2: [u8; 0x18f8 - 0xc0],
    pub staking: sampler::Staking,
    pub pad3: [u8; 0x4570 - 0x18f8 - 0x100],
    pub auction: sampler::Auction,
    pub pad4: [u8; 0x4b38 - 0x45b0],
    pub fees: [u64; 4],
}
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Chain, native) == 0x80 && offset_of!(Chain, spot) == 0x90 && offset_of!(Chain, staking) == 0x18f8);
    assert!(offset_of!(Chain, time) == 0x60 && offset_of!(Chain, auction) == 0x4570 && offset_of!(Chain, fees) == 0x4b38);
};
/// 0xd8-byte row; its owned parts follow the release at 0x2311400.
#[repr(C)]
pub struct DeployState {
    pub head: [u64; 2],
    pub name: String,
    pub plain: u64,
    pub a: Vec<u64>,
    pub b: Vec<u8>,
    pub c: Vec<[u64; 4]>,
    pub d: Vec<[u64; 2]>,
    pub e: Vec<sampler::Address>,
    pub full: Option<String>,
    pub tail: [u64; 3],
}
const _: () = assert!(size_of::<DeployState>() == 0xd8);
/// The 8-byte state read by 0x2a59e90.
pub struct Shared(pub Arc<sampler::Tables>);

#[repr(C)]
pub struct Schedule {
    pub vip: Vec<[u64; 5]>,
    pub maker: Vec<[u64; 2]>,
    pub staking: Vec<[u64; 2]>,
}
/// 0x40-byte request, taken by value. The release at 0x29ec020 frees the destination first although the name lies at +0,
/// so the fields are declared in this order and the compiler places them.
pub struct Request {
    pub destination: Destination,
    pub name: String,
    pub flag: bool,
}
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Request, name) == 0 && offset_of!(Request, destination) == 0x18 && offset_of!(Request, flag) == 0x38);
};
#[repr(C)]
pub struct Destination {
    pub place: Place,
    pub rest: u64,
}
pub enum Place {
    First,
    Second,
    Named(String),
}
