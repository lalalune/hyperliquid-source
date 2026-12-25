//! Protected data and queries of the reads.
use l1::{Address, Chain, ClosedInfo, Error, Named};
use std::{hint::black_box, sync::LazyLock};

/// Forced after a read that waited and held for more than three seconds. Its own module makes it its own codegen unit.
pub static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

/// 0x470-byte state: the chain box sits at +0x450.
#[repr(C)]
pub struct State {
    pub opaque: [u64; 138],
    pub chain: Box<Chain>,
    pub tail: [u64; 3],
}
/// Query by DEX name and user, 0x30 bytes.
pub struct DexUser {
    pub dex: String,
    pub user: Address,
}
/// 0xa8-byte row of the frontend order list.
pub struct Order {
    pub coin: String,
    pub trigger: String,
    pub children: Vec<Order>,
    pub kind: String,
    pub rest: [u64; 9],
}
/// Reply of 0x2a3ceb0. The order is fixed by hand; see the README.
#[repr(C)]
pub struct OutcomeName {
    pub named: Option<Named>,
    pub settled: Option<u64>,
}

/// Reply of 0x2a3a2c0.
#[repr(C)]
pub struct ClosedReply {
    pub info: Option<ClosedInfo>,
    pub id: u64,
}

/// 0x2b7c4b0
#[inline(never)]
pub fn orders(chain: &Chain, dex: &str, user: &Address, limit: usize, front: bool) -> Result<Vec<Order>, Error> {
    black_box((chain, dex, user, limit, front));
    assert!(black_box(true));
    black_box(None).unwrap()
}
/// Refuses a name of more than 100 bytes.
pub fn valid(name: String) -> Result<String, Error> {
    if name.len() > 100 { Err(Error::NameTooLong) } else { Ok(name) }
}
