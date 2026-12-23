//! Stand-ins for the pending-send callees outside the l1 crate (GOT calls in the target).
use crate::err::L1Err;
use std::hint::black_box;

/// One entry of the list at +0x4450 (0x50 B).
#[repr(C)]
pub struct Item {
    pub _p: [u64; 6],
    pub token: u64,
    pub _q: [u64; 3],
}

#[repr(C)]
pub struct Ctx(pub [u64; 4]);
#[repr(C)]
pub struct Set(pub [u64; 4]);

#[derive(Debug)]
pub struct Amt {
    pub val: u64,
    pub token: u64,
    pub f: bool,
}

#[inline(never)]
pub fn value(item: &Item, ctx: &Ctx) -> Result<u64, L1Err> {
    if black_box(item.token) == ctx.0[0] { return Err(L1Err::Msg1(String::from("v"))); }
    Ok(black_box(item.token))
}

#[inline(never)]
pub fn contains(set: &Set, mut user: [u8; 20]) -> bool {
    black_box(&mut user);
    black_box(set.0[0] == user[0] as u64)
}

#[repr(C)]
pub struct Evm(pub [u64; 8]);

/// Account view (code hash at +0x28).
pub struct Info {
    pub balance: [u64; 4],
    pub nonce: u64,
    pub code_hash: Option<[u8; 32]>,
}

#[inline(never)]
pub fn account(evm: &Evm, addr: &[u8; 20]) -> Info {
    let h = black_box([addr[0]; 32]);
    Info { balance: black_box([evm.0[0]; 4]), nonce: black_box(1), code_hash: if black_box(evm.0[1]) == 0 { None } else { Some(h) } }
}
