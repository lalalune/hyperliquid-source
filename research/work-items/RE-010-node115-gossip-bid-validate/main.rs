#![allow(dead_code)]
//! RE-010 (issue 3924): the 343-byte gossip priority bid validator. Node 115 has three
//! instances: 0x285d2e0 (direct router), 0x5344330 and 0x5344490 (timed routers). They differ
//! only in the bid continuation they call (0x2c32660, 0x5575080, 0x5575380), modelled here
//! by a const generic over three distinct inline(never) continuations.
//! Layout model: ActionError and Success follow RE-010-node115-fallible-handlers. Overflow
//! follows RE-010-node115-evm-handlers ([u8; 6] stand-in for the six bytes that the
//! max-gas path stores as zero). The Rust names and the spelling of the length check are local choices.
use std::hint::black_box;
use std::mem::MaybeUninit;
use std::net::Ipv4Addr;

#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    BadIp = 0xbe,
    Overflow(MaybeUninit<[u8; 6]>, u64) = 0x154,
    IpTooLong(*const String) = 0x158,
    Other([u128; 6]) = 417,
}

// Retain the 15 success tags and 16-byte alignment for the Result niche.
#[repr(u8)]
pub enum Success {
    A0([u128; 7]) = 0,
    A1 = 1,
    A2 = 2,
    A3 = 3,
    A4 = 4,
    A5 = 5,
    A6 = 6,
    A7 = 7,
    A8 = 8,
    A9 = 9,
    A10 = 10,
    A11 = 11,
    A12 = 12,
    A13 = 13,
    Unit = 14,
}
pub type ActionResultWrap = Result<Success, ActionError>;

pub struct User(pub [u8; 20]);
pub struct Exchange(pub [u64; 4]);

/// Fields read by the validator: max gas at +0, IPv4 text at +0x10, slot index at +0x28.
pub struct GossipBid {
    pub max_gas: Option<u64>,
    pub ip: String,
    pub index: u64,
}

const LIMIT: u64 = u64::MAX / 20;

#[inline(never)]
fn bid<const N: usize>(
    e: &mut Exchange,
    u: &User,
    ip: Ipv4Addr,
    index: u64,
    max_gas: Option<u64>,
) -> Result<(), ActionError> {
    black_box((N, e, u, ip, index, max_gas));
    black_box(Ok(()))
}

#[inline(never)]
pub fn validate<const N: usize>(a: &GossipBid, u: &User, e: &mut Exchange) -> ActionResultWrap {
    if a.index < LIMIT {
        if a.max_gas.filter(|g| *g >= LIMIT).is_some() {
            return Err(ActionError::Overflow(MaybeUninit::new([0; 6]), 1));
        }
        if a.ip.len().min(16) == 16 {
            return Err(ActionError::IpTooLong(&a.ip));
        }
        let Ok(ip) = a.ip.parse::<Ipv4Addr>() else {
            return Err(ActionError::BadIp);
        };
        bid::<N>(e, u, ip, a.index, a.max_gas)?;
        Ok(Success::Unit)
    } else {
        Err(ActionError::Overflow(MaybeUninit::uninit(), a.index))
    }
}

fn main() {
    black_box(validate::<0> as *const ());
    black_box(validate::<1> as *const ());
    black_box(validate::<2> as *const ());
}
