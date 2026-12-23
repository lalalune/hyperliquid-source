//! Stand-in for the delegated total at 0x4221a90 (rebuilt in RE-008-node115-staking-identity-batch-5).
//! It lives in its own crate so that the summary calls it through the GOT, as #115 does
//! (slot 0x64e7980). Its body is not compared here.
#![allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address(pub [u8; 20]);
pub struct Delegations { pub raw: [u64; 4] }
#[unsafe(no_mangle)]
pub fn delegated_wei(d: &Delegations, user: &Address) -> u64 { d.raw[0] + user.0[0] as u64 }
