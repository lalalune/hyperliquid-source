//! A map from a number to a 48-byte value that holds a map of users and a time.
use crate::l1_map::L1Map;
use std::num::NonZeroI32;

/// The layout of chrono's NaiveDateTime.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Time(pub NonZeroI32, pub u32, pub u32);
pub type Address = [u8; 20];

/// 48 bytes: the map at +0, the time at +0x20 and a number at +0x2c, as the recorder at 0x5a718e0 writes them.
#[repr(C)]
pub struct Round {
    pub users: L1Map<Address, Time>,
    pub at: Time,
    pub id: u32,
}

/// What the predicate reads and writes: five references.
pub struct Scan<'a> {
    pub now: &'a Time,
    pub input: &'a u64,
    pub limit: &'a f64,
    pub seen: &'a mut L1Map<Address, u64>,
    pub done: &'a mut u64,
}

/// Stand-in for the predicate (0x57d4af0, inlined into 0x514ef40). Only its environment is evidence.
#[inline(never)]
fn keep(scan: &mut Scan, number: &u64, round: &mut Round) -> bool {
    *scan.done += 1;
    round.at.1 > scan.now.1 || *number > *scan.input || *scan.limit > 1.0 || matches!(scan.seen, L1Map::Large(_))
}

#[inline(never)]
pub fn retain(rounds: &mut L1Map<u64, Round>, mut scan: Scan) {
    rounds.retain(move |number, round| keep(&mut scan, number, round));
}
