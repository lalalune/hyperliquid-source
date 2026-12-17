//! Start-fee-trial wrapper: refuse in mode 3 or when the user already has an entry, then start.
#![allow(dead_code, improper_ctypes)]
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type User = [u8; 20];
/// 112 bytes.
#[repr(u16)]
pub enum Error { Other([u128; 6]), Mode = 0x91, Started = 0xea, Last = 0x1a1 }
#[repr(u8)]
pub enum Resp { Wide([u128; 7]) = 0, Done = 0xe }

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Clock { date: i32, seconds: u32, nanos: u32 }
#[repr(C)]
pub struct Bucket { hash: u64, key: User, value: u32 }
/// An insertion-ordered map: entries, a hash table of indices, and two hash keys.
#[repr(C)]
pub struct Map { entries: Vec<Bucket>, table: [u64; 4], keys: [u64; 2] }
#[repr(C)]
pub struct State {
    p0: [u8; 0x60],
    clock: Clock,
    p1: [u8; 0x7d8 - 0x6c],
    trials: u64,
    p2: [u8; 0xb9a - 0x7e0],
    mode: u8,
    p3: [u8; 0x3c58 - 0xb9b],
    subs: u64,
    p4: [u8; 0x3ca0 - 0x3c60],
    map: Map,
}
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(State, mode) == 0xb9a && offset_of!(State, subs) == 0x3c58);
    assert!(offset_of!(State, map) == 0x3ca0 && offset_of!(Map, keys) == 0x38);
};

// Outside this comparison. The hash only reads the key, and does not keep its address.
#[inline(never)]
fn hash_key(k0: u64, k1: u64, user: &User) -> u64 {
    black_box(user.iter().fold(k0 ^ k1, |h, x| (h ^ u64::from(*x)).wrapping_mul(31)))
}
#[inline(never)]
fn find_index(map: &Map, hash: u64, user: &User) -> Option<usize> {
    black_box((map, hash, user));
    black_box(Some(1))
}
#[inline(never)]
fn master(subs: &u64, mut user: User) -> u64 {
    black_box((subs, &mut user));
    black_box(3)
}
unsafe extern "Rust" {
    fn start_trial(trials: &mut u64, user: &User, clock: Clock, action: &u64, master: u64) -> Result<(), Error>;
}

impl Map {
    #[inline]
    fn index_of(&self, key: &User) -> Option<usize> {
        match self.entries.as_slice() {
            [] => None,
            [x] => (*key == x.key).then_some(0),
            _ => find_index(self, hash_key(self.keys[0], self.keys[1], key), key),
        }
    }
}

/// In its own codegen unit, as a method of another module would be.
mod started {
    use super::*;
    pub fn has(s: &State, user: &User) -> bool {
        let user = *user;
        s.map.index_of(&user).is_some()
    }
}

#[inline(never)]
fn start_fee_trial(action: &u64, user: &User, s: &mut State) -> Result<Resp, Error> {
    if s.mode == 3 {
        return Err(Error::Mode);
    }
    if started::has(s, user) {
        return Err(Error::Started);
    }
    let master = master(&s.subs, *user);
    unsafe { start_trial(&mut s.trials, user, s.clock, action, master) }?;
    Ok(Resp::Done)
}

fn main() {
    black_box(start_fee_trial as *const ());
}
