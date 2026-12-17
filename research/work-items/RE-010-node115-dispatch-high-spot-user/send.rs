#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box as b;
type User = [u8; 20];
type Record = [u64; 23];
#[repr(u16)]
enum Error {
    Other([u128; 6]),
    Blocked = 0x1c,
    Disabled = 0x108,
    Duplicate = 0x147,
    Unknown = 0x148,
    Last = 0x1a1,
}
#[repr(u8)]
enum Resp {
    Wide([u128; 7]),
    Done = 14,
}
type Reply = Result<Resp, Error>;
enum Map {
    Ring(VecDeque<(User, Record)>),
    Tree(BTreeMap<User, Record>),
}
const EXTRA: usize = if cfg!(recording) { 0xb70 } else { 0 };
#[repr(C)]
struct State {
    p0: [u8; 0x648],
    members: BTreeSet<User>,
    p1: [u8; 0xa18 + EXTRA - 0x648 - 24],
    rows: Map,
    p2: [u8; 0x42ac - 0xa18 - 32],
    disabled: bool,
}
#[inline(never)]
fn lookup(r: &VecDeque<(User, Record)>, key: &User) -> Result<usize, usize> {
    b((r, key));
    b(Err(0))
}
fn blocked(s: &State, user: User) -> bool {
    match &s.rows {
        Map::Tree(t) => t.get(&user).is_some(),
        Map::Ring(r) => lookup(r, &user).is_ok(),
    }
}
#[inline(never)]
fn add(t: &mut BTreeSet<User>, mut user: User) {
    b((t, &mut user));
}
#[inline(never)]
fn remove(t: &mut BTreeSet<User>, user: &User) {
    b((t, user));
}
fn send(mode: &bool, caller: User, s: &mut State) -> Reply {
    if blocked(s, caller) {
        return Err(Error::Blocked);
    }
    if s.disabled {
        return Err(Error::Disabled);
    }
    apply(mode, &caller, s)?;
    Ok(Resp::Done)
}
fn apply(mode: &bool, caller: &User, s: &mut State) -> Result<(), Error> {
    let on = if cfg!(inverted) { !*mode } else { *mode };
    let key = *caller;
    if s.members.contains(&key) {
        if on {
            return Err(Error::Duplicate);
        }
        remove(&mut s.members, &key);
    } else {
        if !on {
            return Err(Error::Unknown);
        }
        insert(&mut s.members, caller);
    }
    Ok(())
}
fn main() {
    b(send as *const ());
}

fn insert(t: &mut BTreeSet<User>, u: &User) {
    add(t, *u);
}

const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(State, members) == 0x648);
    assert!(at!(State, rows) == 0xa18 + EXTRA);
    assert!(at!(State, disabled) == 0x42ac + EXTRA);
    assert!(size_of::<Record>() == 184 && size_of::<Reply>() == 128);
};
