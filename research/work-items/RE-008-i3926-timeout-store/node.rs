//! Node 115 timeout storage model with scripted admission and quorum outcomes. MIT.
use rules::*;
use std::hint::black_box;
use std::mem::{offset_of, size_of};

pub type Timeout = Signed<TimeoutBody>;
#[repr(C)]
pub struct Book {
    pub script: [u64; 18],
    pub timeouts: L1Map<Address, Timeout>,
    pub gap: [u64; 42],
    pub seen: L1Map<Address, u64>,
    pub tail: [u64; 39],
}
#[repr(C)]
pub struct State {
    pub prefix: [u64; 228],
    pub high_qc: Qc,
    pub validators: Book,
    pub round: u64,
}
const _: () = {
    assert!(size_of::<Timeout>() == 224);
    assert!(size_of::<(Address, Timeout)>() == 248);
    assert!(offset_of!(Timeout, body.high_qc.word30) == 0x30);
    assert!(offset_of!(Timeout, body.round) == 0x78);
    assert!(offset_of!(Timeout, body.address) == 0x80);
    assert!(offset_of!(State, high_qc) == 0x720);
    assert!(offset_of!(State, validators) == 0x788);
    assert!(offset_of!(State, validators.timeouts) == 0x818);
    assert!(offset_of!(State, validators.seen) == 0x988);
    assert!(offset_of!(State, round) == 0xae0);
    assert!(size_of::<Result<(), Error>>() == 72);
};
#[inline(never)]
fn admit(msg: Timeout, ctx: &Book) -> Result<Timeout, Error> {
    if black_box(ctx.script[0]) == 0 {
        Ok(msg)
    } else {
        Err(Error::V04)
    }
}
#[inline(never)]
fn advance(s: &mut State, round: u64) -> bool {
    if round < s.round {
        return false;
    }
    s.round = round.saturating_add(1);
    s.validators.timeouts = L1Map::default();
    true
}
#[inline(never)]
fn process_qc(s: &mut State, qc: Qc) -> bool {
    let round = qc.word30;
    if round > s.high_qc.word30 {
        s.high_qc = qc;
    }
    advance(s, round)
}
#[inline(never)]
fn check(s: &mut State) -> Result<(), Error> {
    s.validators.script[1] += 1;
    if black_box(s.validators.script[2]) == 0 {
        Ok(())
    } else {
        Err(Error::V05)
    }
}
#[inline(never)]
#[no_mangle]
pub fn receive(s: &mut State, msg: Timeout) -> Result<(), Error> {
    let who = msg.body.address;
    if let Some(prior) = s.validators.timeouts.get(&who) {
        if msg.body.high_qc.word30 <= prior.body.high_qc.word30 {
            return Ok(());
        }
    }
    let admitted = admit(msg, &s.validators)?;
    if process_qc(s, admitted.body.high_qc.clone()) {
        return Ok(());
    }
    let seen = s.validators.seen.entry(who).or_default();
    *seen = (*seen).max(s.round.min(admitted.body.round));
    put(&mut s.validators.timeouts, who, admitted);
    check(s)
}
pub fn retain() {
    black_box(receive as *const ());
}
#[inline(always)]
fn put(map: &mut L1Map<Address, Timeout>, key: Address, value: Timeout) -> Option<Timeout> {
    if let L1Map::Large(tree) = map {
        if tree.len() < 32 {
            *map = L1Map::Small(std::mem::take(tree).into_iter().collect());
        }
    }
    if let L1Map::Small(ring) = map {
        match ring.binary_search_by(|(k, _)| k.cmp(&key)) {
            Ok(i) => return Some(std::mem::replace(&mut ring[i].1, value)),
            Err(i) if ring.len() < 64 => {
                ring.insert(i, (key, value));
                return None;
            }
            Err(_) => *map = L1Map::Large(std::mem::take(ring).into_iter().collect()),
        }
    }
    let L1Map::Large(tree) = map else {
        unreachable!()
    };
    match tree.entry(key) {
        std::collections::btree_map::Entry::Occupied(mut e) => Some(e.insert(value)),
        std::collections::btree_map::Entry::Vacant(e) => {
            e.insert(value);
            None
        }
    }
}
#[cfg(test)]
mod cases;
