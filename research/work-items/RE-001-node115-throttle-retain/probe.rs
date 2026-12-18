#![allow(dead_code)]
extern crate keys;
use chrono::NaiveDateTime as Time;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    hint::black_box,
};
type Key = [u8; 32];
type Diagnostic = keys::Diagnostic;
#[repr(C)]
pub struct Value {
    field: u64,
    tags: BTreeSet<u8>,
    at: Time,
    opaque: [u8; 12],
    sent: bool,
}
type Entry = (Key, Value);
enum Map {
    Flat(VecDeque<Entry>),
    Tree(BTreeMap<Key, Value>),
}
impl Map {
    fn retain(&mut self, mut f: impl FnMut(&Key, &mut Value) -> bool) {
        match self {
            Map::Flat(q) => q.retain_mut(|(k, v)| f(k, v)),
            Map::Tree(t) => t.retain(f),
        }
    }
}
#[inline(never)]
fn prune(m: &mut Map, now: Time, out: &mut Vec<Diagnostic>) {
    #[cfg_attr(not(plain), inline)]
    fn deadline(t: Time) -> Time {
        support::add_seconds(&t, 30.0)
    }
    m.retain(|k, v| {
        let t = v.at;
        if now > deadline(t) {
            if v.sent {
                out.push((*k, v.field));
            }
            false
        } else {
            true
        }
    });
}
fn main() {
    black_box(prune as *const ());
    black_box(std::ptr::drop_in_place::<BTreeSet<u8>> as *const ());
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Diagnostic>() == 40);
    assert!(size_of::<Entry>() == 96);
    assert!(offset_of!(Entry, 1) == 32);
    assert!(offset_of!(Value, tags) == 8);
    assert!(offset_of!(Value, at) == 32);
    assert!(offset_of!(Value, sent) == 56);
};
