use std::collections::{BTreeMap, VecDeque};
#[repr(C)]
pub struct Writer {
    prefix: [u8; 11],
    flag: u8,
}
type Output = [u64; 3];

unsafe extern "Rust" {
    safe fn write_str(w: &mut Writer, key: &str) -> (u64, u64);
    safe fn write_map(out: &mut Output, w: &mut Writer, m: &Pairs<'_>);
}
#[inline(never)]
fn key(w: &mut Writer, k: &str) -> (u64, u64) {
    write_str(w, k)
}
#[inline(never)]
fn value(out: &mut Output, w: &mut Writer, m: &Pairs<'_>) {
    write_map(out, w, m)
}
// Retain a general string writer across the specialized field call.
#[no_mangle]
pub fn field(w: &mut Writer, name: &str) -> (u64, u64) {
    key(w, name)
}
use bridge::{
    tracker_field::{TrackerField, TrackerWriter},
    BridgeRequestKey as Key,
};
pub type Entry = (Key, [u8; 12]);
pub enum Storage {
    Flat(VecDeque<Entry>),
    Tree(BTreeMap<Key, [u8; 12]>),
}
pub struct Pairs<'a>(pub Items<'a>);
pub enum Items<'a> {
    Flat(std::collections::vec_deque::Iter<'a, Entry>),
    Tree(std::collections::btree_map::Iter<'a, Key, [u8; 12]>),
}
impl TrackerWriter for Writer {
    type Map = Storage;
    fn mode(&self) -> u8 {
        self.flag
    }
    fn write_key(&mut self, name: &'static str) -> (u64, u64) {
        key(self, name)
    }
    fn write_map(&mut self, out: &mut Output, m: &Storage) {
        let state = match m {
            Storage::Flat(q) => Items::Flat(q.iter()),
            Storage::Tree(t) => Items::Tree(t.iter()),
        };
        value(out, self, &Pairs(state));
    }
}
#[no_mangle]
pub fn finished(out: &mut Output, w: &mut Writer, m: &Storage) {
    TrackerField::FinishedWithdrawalToTime.write(out, w, m)
}
