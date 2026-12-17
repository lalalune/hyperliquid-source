//! Upstream crate of the model: types, the map sort and the log. MIT. Names are descriptive.
use std::hint::black_box;
pub type Address = [u8; 20];
/// Sorts entries by key. The library's merge sort is instantiated here and shared.
pub fn order<K: Ord, V>(entries: &mut [(K, V)]) {
    entries.sort_by(|a, b| a.0.cmp(&b.0));
}
/// Instantiates the sort.
#[inline(never)]
pub fn order_ips(entries: &mut [(Address, std::net::Ipv4Addr)]) {
    order(entries)
}
/// Options of one log call.
#[repr(C)]
#[derive(Default)]
pub struct Level(Option<&'static str>, pub bool, bool, bool, bool, bool, bool);
/// Stand-in for the log sink.
#[inline(never)]
pub fn log(level: Level, message: std::fmt::Arguments, source: &std::panic::Location) {
    black_box((level, message, source));
}
