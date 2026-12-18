//! Per-user spot event emission. External calls are ABI boundaries only.
#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
type User = [u8; 20];
enum Map {
    Small(VecDeque<(User, u64)>),
    Large(BTreeMap<User, u64>),
}
enum Iter {
    Small(vec_deque::IntoIter<(User, u64)>),
    Large(btree_map::IntoIter<User, u64>),
}
impl IntoIterator for Map {
    type Item = (User, u64);
    type IntoIter = Iter;
    fn into_iter(self) -> Iter {
        match self {
            Self::Small(x) => Iter::Small(x.into_iter()),
            Self::Large(x) => Iter::Large(x.into_iter()),
        }
    }
}
impl Iterator for Iter {
    type Item = (User, u64);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Large(x) => x.next(),
            Self::Small(x) => x.next(),
        }
    }
}
#[repr(C)]
pub struct State {
    pad: [u8; 0x478],
    sink: Option<Sink>,
    pad2: [u8; 0xb50 - 0x478 - size_of::<Option<Sink>>()],
    header: [u64; 3],
    delay: bool,
}
struct Sink {
    file: String,
}
#[repr(C)]
pub struct Input<'a> {
    value: u64,
    rate: f64,
    amounts: Map,
    meta: &'a [usize; 6],
    pair: usize,
    extra: u64,
    time: [u32; 3],
}
#[repr(C)]
struct Event {
    head: [u64; 4],
    a: String,
    b: String,
    c: Option<String>,
    rest: [u64; 23],
}
#[repr(C)]
struct Output([u64; 37]);
#[repr(C)]
struct Row(User, Output);
// Model the out-of-crate functions without executing node code.
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn build(
        time: &[u32; 3],
        pair: usize,
        value: u64,
        amount: u64,
        price: f64,
        extra: u64,
        meta: &[usize; 6],
    ) -> Event;
    safe fn write_log();
    safe fn now() -> [u32; 3];
    safe fn convert(event: &Event) -> Output;
}
// Local, potentially unwinding send boundary. No serializer or I/O implementation.
#[cfg(not(test))]
#[inline(never)]
fn send(sink: &mut Sink, delay: bool, now: &[u32; 3], row: Row, header: &[u64; 3]) {
    write_log();
    std::hint::black_box((sink, delay, now, row, header));
}
#[cfg(test)]
use controls::{build, convert, now, send};
#[cfg(test)]
mod controls;
#[unsafe(no_mangle)]
pub fn emit(s: &mut State, x: Input) {
    if let Some(sink) = &mut s.sink {
        let pair = x.pair;
        let value = x.value;
        let rate = x.rate;
        let extra = x.extra;
        let meta = x.meta;
        let time = &x.time;
        for (user, amount) in x.amounts {
            let e = build(time, pair, value, amount, rate, extra, meta);
            let d = s.delay;
            let t = now();
            send(sink, d, &t, Row(user, convert(&e)), &{ s.header });
        }
    }
}
