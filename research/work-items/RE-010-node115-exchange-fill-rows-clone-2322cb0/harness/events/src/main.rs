//! Two users of a copy of fill rows. The node has two callers as well; what they do here is a stand-in.
#![allow(dead_code)]
use fills::Trade;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

pub enum Event {
    Number(u64),
    Rows(Vec<Trade>),
}
pub struct Fill(pub Vec<Trade>, pub u64);

#[inline(never)]
pub fn sum(x: Fill, on: bool, out: &mut Vec<Event>) -> u64 {
    if on {
        out.push(Event::Rows(x.0.clone()));
    }
    black_box(&x.0).len() as u64 + x.1
}
#[inline(never)]
pub fn product(x: Fill, on: bool, out: &mut Vec<Event>) -> u64 {
    if on {
        out.push(Event::Rows(x.0.clone()));
    }
    black_box(&x.0).len() as u64 * x.1
}
fn main() {
    black_box((sum as fn(_, _, _) -> _, product as fn(_, _, _) -> _));
}
