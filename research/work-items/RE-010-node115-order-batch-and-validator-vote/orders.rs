//! Handler that passes a clone of a row batch on and replies with one result per row.
#![allow(dead_code)]
mod types;
use std::hint::black_box as b;
use types::*;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone)]
#[repr(C, u8)]
pub enum Kind {
    A(u8),
    B(u8),
}
#[derive(Clone)]
#[repr(C)]
pub struct Row {
    words: [u64; 4],
    number: u32,
    id: Option<[u8; 16]>,
    kind: Kind,
}
/// Field order as in the node's clone. rustc places `pair` last.
pub struct Request {
    rows: Vec<Row>,
    pair: (u32, u32),
    extra: Option<Extra>,
}
pub struct Extra {
    word: u64,
    list: Vec<[u64; 4]>,
    user: User,
}
pub struct State([u64; 8]);

const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(Row, id) == 0x24 && at!(Row, kind) == 0x35 && size_of::<Row>() == 0x38);
    assert!(at!(Request, rows) == 0 && at!(Request, extra) == 0x18 && at!(Request, pair) == 0x50);
    assert!(at!(Extra, list) == 0 && at!(Extra, word) == 0x18 && at!(Extra, user) == 0x20);
    assert!(size_of::<Request>() == 0x58);
};

/// The direct copy does not check the size for overflow; the other two do.
#[inline]
fn copy<T: Clone>(v: &Vec<T>) -> Vec<T> {
    if cfg!(direct) { v[..v.len()].to_vec() } else { v.clone() }
}
impl Clone for Extra {
    #[inline]
    fn clone(&self) -> Self {
        Extra { word: self.word, list: copy(&self.list), user: self.user }
    }
}
impl Clone for Request {
    #[inline]
    fn clone(&self) -> Self {
        Request { rows: copy(&self.rows), pair: self.pair, extra: self.extra.clone() }
    }
}

/// Stand-in for a callee outside this comparison.
#[inline(never)]
pub fn inner(s: &mut State, caller: &User, mut v: Request) -> Vec<Check> {
    b((s, caller, &mut v));
    b(Vec::new())
}

pub fn orders(v: &Request, caller: &User, s: &mut State) -> Reply {
    let results = inner(s, caller, v.clone());
    Ok(Resp::Rows(results))
}

fn main() {
    b(orders as *const ());
}
