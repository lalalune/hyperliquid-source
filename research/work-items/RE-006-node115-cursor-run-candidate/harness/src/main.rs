#![allow(dead_code)]
use std::hint::black_box;
use bcur::*;
#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub enum Kind {
    Named { s1: Option<String>, x: u64, s2: Option<String> },
    Anon,
}

pub struct A {
    pub kind: Kind,
    pub id: u64,
    pub rest: [u64; 3],
}

pub struct Ev {
    pub a: String,
    pub b: Vec<u64>,
    pub c: String,
    pub pad: [u64; (0x2c8 - 72) / 8],
}

#[repr(C)]
pub struct Ex {
    pub base: [u64; 16],
    pub spot: [u64; 8],
    pub pad1: [u8; 0x39d0 - 0xc0],
    pub n: u64,
    pub pad2: [u8; 0x3ad8 - 0x39d8],
    pub ctx: [u64; 4],
    pub pad3: [u8; 0x3ce8 - 0x3af8],
    pub w: [u64; 4],
}

pub mod ev {
    use super::*;
    #[inline(never)]
    pub fn with<F: FnOnce(&[u64; 4]) -> Result<(), Err>>(w: &[u64; 4], f: F) -> Result<(), Err> {
        black_box(w);
        f(w)
    }
    #[inline(never)]
    pub fn commit(events: Vec<Ev>, st: &mut Ex) {
        black_box((events, st));
    }
    #[inline(never)]
    pub fn sink(a: A, r: &u64, spot: &[u64; 8], base: &[u64; 16], out: &mut Vec<Ev>, n: u64, key: Key) -> Result<(), Err> {
        black_box((a, r, spot, base, out, n, key));
        black_box(Ok(()))
    }
}

pub mod cursor {
    use super::*;
    #[inline(never)]
    pub fn run(user: &User, a: A, st: &mut Ex) -> Result<(), Err> {
        let r = lookup(&st.spot, a.id, &st.ctx);
        let mut events = Vec::new();
        let w = &st.w;
        let n = st.n;
        let key = Key(*user);
        let spot = &st.spot;
        let base = &st.base;
        let out = &mut events;
        let res = ev::with(w, move |_w| ev::sink(a, r, spot, base, out, n, key));
        ev::commit(events, st);
        res
    }
}

fn main() {
    if let Some(st) = black_box(None::<&mut Ex>) {
        let a = A { kind: Kind::Anon, id: 3, rest: [0; 3] };
        let _ = black_box(cursor::run(black_box(&[1; 20]), a, st));
    }
}
