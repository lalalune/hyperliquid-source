use rayon::prelude::*;
use std::hint::black_box;

pub type Key = [u8; 20];

pub struct Row {
    pub key: Key,
    pub x: u64,
}

#[repr(C)]
pub struct State {
    _p0: [u8; 0x670],
    pub a: u64,
    _p1: [u8; 0x7c0 - 0x678],
    pub b: u64,
    _p2: [u8; 0x968 - 0x7c8],
    pub rows: Vec<Row>,
    _p3: [u8; 0xb9a - 0x980],
    pub flag: bool,
}

pub use outmap::Out;

pub mod dex {
    use super::*;
    #[inline(never)]
    pub fn wrapper(s: &mut State) -> Out {
        let a = &s.a;
        let b = &s.b;
        let flag = s.flag;
        let f = |r: &Row| if r.x > *a && r.x < *b && flag { Some((r.key, r.x)) } else { None };
        s.rows.par_iter().filter_map(|r| f(r)).collect()
    }
}
pub use dex::wrapper;

fn main() {
    let s: &mut State = black_box(Box::leak(unsafe { Box::new_zeroed().assume_init() }));
    println!("{}", wrapper(s).0.len());
}
