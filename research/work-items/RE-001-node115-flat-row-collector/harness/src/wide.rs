//! Rows of 112 bytes collected over a flat map: every input index yields a vector of rows.
use std::hint::black_box;
#[repr(u32)]
#[derive(Clone, Copy)]
pub enum Flag { A, B }
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Row(pub Flag, pub [u8; 68], pub [u64; 2], pub [u8; 20]);
#[inline(never)]
pub fn weight(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
/// Stand-in for the function that makes the rows of one index.
#[inline(never)]
pub fn rows(i: usize, ctx: &[u64; 4]) -> Vec<Row> {
    let f = if ctx[0] == 1 { Flag::A } else { Flag::B };
    let r = black_box(Row(f, [i as u8; 68], [ctx[1]; 2], [2; 20]));
    if r.2[0] == 77 { panic!("no rows") }
    black_box(Vec::new())
}
#[inline(never)]
pub fn produce(ix: Vec<usize>, ctx: [u64; 4]) -> Vec<Row> {
    ix.into_iter().flat_map(move |i| rows(i, &ctx)).collect()
}
