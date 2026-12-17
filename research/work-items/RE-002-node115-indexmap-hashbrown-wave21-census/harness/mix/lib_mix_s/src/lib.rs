#![forbid(unsafe_code)]
#![allow(dead_code)]
// Program "mix_s": foldhash maps, inserts and one re-ordering.
include!("../../common/types.rs");
use foldhash::fast::RandomState as S;

pub fn run_all(x: &[u8]) -> usize {
    let n = x.len() as u64;
    exs1::<FB<20>, [u32; 8], S>(n);
    exs1::<FB<20>, W<4>, S>(n);
    exs1::<FB<20>, [u8; 20], S>(n);
    0
}
