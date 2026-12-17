#![forbid(unsafe_code)]
#![allow(dead_code)]
// Program "mix_t": foldhash maps, inserts and value-filling entry.
include!("../../common/types.rs");
use foldhash::fast::RandomState as S;

pub fn run_all(x: &[u8]) -> usize {
    let n = x.len() as u64;
    exf::<FB<20>, W<4>, S>(n);
    exf::<FB<20>, VN<23>, S>(n);
    exf::<FB<20>, VOD<7>, S>(n);
    0
}
