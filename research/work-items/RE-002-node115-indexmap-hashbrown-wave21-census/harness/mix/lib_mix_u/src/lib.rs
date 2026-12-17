#![forbid(unsafe_code)]
#![allow(dead_code)]
// Program "mix_u": foldhash maps, inserts and default-filling entry.
include!("../../common/types.rs");
use foldhash::fast::RandomState as S;

pub fn run_all(x: &[u8]) -> usize {
    let n = x.len() as u64;
    exe::<FB<20>, W<4>, S>(n);
    exe::<FB<20>, W<3>, S>(n);
    exe::<FB<20>, V64b, S>(n);
    exe::<FB<20>, VOD<7>, S>(n);
    exe::<FB<20>, VTD<25>, S>(n);
    0
}
