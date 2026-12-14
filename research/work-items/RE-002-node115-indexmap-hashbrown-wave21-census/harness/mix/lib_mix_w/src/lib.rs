#![forbid(unsafe_code)]
#![allow(dead_code)]
// Program "mix_w": foldhash maps, all operations and one re-ordering.
include!("../../common/types.rs");
use foldhash::fast::RandomState as S;

pub fn run_all(x: &[u8]) -> usize {
    let n = x.len() as u64;
    exs::<FS<16>, u64, S>(n);
    exs::<FB<16>, u64, S>(n);
    exs::<FB<20>, W<4>, S>(n);
    exs::<FB<20>, W<3>, S>(n);
    exs::<FB<20>, [u8; 20], S>(n);
    exs::<FB<20>, Vec<String>, S>(n);
    0
}
