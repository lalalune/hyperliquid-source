#![forbid(unsafe_code)]
#![allow(dead_code)]
// Program "mix_v": foldhash maps, core-level operations.
include!("../../common/types.rs");
use foldhash::fast::RandomState as S;

pub fn run_all(x: &[u8]) -> usize {
    let n = x.len() as u64;
    exc::<FB<20>, W<4>, S>(n);
    exc::<FB<20>, VOD<7>, S>(n);
    exc::<FB<20>, VN<23>, S>(n);
    exc::<FB<20>, [u8; 20], S>(n);
    exc::<FB<20>, u64, S>(n);
    exc::<FB<20>, W<3>, S>(n);
    exc::<FB<20>, VOV<7>, S>(n);
    exc::<u64, VZ<6>, S>(n);
    exc::<u64, W<4>, S>(n);
    exc::<u64, [u8; 32], S>(n);
    0
}
