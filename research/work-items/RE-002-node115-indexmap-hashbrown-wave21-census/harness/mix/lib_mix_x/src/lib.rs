#![forbid(unsafe_code)]
#![allow(dead_code)]
// Program "mix_x": foldhash maps, core shape.
include!("../../common/types.rs");
use foldhash::fast::RandomState as S;

pub fn run_all(x: &[u8]) -> usize {
    let n = x.len() as u64;
    exi::<u64, [u8; 16], S>(n);
    exi::<u64, V32n3, S>(n);
    exi::<u64, V32n3r, S>(n);
    exi::<u64, V32q2, S>(n);
    exi::<u64, V32e, S>(n);
    exi::<FB<16>, u64, S>(n);
    exi::<u64, W<7>, S>(n);
    exi::<FB<20>, V64b, S>(n);
    exi::<FB<20>, W<4>, S>(n);
    exi::<u64, VZ<6>, S>(n);
    exi::<FB<20>, VN<23>, S>(n);
    exi::<FB<20>, VT<27>, S>(n);
    exi::<FB<20>, W<3>, S>(n);
    exi::<FB<20>, VS<7>, S>(n);
    exi::<FB<20>, VO<7>, S>(n);
    exi::<FB<20>, VO<12>, S>(n);
    exi::<FB<20>, VS<12>, S>(n);
    exi::<FB<20>, VS<13>, S>(n);
    exi::<FB<20>, VO<13>, S>(n);
    exi::<FS<16>, u64, S>(n);
    exi::<FB<20>, [u32; 8], S>(n);
    exi::<FB<20>, VTB<26>, S>(n);
    exi::<FB<20>, VV<7>, S>(n);
    exi::<FB<20>, VOV<7>, S>(n);
    exi::<FB<20>, VV<12>, S>(n);
    exi::<FB<20>, VOV<12>, S>(n);
    exi::<FB<20>, VV<13>, S>(n);
    exi::<FB<20>, VOV<13>, S>(n);
    exi::<FB<20>, Vec<String>, S>(n);
    exi::<FB<20>, VD<7>, S>(n);
    exi::<FB<20>, VOD<7>, S>(n);
    exi::<FB<20>, VD<12>, S>(n);
    exi::<FB<20>, VOD<12>, S>(n);
    exi::<FB<20>, VD<13>, S>(n);
    exi::<FB<20>, VOD<13>, S>(n);
    exi::<FB<20>, Vec<BD>, S>(n);
    exi::<FB<20>, VTD<25>, S>(n);
    0
}
