#![forbid(unsafe_code)]

use std::any::Any;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

/// Clean-room reconstruction of the 632-byte (`0x278`) paired risk state record dropped in
/// node #115 `.text` FDEs `0x59cf230` (266 B) and `0x2775be0` (185 B).
///
/// Each 288-byte (`0x120`) `RiskHalf` holds a `MidBlock` whose drop order frees `ov` (`+0xb8`)
/// before inspecting the `Option<TwoVar>` tag (`+0x30`, `None == 2`) and inner `ov` (`+0x58`).
#[repr(C)]
pub struct VecWrap {
    pub v: Vec<[u64; 4]>,
    pub extra: [u64; 4],
}

#[repr(C)]
pub struct PayloadA {
    pub p0: [u64; 4],
    pub ov: Option<VecWrap>,
    pub p1: [u64; 5],
}

#[repr(C)]
pub struct PayloadB {
    pub a: u64,
    pub b: [u32; 6],
    pub ov: Option<VecWrap>,
    pub c: [u64; 5],
}

pub enum TwoVar {
    V0(PayloadA),
    V1(PayloadB),
}

pub struct MidBlock {
    pub ov: Option<VecWrap>,
    pub en: Option<TwoVar>,
}

#[repr(C)]
pub struct RiskHalf {
    pub p0: [u64; 6],
    pub mid: MidBlock,
    pub p1: [u64; 6],
}

#[repr(C)]
pub struct RiskPair632 {
    pub sides: [RiskHalf; 2],
    pub tail: [u64; 7],
}

#[cfg(not(feature = "pair-only"))]
#[inline(never)]
pub fn mk_into_iter_drop(x: std::vec::IntoIter<RiskPair632>) -> Box<dyn Any> {
    Box::new(x)
}

#[cfg(feature = "pair-only")]
#[inline(never)]
pub fn mk_pair_drop(x: RiskPair632) -> Box<dyn Any> {
    Box::new(x)
}

fn main() {
    #[cfg(not(feature = "pair-only"))]
    black_box(mk_into_iter_drop as fn(std::vec::IntoIter<RiskPair632>) -> Box<dyn Any>);
    #[cfg(feature = "pair-only")]
    black_box(mk_pair_drop as fn(RiskPair632) -> Box<dyn Any>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn make_half(v0: bool, with_outer: bool) -> RiskHalf {
        let inner = if v0 {
            Some(TwoVar::V0(PayloadA {
                p0: [1; 4],
                ov: Some(VecWrap { v: vec![[1, 2, 3, 4]], extra: [5; 4] }),
                p1: [2; 5],
            }))
        } else {
            Some(TwoVar::V1(PayloadB {
                a: 9,
                b: [3; 6],
                ov: None,
                c: [4; 5],
            }))
        };
        RiskHalf {
            p0: [0; 6],
            mid: MidBlock {
                ov: with_outer.then(|| VecWrap { v: vec![[8; 4]; 2], extra: [0; 4] }),
                en: inner,
            },
            p1: [0; 6],
        }
    }

    #[test]
    fn risk_pair632_layout_matches_node115_offsets() {
        assert_eq!(size_of::<RiskHalf>(), 0x120);
        assert_eq!(size_of::<RiskPair632>(), 0x278);
        assert_eq!(offset_of!(RiskPair632, sides), 0x0);
        assert_eq!(offset_of!(RiskPair632, tail), 0x240);
        assert_eq!(offset_of!(RiskHalf, mid), 0x30);
    }

    #[test]
    fn risk_pair632_and_into_iter_drop_all_variants() {
        let pair = RiskPair632 {
            sides: [make_half(true, true), make_half(false, false)],
            tail: [7; 7],
        };
        let empty_pair = RiskPair632 {
            sides: [
                RiskHalf { p0: [0; 6], mid: MidBlock { ov: None, en: None }, p1: [0; 6] },
                RiskHalf { p0: [0; 6], mid: MidBlock { ov: None, en: None }, p1: [0; 6] },
            ],
            tail: [0; 7],
        };
        drop(vec![pair, empty_pair].into_iter());
    }
}
