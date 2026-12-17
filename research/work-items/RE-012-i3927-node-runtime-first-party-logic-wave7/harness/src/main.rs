#![forbid(unsafe_code)]
use dep::{touch_arc_c, ArcPayloadC};
use std::any::Any;
use std::hint::black_box;
use std::sync::Arc;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// 1. 0x5a50710, 0x5638bd0, 0x2ab9810, 0x2c9d340 (4x166 B): OptStrVec72
pub struct BigNiche {
    pub v: Option<Vec<()>>,
    pub extra: [u64; 4],
}
impl Drop for BigNiche {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}
pub enum Vec72Niche {
    Pair(Vec<[u64; 9]>, Vec<[u64; 9]>),
    Other(BigNiche),
    BigBox(Box<[u8; 0x1830]>),
}
#[repr(C)]
pub struct PairStrVec72 {
    pub s: String,
    pub v: Vec72Niche,
}
pub enum OptStrVec72 {
    Some(PairStrVec72),
    U1,
    U2,
    U3,
    U4,
    U5,
}

// 2. 0x5a55320, 0x563e060, 0x2ca36b0, 0x2abf8d0 (4x117 B): OptVecElem88 (100% raw-equal)
#[repr(C)]
pub struct Elem88 {
    pub pad0: [u64; 3],
    pub s: String,
    pub pad1: [u64; 5],
}
pub enum OptVecElem88 {
    V(Vec<Elem88>),
    U1,
    U2,
}

// 3. 0x5a52810, 0x563c600, 0x2ca1190, 0x2abd220 (4x123 B): OptVecElem232 (100% raw-equal)
#[repr(C)]
pub struct Elem232 {
    pub pad0: [u64; 18],
    pub s: String,
    pub pad1: [u64; 8],
}
pub enum OptVecElem232 {
    V(Vec<Elem232>),
    U1,
    U2,
}

// 4. 0x5a54b40, 0x563d820 (2x145 B): OptVecElem168 (100% raw-equal)
pub enum EnumStr2 {
    S(String),
    U1,
    U2,
}
#[repr(C)]
pub struct Elem168 {
    pub pad0: [u64; 2],
    pub s1: String,
    pub pad1: [u64; 10],
    pub s2: EnumStr2,
    pub pad2: [u64; 3],
}
pub enum OptVecElem168 {
    V(Vec<Elem168>),
    U1,
    U2,
}

// 5. 0x5a557c0, 0x563e650, 0x2ca3b40 (3x82 B): OptPairOptStr (100% raw-equal)
#[repr(C)]
pub struct PairOptStr {
    pub a: Option<String>,
    pub pad: u64,
    pub b: Option<String>,
}
pub struct OptPairOptStr(pub Option<PairOptStr>);

// 6. 0x5a54100 (92 B): WrapVec432
pub struct Elem432 {
    pub s: [String; 17],
    pub pad: [u64; 3],
}
pub struct WrapVec432(pub Vec<Elem432>);

// 7. 0x5a55ef0 (94 B): WrapOptVec400
pub struct Elem400 {
    pub s: [String; 16],
    pub pad: [u64; 2],
}
pub struct WrapOptVec400(pub Option<Vec<Elem400>>);

// 8. 0x5a4c620 (188 B): EnumBoxArcVec
pub struct Unw400(pub [u64; 50]);
impl Drop for Unw400 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
pub enum EnumBoxArcVec {
    Boxed(Box<Unw400>),
    Shared(Arc<ArcPayloadC>),
    VecArm(Vec<Elem432>),
    Unit,
}

// 9. 0x5a55ca0 (60 B): PairUnw40
pub struct Unw40(pub [u64; 5]);
impl Drop for Unw40 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
pub struct UnwTail(pub [u64; 4]);
impl Drop for UnwTail {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
#[repr(C)]
pub struct PairUnw40 {
    pub a: Unw40,
    pub b: UnwTail,
}

// 10 & 11. 0x5a55590/0x563e5f0/0x2ca3a50/0x2abf9f0 (4x44 B) & 0x5a451c0/0x5a5aca0 (2x44 B): PadNicheVec48 & PadNicheVec40
pub struct Drop16(pub [u64; 2]);
impl Drop for Drop16 {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}
pub enum NicheVec48 {
    V(Vec<[u64; 6]>),
    Other(Drop16),
}
#[repr(C)]
pub struct PadNicheVec48 {
    pub pad: [u64; 2],
    pub inner: NicheVec48,
}
pub enum NicheVec40 {
    V(Vec<[u64; 5]>),
    Other(Drop16),
}
#[repr(C)]
pub struct PadNicheVec40 {
    pub pad: [u64; 2],
    pub inner: NicheVec40,
}

#[inline(never)] pub fn keep_opt_str_vec72(x: OptStrVec72) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_opt_vec_elem88(x: OptVecElem88) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_opt_vec_elem232(x: OptVecElem232) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_opt_vec_elem168(x: OptVecElem168) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_opt_pair_opt_str(x: OptPairOptStr) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_wrap_vec432(x: WrapVec432) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_box_slice432(x: Box<[Elem432]>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_vec432_b(x: Vec<Elem432>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_wrap_opt_vec400(x: WrapOptVec400) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_box_slice400(x: Box<[Elem400]>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_vec400_b(x: Vec<Elem400>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_enum_box_arc_vec(x: EnumBoxArcVec) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_pair_unw40(x: PairUnw40) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_pad_niche_vec48(x: PadNicheVec48) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] pub fn keep_pad_niche_vec40(x: PadNicheVec40) -> Box<dyn Any> { Box::new(x) }

fn main() {
    black_box(touch_arc_c as *const () as usize);
    black_box(keep_opt_str_vec72 as *const () as usize);
    black_box(keep_opt_vec_elem88 as *const () as usize);
    black_box(keep_opt_vec_elem232 as *const () as usize);
    black_box(keep_opt_vec_elem168 as *const () as usize);
    black_box(keep_opt_pair_opt_str as *const () as usize);
    black_box(keep_wrap_vec432 as *const () as usize);
    black_box(keep_box_slice432 as *const () as usize);
    black_box(keep_vec432_b as *const () as usize);
    black_box(keep_wrap_opt_vec400 as *const () as usize);
    black_box(keep_box_slice400 as *const () as usize);
    black_box(keep_vec400_b as *const () as usize);
    black_box(keep_enum_box_arc_vec as *const () as usize);
    black_box(keep_pair_unw40 as *const () as usize);
    black_box(keep_pad_niche_vec48 as *const () as usize);
    black_box(keep_pad_niche_vec40 as *const () as usize);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elem_strides_and_niche_sizes_match_target() {
        assert_eq!(std::mem::size_of::<Elem88>(), 0x58);
        assert_eq!(std::mem::size_of::<Elem232>(), 0xe8);
        assert_eq!(std::mem::size_of::<Elem168>(), 0xa8);
        assert_eq!(std::mem::size_of::<Elem432>(), 0x1b0);
        assert_eq!(std::mem::size_of::<Elem400>(), 0x190);
        assert_eq!(std::mem::size_of::<Unw400>(), 0x190);
        assert_eq!(std::mem::size_of::<Unw40>(), 0x28);
        assert_eq!(std::mem::size_of::<NicheVec48>(), 24);
        assert_eq!(std::mem::size_of::<NicheVec40>(), 24);
    }

    #[test]
    fn raw_equal_vec_and_pair_drops_execute_cleanly() {
        drop(keep_opt_vec_elem88(OptVecElem88::V(vec![Elem88 {
            pad0: [0; 3],
            s: String::from("a"),
            pad1: [0; 5],
        }])));
        drop(keep_opt_vec_elem88(OptVecElem88::U1));
        drop(keep_opt_vec_elem232(OptVecElem232::V(vec![Elem232 {
            pad0: [0; 18],
            s: String::from("b"),
            pad1: [0; 8],
        }])));
        drop(keep_opt_vec_elem168(OptVecElem168::V(vec![Elem168 {
            pad0: [0; 2],
            s1: String::from("c"),
            pad1: [0; 10],
            s2: EnumStr2::S(String::from("d")),
            pad2: [0; 3],
        }])));
        drop(keep_opt_pair_opt_str(OptPairOptStr(Some(PairOptStr {
            a: Some(String::from("e")),
            pad: 0,
            b: Some(String::from("f")),
        }))));
        drop(keep_opt_pair_opt_str(OptPairOptStr(None)));
    }

    #[test]
    fn composite_niche_and_enum_drops_execute_all_arms() {
        drop(keep_opt_str_vec72(OptStrVec72::Some(PairStrVec72 {
            s: String::from("k"),
            v: Vec72Niche::Pair(vec![[1; 9]], vec![[2; 9]]),
        })));
        drop(keep_opt_str_vec72(OptStrVec72::Some(PairStrVec72 {
            s: String::from("m"),
            v: Vec72Niche::BigBox(Box::new([0u8; 0x1830])),
        })));
        drop(keep_opt_str_vec72(OptStrVec72::U3));
        drop(keep_enum_box_arc_vec(EnumBoxArcVec::Boxed(Box::new(Unw400([0; 50])))));
        drop(keep_enum_box_arc_vec(EnumBoxArcVec::Shared(Arc::new(ArcPayloadC([0; 6])))));
        drop(keep_enum_box_arc_vec(EnumBoxArcVec::Unit));
        drop(keep_pair_unw40(PairUnw40 { a: Unw40([0; 5]), b: UnwTail([0; 4]) }));
        drop(keep_pad_niche_vec48(PadNicheVec48 { pad: [0; 2], inner: NicheVec48::V(vec![[0; 6]]) }));
        drop(keep_pad_niche_vec48(PadNicheVec48 { pad: [0; 2], inner: NicheVec48::Other(Drop16([0; 2])) }));
        drop(keep_pad_niche_vec40(PadNicheVec40 { pad: [0; 2], inner: NicheVec40::V(vec![[0; 5]]) }));
        drop(keep_pad_niche_vec40(PadNicheVec40 { pad: [0; 2], inner: NicheVec40::Other(Drop16([0; 2])) }));
    }
}
