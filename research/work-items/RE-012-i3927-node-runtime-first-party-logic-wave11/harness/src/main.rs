#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::any::Any;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::marker::PhantomPinned;
use std::num::NonZeroU64;
use std::ptr::drop_in_place;
use std::sync::Arc;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

#[repr(u64)]
pub enum Niche2 {
    A = 0,
    B = 1,
}
#[repr(u64)]
pub enum Niche3 {
    A = 0,
    B = 1,
    C = 2,
}
#[repr(u64)]
pub enum Niche4 {
    A = 0,
    B = 1,
    C = 2,
    D = 3,
}
#[repr(u64)]
pub enum Niche5 {
    A = 0,
    B = 1,
    C = 2,
    D = 3,
    E = 4,
}
#[repr(u64)]
pub enum Niche6 {
    A = 0,
    B = 1,
    C = 2,
    D = 3,
    E = 4,
    F = 5,
}
#[repr(u64)]
pub enum Niche7 {
    A = 0,
    B = 1,
    C = 2,
    D = 3,
    E = 4,
    F = 5,
    G = 6,
}
#[repr(u64)]
pub enum Niche8 {
    A = 0,
    B = 1,
    C = 2,
    D = 3,
    E = 4,
    F = 5,
    G = 6,
    H = 7,
}

#[repr(C)]
pub struct UnwNicheOptVec<const ID: usize, const REST: usize> {
    pub _n: Option<Vec<()>>,
    pub _p: [u8; REST],
}
impl<const ID: usize, const REST: usize> Drop for UnwNicheOptVec<ID, REST> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box((ID, self));
    }
}

#[repr(C)]
pub struct UnwNicheNZ<const ID: usize, const REST: usize> {
    pub _n: NonZeroU64,
    pub _p: [u8; REST],
}
impl<const ID: usize, const REST: usize> Drop for UnwNicheNZ<ID, REST> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box((ID, self));
    }
}

#[repr(C)]
pub struct UnwNicheChar<const ID: usize, const REST: usize> {
    pub _n: char,
    pub _p0: u32,
    pub _p: [u8; REST],
}
impl<const ID: usize, const REST: usize> Drop for UnwNicheChar<ID, REST> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box((ID, self));
    }
}

#[repr(C)]
pub struct UnwNicheRank<const ID: usize, N, const REST: usize> {
    pub _n: N,
    pub _p: [u8; REST],
}
impl<const ID: usize, N, const REST: usize> Drop for UnwNicheRank<ID, N, REST> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box((ID, self));
    }
}

// 1. S185 (4 x 185 B = 740 B, ALL 4/4 = 100.00% raw-equal)
#[repr(C)]
pub struct Inner185 {
    pub _p0: [u64; 4],
    pub opt: Option<Vec<[u8; 32]>>,
    pub _p1: [u64; 8],
}
#[repr(u32)]
pub enum Outer185 {
    A(Inner185) = 0,
    B(Inner185) = 1,
}
#[repr(C, align(16))]
pub struct Hdr30A16 {
    pub n: Niche2,
    pub _p: [u64; 5],
}
#[repr(C, align(16))]
pub struct OptOuter185A16(pub Option<Outer185>);
#[repr(C)]
pub struct Tail68 {
    pub _p: u64,
    pub opt: Option<Vec<[u8; 32]>>,
    pub _tail: [u64; 9],
}
pub struct S185Half {
    pub _hdr: Hdr30A16,
    pub tail: Tail68,
    pub e: OptOuter185A16,
    pub _pad8: u64,
}
pub struct S185(pub [S185Half; 2]);

// 2. S998 (4 x 998 B = 3,992 B) & 3. S313 (4 x 313 B = 1,252 B)
#[repr(C)]
pub struct MedElem<const ID: usize, const REST: usize> {
    pub s1: String,
    pub s2: String,
    pub s3: String,
    pub _u: UnwNicheNZ<ID, 8>,
    pub _p: [u8; REST],
}
pub enum VecOrBTreeMed<const ID: usize, const REST: usize> {
    V(Vec<MedElem<ID, REST>>, u64),
    M(BTreeMap<u64, dep::UnwTag<ID, 24>>),
}
#[repr(C)]
pub struct OptVec616<const ID: usize> {
    pub opt: Option<VecOrBTreeMed<ID, 528>>,
    pub _pad: [u64; 3],
}
pub struct Elem296Rust {
    pub opt_v: Option<Vec<[u8; 32]>>,
    pub head: UnwNicheRank<9979, Niche2, 0xa0>,
    pub _tail: [u64; 13],
}
pub struct Unw176 {
    pub v: Vec<()>,
    pub pad: [u64; 19],
}
impl Drop for Unw176 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
#[repr(C)]
pub struct Elem232Str {
    pub _p0: [u64; 18],
    pub s: String,
    pub _p1: [u64; 8],
}
pub enum EnumVec232Str {
    V(Vec<Elem232Str>),
    U1,
    U2,
}
#[repr(C)]
pub struct Pair176Vec232 {
    pub a: Unw176,
    pub b: EnumVec232Str,
}
#[repr(C)]
pub struct Sub640 {
    pub opt_pair: Option<Pair176Vec232>,
    pub u1: UnwNicheOptVec<9981, 0xb0>,
    pub u2: UnwNicheOptVec<9982, 0xb0>,
    pub u3: UnwNicheOptVec<9983, 0xb0>,
    pub u4: UnwNicheOptVec<9984, 0xb0>,
    pub u5: UnwNicheOptVec<9985, 0xb0>,
    pub u6: UnwNicheOptVec<9986, 0xb0>,
    pub u7: UnwNicheOptVec<9987, 0xb0>,
}
pub struct S998 {
    pub sub640: Sub640,
    pub u_head: UnwNicheRank<9980, Niche2, 0x390>,
    pub v296: Vec<Elem296Rust>,
    pub opt_m1: OptVec616<9988>,
    pub opt_m2: OptVec616<9989>,
    pub u_tail: UnwNicheOptVec<9990, 0xd8>,
    pub _pin: PhantomPinned,
}
pub enum EnumVec296 {
    V(Vec<Elem296Rust>),
    U1,
    U2,
}
#[repr(C)]
pub struct Pair176Vec296 {
    pub a: Unw176,
    pub b: EnumVec296,
}
pub type S313 = Option<Pair176Vec296>;

// 4. S1342 (3 x 1,342 B = 4,026 B)
pub enum VecPodOrBTree<const ID: usize, const ESZ: usize> {
    V(Vec<[u8; ESZ]>, u64),
    M(BTreeMap<u64, dep::UnwTag<ID, 24>>),
}
#[repr(C)]
pub struct MedElem2<const ID: usize, const REST: usize> {
    pub s1: String,
    pub s2: String,
    pub _u: UnwNicheNZ<ID, 8>,
    pub _p: [u8; REST],
}
pub enum VecOrBTreeMed2<const ID: usize, const REST: usize> {
    V(Vec<MedElem2<ID, REST>>, u64),
    M(BTreeMap<u64, dep::UnwTag<ID, 24>>),
}
#[repr(C)]
pub struct M0Box {
    pub m: VecOrBTreeMed2<1340, 16>,
    pub n: Niche3,
    pub _pad: [u64; 5],
}
pub struct Sub098 {
    pub m0: M0Box,
    pub u1: UnwNicheRank<1341, Niche2, 0x40>,
}
#[repr(C)]
pub struct V6Box {
    pub m: VecPodOrBTree<1346, 48>,
    pub _pad: [u64; 6],
}
pub struct S1342 {
    pub sub098: Sub098,
    pub bm1: BTreeMap<u64, u64>,
    pub u2: dep::UnwTag<1342, 0x20>,
    pub m1: VecOrBTreeMed2<1343, 48>,
    pub u3: UnwNicheOptVec<1344, 0x28>,
    pub m2: VecOrBTreeMed2<1345, 96>,
    pub u4: UnwNicheOptVec<1346, 0x40>,
    pub u5: UnwNicheRank<1347, Niche4, 0x30>,
    pub v1: VecPodOrBTree<1341, 32>,
    pub v2: VecPodOrBTree<1341, 32>,
    pub v3: VecPodOrBTree<1342, 56>,
    pub v4: VecPodOrBTree<1343, 32>,
    pub v5: VecPodOrBTree<1344, 48>,
    pub u6: UnwNicheOptVec<1348, 0x28>,
    pub bm2: BTreeMap<u64, u64>,
    pub u7: dep::UnwTag<1349, 0x20>,
    pub v6: V6Box,
    pub _pin: PhantomPinned,
}

// 5. S662 (2 x 662 B = 1,324 B)
#[repr(C)]
pub struct Arc3Box {
    pub a: Arc<dep::ArcPayC>,
    pub n: Niche3,
}
#[repr(C)]
pub struct Sub580 {
    pub s: String,
    pub u: UnwNicheOptVec<6622, 0x48>,
}
#[repr(C)]
pub struct Elem40Arc {
    pub _p: [u64; 4],
    pub a: Arc<dep::ArcPayE>,
}
#[repr(C)]
pub struct Pad40Char {
    pub _n: char,
    pub _p0: u32,
    pub _p: [u64; 7],
}
pub struct S662 {
    pub g0: dep::GotDrop48,
    pub a1: Arc<dep::ArcPayA>,
    pub a2: Arc<dep::ArcPayB>,
    pub a3: Arc3Box,
    pub a4: Arc<dep::ArcPayD>,
    pub u1: UnwNicheRank<6621, Niche4, 0x258>,
    pub sub580: Sub580,
    pub u3: UnwNicheRank<6623, Niche5, 0x2d8>,
    pub opt_v40: Option<Vec<Elem40Arc>>,
    pub _pad40: Pad40Char,
    pub u4a: UnwNicheChar<6624, 0x20>,
    pub u4b: UnwNicheChar<6624, 0x20>,
}

// 6. S776 (3 x 776 B = 2,328 B)
pub enum InnerDeqOrBTree<const ID: usize> {
    Deq(VecDeque<dep::UnwTag<ID, 16>>),
    Map(BTreeMap<u64, dep::UnwTag<ID, 24>>),
}
#[repr(C)]
pub struct BigSliceElem136<const ID: usize> {
    pub m: InnerDeqOrBTree<ID>,
    pub pad: [u8; 104],
}
pub enum Deq136OrBTree {
    Deq(VecDeque<BigSliceElem136<7761>>),
    Map(BTreeMap<u64, dep::UnwTag<7761, 24>>),
}
#[repr(C)]
pub struct Pad18Str {
    pub _n: Niche2,
    pub _p: [u64; 2],
    pub s: String,
}
#[repr(C)]
pub struct Deq136Box {
    pub m: Deq136OrBTree,
    pub _n: Niche3,
    pub _p: u64,
}
#[repr(C)]
pub struct Vec80Box {
    pub v: Vec<[u8; 80]>,
    pub _n: Niche4,
}
pub enum Vec56OrInlBTree {
    V(Vec<[u8; 56]>, u64),
    M(BTreeMap<u64, u64>),
}
pub struct S776 {
    pub s_box: Pad18Str,
    pub deq136: Deq136Box,
    pub m104: VecPodOrBTree<7762, 104>,
    pub v80: Vec80Box,
    pub m56: Vec56OrInlBTree,
    pub u1: UnwNicheRank<7763, Niche5, 0x30>,
    pub u2: UnwNicheRank<7764, Niche6, 0x30>,
    pub m48: VecPodOrBTree<7765, 48>,
    pub u3: UnwNicheRank<7766, Niche7, 0x30>,
    pub u4: UnwNicheRank<7767, Niche8, 0x30>,
    pub _pin: PhantomPinned,
}

// 7. S327 (4 x 327 B = 1,308 B)
#[repr(C)]
pub struct Elem32Drop {
    pub v: Vec<String>,
    pub u: dep::UnwTag<3270, 8>,
}
pub enum Vec32OrInlBTree {
    V(Vec<Elem32Drop>, u64),
    M(BTreeMap<u64, Vec<String>>),
}
#[repr(C)]
pub struct S327 {
    pub m: Vec32OrInlBTree,
    pub _pad: [u64; 2],
    pub bm: BTreeMap<u64, u64>,
}

// 8. S881 (2 x 881 B = 1,762 B)
pub enum Vec16OrInlBTree {
    V(Vec<[u8; 16]>, u64),
    M(BTreeMap<u64, u64>),
}
pub struct S881 {
    pub u0: UnwNicheRank<8810, Niche2, 0x58>,
    pub u1: UnwNicheRank<8811, Niche3, 0xe0>,
    pub u2: UnwNicheRank<8812, Niche4, 0x1a8>,
    pub m24: VecPodOrBTree<8810, 24>,
    pub bm: BTreeMap<u64, u64>,
    pub m16a: Vec16OrInlBTree,
    pub m16b: Vec16OrInlBTree,
    pub m16c: Vec16OrInlBTree,
    pub u3: UnwNicheNZ<8813, 0x148>,
    pub _pin: PhantomPinned,
}

// 9. S737 (2 x 737 B = 1,474 B)
#[repr(C)]
pub struct M56Pad {
    pub m: VecPodOrBTree<7371, 56>,
    pub _pad: [u64; 4],
}
#[repr(C)]
pub struct S737 {
    pub v96: Vec<[u8; 96]>,
    pub u0: dep::UnwTag<7370, 0x98>,
    pub m56a: M56Pad,
    pub m56b: VecPodOrBTree<7371, 56>,
    pub m16o: VecPodOrBTree<7372, 16>,
    pub m16a: Vec16OrInlBTree,
    pub m16b: Vec16OrInlBTree,
    pub m48: VecPodOrBTree<7373, 48>,
    pub _pin: PhantomPinned,
}

// 10. S583 (2 x 583 B = 1,166 B)
pub enum Vec40OrInlBTree {
    V(Vec<[u8; 40]>, u64),
    M(BTreeMap<u64, u64>),
}
#[repr(C)]
pub struct Pad18N2 {
    pub _n: Niche2,
    pub _p: [u64; 2],
}
pub struct Inner583Same {
    pub m40a: Vec40OrInlBTree,
    pub m40b: Vec40OrInlBTree,
    pub u1: UnwNicheRank<5831, Niche4, 0xa8>,
    pub u2: UnwNicheRank<5831, Niche4, 0xa8>,
    pub u3: UnwNicheRank<5832, Niche3, 0x258>,
    pub _p: Pad18N2,
}
#[repr(u32)]
pub enum Outer583 {
    A(Inner583Same) = 0,
    B(Inner583Same) = 1,
}
#[repr(C)]
pub struct S583 {
    pub opt: Option<Outer583>,
    pub gs: dep::GotDropString,
}

// 11. S584 (1 x 584 B = 584 B)
#[repr(C)]
pub struct NoUnw632 {
    pub pad: [u64; 79],
}
impl Drop for NoUnw632 {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}
#[repr(C)]
pub struct Elem48Vec8 {
    pub _p0: [u64; 3],
    pub v: Vec<u64>,
}
pub enum Deq48OrInlBTree {
    Deq(VecDeque<Elem48Vec8>),
    Map(BTreeMap<[u8; 20], Vec<u64>>),
}
#[repr(C)]
pub struct S584 {
    pub v1: Vec<NoUnw632>,
    pub m2: Deq48OrInlBTree,
}

#[inline(never)]
fn pin<T: ?Sized>() -> usize {
    black_box(drop_in_place::<T> as *const () as usize)
}
#[inline(never)]
fn keep_map<K: 'static, V: 'static>(x: BTreeMap<K, V>) -> Box<dyn Any> {
    Box::new(x)
}
#[inline(never)]
fn keep_it<K: 'static, V: 'static>(mut x: std::collections::btree_map::IntoIter<K, V>) {
    black_box(x.next());
}
#[inline(never)]
fn keep_it_drop<K: 'static, V: 'static>(
    x: std::collections::btree_map::IntoIter<K, V>,
) -> Box<dyn Any> {
    Box::new(x)
}
#[inline(never)]
fn keep_vec1<T: 'static>(x: Vec<T>) {
    black_box(x);
}
#[inline(never)]
fn keep_vec2<T: 'static>(x: Vec<T>) {
    black_box(x);
}
#[inline(never)]
fn keep_bs<T: 'static>(x: Box<[T]>) {
    black_box(x);
}
#[inline(never)]
fn keep_any<T: 'static>(x: T) -> Box<dyn Any> {
    Box::new(x)
}

fn main() {
    dep::exercise_dep();
    let mut acc = 0usize;
    acc ^= pin::<S185>();
    acc ^= pin::<S998>();
    acc ^= pin::<S1342>();
    acc ^= pin::<S662>();
    acc ^= pin::<S776>();
    acc ^= pin::<S327>();
    acc ^= pin::<S313>();
    acc ^= pin::<S881>();
    acc ^= pin::<S737>();
    acc ^= pin::<S583>();
    acc ^= pin::<S584>();
    acc ^= pin::<[BigSliceElem136<7761>]>();
    black_box(keep_map(BTreeMap::<u64, dep::UnwTag<9988, 24>>::new()));
    black_box(keep_map(BTreeMap::<u64, dep::UnwTag<9989, 24>>::new()));
    black_box(keep_map(BTreeMap::<u64, dep::UnwTag<1340, 24>>::new()));
    black_box(keep_map(BTreeMap::<u64, dep::UnwTag<1341, 24>>::new()));
    black_box(keep_map(BTreeMap::<u64, dep::UnwTag<1342, 24>>::new()));
    black_box(keep_map(BTreeMap::<u64, dep::UnwTag<1343, 24>>::new()));
    black_box(keep_map(BTreeMap::<u64, dep::UnwTag<1344, 24>>::new()));
    black_box(keep_map(BTreeMap::<u64, dep::UnwTag<1345, 24>>::new()));
    black_box(keep_map(BTreeMap::<u64, dep::UnwTag<1346, 24>>::new()));
    black_box(keep_map(BTreeMap::<u64, dep::UnwTag<7761, 24>>::new()));
    black_box(keep_map(BTreeMap::<u64, dep::UnwTag<7762, 24>>::new()));
    black_box(keep_map(BTreeMap::<u64, dep::UnwTag<7765, 24>>::new()));
    black_box(keep_map(BTreeMap::<u64, dep::UnwTag<8810, 24>>::new()));
    black_box(keep_map(BTreeMap::<u64, dep::UnwTag<7371, 24>>::new()));
    black_box(keep_map(BTreeMap::<u64, dep::UnwTag<7372, 24>>::new()));
    black_box(keep_map(BTreeMap::<u64, dep::UnwTag<7373, 24>>::new()));
    keep_it(BTreeMap::<u64, u64>::new().into_iter());
    keep_it(BTreeMap::<[u8; 20], Vec<u64>>::new().into_iter());
    black_box(keep_it_drop(BTreeMap::<u64, Vec<String>>::new().into_iter()));
    keep_vec1(Vec::<MedElem<9988, 528>>::new());
    keep_vec2(Vec::<MedElem<9988, 528>>::new());
    keep_vec1(Vec::<MedElem<9989, 528>>::new());
    keep_vec2(Vec::<MedElem<9989, 528>>::new());
    keep_vec1(Vec::<MedElem2<1340, 16>>::new());
    keep_vec2(Vec::<MedElem2<1340, 16>>::new());
    keep_vec1(Vec::<MedElem2<1343, 48>>::new());
    keep_vec2(Vec::<MedElem2<1343, 48>>::new());
    keep_vec1(Vec::<MedElem2<1345, 96>>::new());
    keep_vec2(Vec::<MedElem2<1345, 96>>::new());
    keep_vec1(Vec::<Elem32Drop>::new());
    keep_vec2(Vec::<Elem32Drop>::new());
    keep_vec1(Vec::<Elem296Rust>::new());
    keep_bs(Vec::<BigSliceElem136<7761>>::new().into_boxed_slice());
    black_box(keep_any(Vec::<Elem40Arc>::new()));
    black_box(acc);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn test_niche_layout_invariants() {
        assert_eq!(size_of::<S185Half>(), 0x120);
        assert_eq!(offset_of!(S185Half, e), 0x30);
        assert_eq!(offset_of!(S185Half, tail) + offset_of!(Tail68, opt), 0xb8);
        assert_eq!(size_of::<Elem296Rust>(), 0x128);
        assert_eq!(offset_of!(Elem296Rust, head), 0x0);
        assert_eq!(offset_of!(Elem296Rust, opt_v), 0xa8);
        assert_eq!(offset_of!(S998, u_head), 0x0);
        assert_eq!(offset_of!(S998, v296), 0x398);
        assert_eq!(offset_of!(S998, sub640), 0x3b0);
        assert_eq!(offset_of!(S998, u_tail), 0x9f0);
        assert_eq!(offset_of!(S998, opt_m1), 0xae0);
        assert_eq!(offset_of!(S998, opt_m2), 0xb18);
        assert_eq!(offset_of!(S1342, sub098), 0x0);
        assert_eq!(offset_of!(S1342, u5), 0x98);
        assert_eq!(offset_of!(S1342, m1), 0xd0);
        assert_eq!(offset_of!(S1342, v6), 0x288);
        assert_eq!(offset_of!(S1342, bm1), 0x2d8);
        assert_eq!(offset_of!(S1342, bm2), 0x310);
    }

    #[test]
    fn test_secondary_struct_layouts() {
        assert_eq!(offset_of!(S662, g0), 0x0);
        assert_eq!(offset_of!(S662, a3), 0x30);
        assert_eq!(offset_of!(S662, sub580), 0x580);
        assert_eq!(offset_of!(S662, a1), 0x6a0);
        assert_eq!(offset_of!(S776, deq136), 0x30);
        assert_eq!(offset_of!(S776, m104), 0x160);
        assert_eq!(offset_of!(S881, m24), 0x2f8);
        assert_eq!(offset_of!(S881, bm), 0x4c8);
        assert_eq!(offset_of!(S737, m56a), 0xb0);
        assert_eq!(offset_of!(S737, m48), 0x170);
        assert_eq!(offset_of!(S583, gs), 0x420);
        assert_eq!(size_of::<NoUnw632>(), 0x278);
        assert_eq!(size_of::<Elem48Vec8>(), 0x30);
    }

    #[test]
    fn test_runtime_drop_safety() {
        dep::exercise_dep();
        let s185 = S185([
            S185Half {
                _hdr: Hdr30A16 { n: Niche2::A, _p: [0; 5] },
                tail: Tail68 { _p: 0, opt: Some(vec![[1u8; 32]]), _tail: [0; 9] },
                e: OptOuter185A16(Some(Outer185::A(Inner185 {
                    _p0: [0; 4],
                    opt: Some(vec![[2u8; 32]]),
                    _p1: [0; 8],
                }))),
                _pad8: 0,
            },
            S185Half {
                _hdr: Hdr30A16 { n: Niche2::B, _p: [0; 5] },
                tail: Tail68 { _p: 0, opt: None, _tail: [0; 9] },
                e: OptOuter185A16(None),
                _pad8: 0,
            },
        ]);
        drop(s185);
        let s327 = S327 {
            m: Vec32OrInlBTree::M(BTreeMap::from([(1u64, vec!["hi".to_string()])])),
            _pad: [0; 2],
            bm: BTreeMap::from([(2u64, 3u64)]),
        };
        drop(s327);
        let s584 = S584 {
            v1: vec![NoUnw632 { pad: [0; 79] }],
            m2: Deq48OrInlBTree::Map(BTreeMap::from([([7u8; 20], vec![10u64, 20u64])])),
        };
        drop(s584);
        let s313: S313 = None;
        drop(s313);
    }
}
