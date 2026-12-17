#![forbid(unsafe_code)]
use std::any::Any;
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
use std::sync::Arc;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// 2. OptVec40OrBTree (5x187 = 935 B)
pub enum Vec40OrBTreeP {
    Small(Vec<[u8; 40]>, u64),
    Large(BTreeMap<u64, [u64; 2]>),
}
pub struct OptVec40OrBTree(pub Option<Vec40OrBTreeP>);

// 3. WrapVec512 (6x191 = 1,146 B)
pub struct Unw512(pub [u64; 64]);
impl Drop for Unw512 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
pub struct WrapVec512(pub Vec<Unw512>);

// 4. Vec32AndMap64 (3x203 = 609 B), Vec8AndMap24 (203 B), Vec8AndMap40 (203 B)
pub enum Vec64OrBTreeP {
    Small(Vec<[u8; 64]>, u64),
    Large(BTreeMap<u64, [u64; 3]>),
}
#[repr(C)]
pub struct Vec32AndMap64 {
    pub v: Vec<[u8; 32]>,
    pub _pad: u64,
    pub m: Vec64OrBTreeP,
}

pub enum Vec24OrBTreeP {
    Small(Vec<[u8; 24]>, u64),
    Large(BTreeMap<u64, [u64; 4]>),
}
#[repr(C)]
pub struct Vec8AndMap24 {
    pub v: Vec<[u8; 8]>,
    pub _pad: u64,
    pub m: Vec24OrBTreeP,
}

pub enum Vec40OrBTreeQ {
    Small(Vec<[u8; 40]>, u64),
    Large(BTreeMap<u64, [u64; 5]>),
}
#[repr(C)]
pub struct Vec8AndMap40 {
    pub v: Vec<[u8; 8]>,
    pub _pad: u64,
    pub m: Vec40OrBTreeQ,
}

// 5. WrapVec296 (4x242 = 968 B)
pub struct Sub168Unw {
    pub v: Vec<()>,
    pub pad: [u64; 18],
}
impl Drop for Sub168Unw {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
pub struct Elem296Ord {
    pub opt_v: Option<Vec<[u8; 32]>>,
    pub head: Sub168Unw,
    pub _tail: [u64; 13],
}
pub struct WrapVec296(pub Vec<Elem296Ord>);

// 6. WrapDeq40Vec96 (2x297 = 594 B)
#[repr(C)]
pub struct Elem40Vec96 {
    pub _k: [u64; 2],
    pub v: Vec<[u8; 96]>,
}
pub struct WrapDeq40Vec96(pub VecDeque<Elem40Vec96>);

// 7. OptPairUnw176Vec304 (2x249 = 498 B)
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
pub struct Unw304(pub [u64; 38]);
impl Drop for Unw304 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
pub enum EnumVecUnw304 {
    V(Vec<Unw304>),
    U1,
    U2,
}
#[repr(C)]
pub struct PairUnw176Vec304 {
    pub a: Unw176,
    pub b: EnumVecUnw304,
}
pub struct OptPairUnw176Vec304(pub Option<PairUnw176Vec304>);

// 8. Vec408OrBTree (2x200 = 400 B), Vec168OrBTree (200 B), Vec40OrBTreeS (202 B)
pub struct Unw408 {
    pub s: [String; 17],
}
impl Drop for Unw408 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
pub struct BTreeVal408(pub [String; 3]);
pub enum Vec408OrBTree {
    Small(Vec<Unw408>, u64),
    Large(BTreeMap<u64, BTreeVal408>),
}

pub struct Unw168 {
    pub s: [String; 7],
}
impl Drop for Unw168 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
pub struct BTreeVal168(pub [String; 3]);
pub enum Vec168OrBTree {
    Small(Vec<Unw168>, u64),
    Large(BTreeMap<u64, BTreeVal168>),
}

pub struct Unw40 {
    pub s: String,
    pub pad: [u64; 2],
}
impl Drop for Unw40 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
pub struct BTreeVal40(pub [String; 3]);
pub enum Vec40OrBTreeS {
    Small(Vec<Unw40>, u64),
    Large(BTreeMap<u64, BTreeVal40>),
}

// 9. S124 (10x124 = 1,240 B)
pub enum TwoArcs {
    A(Arc<dep::ArcPayA>),
    B(Arc<dep::ArcPayB>),
}
pub struct Sub96Unw {
    pub v: Vec<()>,
    pub pad: [u64; 9],
}
impl Drop for Sub96Unw {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
pub struct SubTailUnw(pub [u64; 4]);
impl Drop for SubTailUnw {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
#[repr(C)]
pub struct Inner112 {
    pub e: TwoArcs,
    pub b: Sub96Unw,
}
pub struct S124 {
    pub c: SubTailUnw,
    pub inner: Inner112,
}

// 10. S153 (8x153 = 1,224 B) & 11. S288 (4x288 = 1,152 B)
pub struct SubNegNiche {
    pub v: Vec<()>,
    pub pad: [u64; 19],
}
impl Drop for SubNegNiche {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
pub enum EnumNegNiche {
    V(SubNegNiche),
    U1,
    U2,
}
pub enum OptBTreeTag {
    None,
    Some(BTreeMap<u64, [u64; 7]>),
}
#[repr(C)]
pub struct StrAndArc {
    pub s: String,
    pub a: Arc<dep::ArcPayC>,
    pub _pad: u64,
}
pub struct S153 {
    pub sa: StrAndArc,
    pub opt_s: EnumNegNiche,
    pub opt_b: OptBTreeTag,
}
pub struct S153Inline {
    pub sa: StrAndArc,
    pub opt_s: EnumNegNiche,
    pub opt_b: OptBTreeTag,
}
pub struct Sub248A(pub [u64; 31]);
impl Drop for Sub248A {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
pub struct Sub248B(pub [u64; 31]);
impl Drop for Sub248B {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
#[repr(C)]
pub struct BigMain {
    pub s153: S153Inline,
    pub f1: Sub248A,
    pub f2: Sub248B,
    pub opt_f3: Option<SubNegNiche>,
}
pub enum Inner288 {
    Main(BigMain),
    V2(SubNegNiche),
}
pub struct S288(pub Option<Inner288>);

#[inline(never)] fn pin<T: 'static>(x: T) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] fn keep_it2(mut x: btree_map::IntoIter<u64, [u64; 2]>) -> Option<(u64, [u64; 2])> { x.next() }
#[inline(never)] fn keep_it3(mut x: btree_map::IntoIter<u64, [u64; 3]>) -> Option<(u64, [u64; 3])> { x.next() }
#[inline(never)] fn keep_it4(mut x: btree_map::IntoIter<u64, [u64; 4]>) -> Option<(u64, [u64; 4])> { x.next() }
#[inline(never)] fn keep_it5(mut x: btree_map::IntoIter<u64, [u64; 5]>) -> Option<(u64, [u64; 5])> { x.next() }
#[inline(never)] fn keep_bs408(x: Box<[Unw408]>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] fn keep_vb408(x: Vec<Unw408>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] fn keep_it408(x: btree_map::IntoIter<u64, BTreeVal408>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] fn keep_bs168(x: Box<[Unw168]>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] fn keep_vb168(x: Vec<Unw168>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] fn keep_it168(x: btree_map::IntoIter<u64, BTreeVal168>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] fn keep_bs40s(x: Box<[Unw40]>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] fn keep_vb40s(x: Vec<Unw40>) -> Box<dyn Any> { Box::new(x) }
#[inline(never)] fn keep_it40s(x: btree_map::IntoIter<u64, BTreeVal40>) -> Box<dyn Any> { Box::new(x) }

fn main() {
    dep::exercise_dep(black_box(true));
    let flag = black_box(true);
    let sel = black_box(0u8);

    black_box(keep_it2(BTreeMap::new().into_iter()));
    black_box(keep_it3(BTreeMap::new().into_iter()));
    black_box(keep_it4(BTreeMap::new().into_iter()));
    black_box(keep_it5(BTreeMap::new().into_iter()));
    black_box(keep_bs408(Vec::new().into_boxed_slice()));
    black_box(keep_vb408(Vec::new()));
    black_box(keep_it408(BTreeMap::new().into_iter()));
    black_box(keep_bs168(Vec::new().into_boxed_slice()));
    black_box(keep_vb168(Vec::new()));
    black_box(keep_it168(BTreeMap::new().into_iter()));
    black_box(keep_bs40s(Vec::new().into_boxed_slice()));
    black_box(keep_vb40s(Vec::new()));
    black_box(keep_it40s(BTreeMap::new().into_iter()));
    black_box(pin(BTreeMap::<u64, [u64; 7]>::new()));
    black_box(pin(EnumVecUnw304::V(Vec::new())));
    black_box(pin(EnumVecUnw304::U1));
    black_box(pin(Inner112 {
        e: if flag {
            TwoArcs::A(Arc::new(dep::ArcPayA(String::new())))
        } else {
            TwoArcs::B(Arc::new(dep::ArcPayB(Vec::new())))
        },
        b: Sub96Unw { v: Vec::new(), pad: [0; 9] },
    }));
    dep::touch_arcs(
        Arc::new(dep::ArcPayA(String::new())),
        Arc::new(dep::ArcPayB(Vec::new())),
        Arc::new(dep::ArcPayC([String::new(), String::new()])),
    );

    black_box(pin(OptVec40OrBTree(if flag {
        Some(Vec40OrBTreeP::Small(Vec::new(), 0))
    } else {
        Some(Vec40OrBTreeP::Large(BTreeMap::new()))
    })));
    black_box(pin(WrapVec512(Vec::new())));
    black_box(pin(Vec32AndMap64 {
        v: Vec::new(),
        _pad: 0,
        m: if flag { Vec64OrBTreeP::Small(Vec::new(), 0) } else { Vec64OrBTreeP::Large(BTreeMap::new()) },
    }));
    black_box(pin(Vec8AndMap24 {
        v: Vec::new(),
        _pad: 0,
        m: if flag { Vec24OrBTreeP::Small(Vec::new(), 0) } else { Vec24OrBTreeP::Large(BTreeMap::new()) },
    }));
    black_box(pin(Vec8AndMap40 {
        v: Vec::new(),
        _pad: 0,
        m: if flag { Vec40OrBTreeQ::Small(Vec::new(), 0) } else { Vec40OrBTreeQ::Large(BTreeMap::new()) },
    }));
    black_box(pin(WrapVec296(Vec::new())));
    black_box(pin(WrapDeq40Vec96(VecDeque::new())));
    black_box(pin(OptPairUnw176Vec304(if flag {
        Some(PairUnw176Vec304 {
            a: Unw176 { v: Vec::new(), pad: [0; 19] },
            b: EnumVecUnw304::V(Vec::new()),
        })
    } else {
        None
    })));
    black_box(pin(if flag { Vec408OrBTree::Small(Vec::new(), 0) } else { Vec408OrBTree::Large(BTreeMap::new()) }));
    black_box(pin(if flag { Vec168OrBTree::Small(Vec::new(), 0) } else { Vec168OrBTree::Large(BTreeMap::new()) }));
    black_box(pin(if flag { Vec40OrBTreeS::Small(Vec::new(), 0) } else { Vec40OrBTreeS::Large(BTreeMap::new()) }));
    black_box(pin(S124 {
        c: SubTailUnw([0; 4]),
        inner: Inner112 {
            e: if flag {
                TwoArcs::A(Arc::new(dep::ArcPayA(String::new())))
            } else {
                TwoArcs::B(Arc::new(dep::ArcPayB(Vec::new())))
            },
            b: Sub96Unw { v: Vec::new(), pad: [0; 9] },
        },
    }));
    black_box(pin(S153 {
        sa: StrAndArc {
            s: String::new(),
            a: Arc::new(dep::ArcPayC([String::new(), String::new()])),
            _pad: 0,
        },
        opt_s: if flag { EnumNegNiche::V(SubNegNiche { v: Vec::new(), pad: [0; 19] }) } else { EnumNegNiche::U1 },
        opt_b: if flag { OptBTreeTag::Some(BTreeMap::new()) } else { OptBTreeTag::None },
    }));
    black_box(pin(S288(match sel {
        0 => Some(Inner288::Main(BigMain {
            s153: S153Inline {
                sa: StrAndArc {
                    s: String::new(),
                    a: Arc::new(dep::ArcPayC([String::new(), String::new()])),
                    _pad: 0,
                },
                opt_s: if flag { EnumNegNiche::V(SubNegNiche { v: Vec::new(), pad: [0; 19] }) } else { EnumNegNiche::U1 },
                opt_b: if flag { OptBTreeTag::Some(BTreeMap::new()) } else { OptBTreeTag::None },
            },
            f1: Sub248A([0; 31]),
            f2: Sub248B([0; 31]),
            opt_f3: if flag { Some(SubNegNiche { v: Vec::new(), pad: [0; 19] }) } else { None },
        })),
        1 => Some(Inner288::V2(SubNegNiche { v: Vec::new(), pad: [0; 19] })),
        _ => None,
    })));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn target_grounded_layouts_and_niches() {
        assert_eq!(offset_of!(dep::S614, m1), 0x60);
        assert_eq!(offset_of!(dep::S614, m2), 0xd0);
        assert_eq!(offset_of!(dep::S614, m3), 0x80);
        assert_eq!(size_of::<Elem296Ord>(), 0x128);
        assert_eq!(offset_of!(Elem296Ord, opt_v), 0xa8);
        assert_eq!(size_of::<S153>(), 0xf8);
        assert_eq!(offset_of!(BigMain, f1), 0xf8);
        assert_eq!(offset_of!(BigMain, f2), 0x1f0);
        assert_eq!(offset_of!(BigMain, opt_f3), 0x2e8);
        assert_eq!(size_of::<Option<Vec40OrBTreeP>>(), 32);
        assert_eq!(size_of::<OptPairUnw176Vec304>(), 200);
        assert_eq!(offset_of!(S124, c), 0x70);
    }

    #[test]
    fn drop_paths_execute_cleanly() {
        dep::exercise_dep(true);
        dep::exercise_dep(false);
        drop(OptVec40OrBTree(None));
        drop(OptVec40OrBTree(Some(Vec40OrBTreeP::Small(vec![[1; 40]], 0))));
        drop(OptVec40OrBTree(Some(Vec40OrBTreeP::Large(BTreeMap::from([(1, [2; 2])])))));
        drop(WrapVec512(vec![Unw512([0; 64])]));
        drop(WrapDeq40Vec96(VecDeque::from([Elem40Vec96 { _k: [1, 2], v: vec![[3; 96]] }])));
        drop(S288(None));
        drop(S288(Some(Inner288::V2(SubNegNiche { v: Vec::new(), pad: [0; 19] }))));
    }

    #[test]
    fn small_large_enum_roundtrips() {
        let mut m = BTreeMap::new();
        m.insert(7u64, BTreeVal408([String::from("a"), String::from("b"), String::from("c")]));
        let v = Vec408OrBTree::Large(m);
        match v {
            Vec408OrBTree::Large(map) => assert_eq!(map.len(), 1),
            Vec408OrBTree::Small(_, _) => panic!("expected Large"),
        }
    }
}
