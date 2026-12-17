#![forbid(unsafe_code)]
use std::any::Any;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;
use std::marker::PhantomPinned;
use std::ptr::drop_in_place;
use std::sync::Arc;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

pub type UnwBTree<const ID: usize> = BTreeMap<u64, dep::UnwTag<ID, 24>>;

pub enum InnerDeqOrBTree<const ID: usize> {
    Deq(VecDeque<dep::UnwTag<ID, 24>>),
    Map(UnwBTree<ID>),
}
#[repr(C)]
pub struct BigSliceElem<const ID: usize, const PAD: usize> {
    pub m: InnerDeqOrBTree<ID>,
    pub pad: [u8; PAD],
}

// 1. S687A (4x687 B) & 2. S687B (2x687 B, inner drop at +0x08)
pub enum Deq80A {
    Deq(VecDeque<BigSliceElem<6871, 48>>),
    Map(BTreeMap<u64, Vec<String>>),
}
pub enum Deq24A {
    Deq(VecDeque<[u8; 24]>),
    Map(BTreeMap<u64, [u64; 8]>),
}
#[repr(C)]
pub struct S687A {
    pub s: String,
    pub f1: Deq80A,
    pub _pad: [u64; 2],
    pub f2: Vec<dep::UnwTag<6873, 104>>,
    pub f3: Deq24A,
}

#[repr(C)]
pub struct Elem104Off8 {
    pub _pad: u64,
    pub u: dep::UnwTag<6874, 96>,
}
pub enum Deq80B {
    Deq(VecDeque<BigSliceElem<6872, 48>>),
    Map(BTreeMap<u64, [String; 3]>),
}
pub enum Deq24B {
    Deq(VecDeque<[u8; 24]>),
    Map(BTreeMap<u64, [u64; 9]>),
}
#[repr(C)]
pub struct S687B {
    pub s: String,
    pub f1: Deq80B,
    pub _pad: [u64; 2],
    pub f2: Vec<Elem104Off8>,
    pub f3: Deq24B,
}

// 3. S469 (6x469 B)
pub enum Deq56AOrBTree {
    Deq(VecDeque<BigSliceElem<4691, 24>>),
    Map(UnwBTree<4691>),
}
pub enum Deq56BOrBTree {
    Deq(VecDeque<BigSliceElem<4692, 24>>),
    Map(UnwBTree<4692>),
}
#[repr(C)]
pub struct S469 {
    pub v: Vec<[u8; 40]>,
    pub f1: Deq56AOrBTree,
    pub f2: Deq56BOrBTree,
}

// 4. S612 (4x612 B, !Unpin strips noalias on &mut Self)
#[repr(C)]
pub struct Elem40Vec32 {
    pub k: [u64; 2],
    pub v: Vec<[u8; 32]>,
}
pub enum Deq40Vec32OrBTree {
    Deq(VecDeque<Elem40Vec32>),
    Map(BTreeMap<[u8; 20], Vec<[u8; 32]>>),
}
pub enum Deq40OrBTree612 {
    Deq(VecDeque<[u8; 40]>),
    Map(UnwBTree<612>),
}
#[repr(C)]
pub struct S612 {
    pub f1: Deq40Vec32OrBTree,
    pub f2: Deq40OrBTree612,
    pub _pin: PhantomPinned,
}

// 5. S500 (2x500 B, 100% raw-equal potential)
#[repr(C)]
pub struct Elem40Str {
    pub k: [u64; 2],
    pub s: String,
}
#[repr(C)]
pub struct Str32Off8 {
    pub extra: u64,
    pub s: String,
}
pub enum S500 {
    Deq(VecDeque<Elem40Str>),
    Map(BTreeMap<[u8; 20], Str32Off8>),
}

// 6. S472 (4x472 B)
pub enum Deq40UnwOrBTree472 {
    Deq(VecDeque<dep::UnwTag<4721, 40>>),
    Map(UnwBTree<4721>),
}
pub enum Deq32OrBTreeA472 {
    Deq(VecDeque<[u8; 32]>),
    Map(BTreeMap<u64, [u64; 10]>),
}
pub enum Deq32OrBTreeB472 {
    Deq(VecDeque<[u8; 32]>),
    Map(BTreeMap<u64, [u64; 11]>),
}
#[repr(C)]
pub struct S472 {
    pub f0: Deq40UnwOrBTree472,
    pub f1: Deq32OrBTreeA472,
    pub f2: Deq32OrBTreeB472,
}

// 7. S455 (4x455 B, !Unpin strips noalias on &mut Self)
pub enum Deq56OrBTree455 {
    Deq(VecDeque<BigSliceElem<4551, 24>>),
    Map(UnwBTree<4551>),
}
pub enum Deq104OrBTree455 {
    Deq(VecDeque<BigSliceElem<4552, 72>>),
    Map(UnwBTree<4552>),
}
#[repr(C)]
pub struct S455 {
    pub f0: Deq56OrBTree455,
    pub f1: Deq104OrBTree455,
    pub _pin: PhantomPinned,
    pub _pad: [u64; 5],
    pub f2: UnwBTree<4553>,
}

// 8. S417 (4x417 B, 100% raw-equal potential)
#[repr(C)]
pub struct Str32Off0 {
    pub s: String,
    pub extra: u64,
}
pub enum S417 {
    BTree(btree_map::IntoIter<[u8; 20], String>),
    Deq(vec_deque::IntoIter<Str32Off0>),
}

// 9. S153 (extra uncovered CGU twins)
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
    Some(BTreeMap<u64, [u64; 12]>),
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

// 10. WrapDeq40Vec96 (extra uncovered 297 B twins, 100% raw-equal)
#[repr(C)]
pub struct Elem40Vec96 {
    pub _k: [u64; 2],
    pub v: Vec<[u8; 96]>,
}
pub struct WrapDeq40Vec96(pub VecDeque<Elem40Vec96>);

// 11-13. OptPairUnw176Vec{200,248,304} (extra uncovered 249 B twins)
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
pub struct Unw200(pub [u64; 25]);
impl Drop for Unw200 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
pub struct Unw248(pub [u64; 31]);
impl Drop for Unw248 {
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
pub enum EnumVecUnw200 {
    V(Vec<Unw200>),
    U1,
    U2,
}
pub enum EnumVecUnw248 {
    V(Vec<Unw248>),
    U1,
    U2,
}
pub enum EnumVecUnw304 {
    V(Vec<Unw304>),
    U1,
    U2,
}
#[repr(C)]
pub struct PairUnw176Vec200 {
    pub a: Unw176,
    pub b: EnumVecUnw200,
}
#[repr(C)]
pub struct PairUnw176Vec248 {
    pub a: Unw176,
    pub b: EnumVecUnw248,
}
#[repr(C)]
pub struct PairUnw176Vec304 {
    pub a: Unw176,
    pub b: EnumVecUnw304,
}
pub struct OptPairUnw176Vec200(pub Option<PairUnw176Vec200>);
pub struct OptPairUnw176Vec248(pub Option<PairUnw176Vec248>);
pub struct OptPairUnw176Vec304(pub Option<PairUnw176Vec304>);

// 14-15. Vec8AndMap24 & Vec8AndMap40 (extra uncovered 203 B twins, 100% raw-equal)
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

// 16. Vec168OrBTree (extra uncovered 200 B twin)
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

// 17. S124 (extra uncovered 124 B twin)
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

#[inline(never)]
fn pin<T: ?Sized>() -> usize {
    black_box(drop_in_place::<T> as *const () as usize)
}
#[inline(never)]
fn keep_it<K, V>(mut x: btree_map::IntoIter<K, V>) -> Option<(K, V)> {
    x.next()
}
#[inline(never)]
fn keep_it_drop<K: 'static, V: 'static>(x: btree_map::IntoIter<K, V>) -> Box<dyn Any> {
    Box::new(x)
}
#[inline(never)]
fn keep_map_drop<K: 'static, V: 'static>(x: BTreeMap<K, V>) -> Box<dyn Any> {
    Box::new(x)
}
#[inline(never)]
fn keep_bs<T: 'static>(x: Box<[T]>) -> Box<dyn Any> {
    Box::new(x)
}
#[inline(never)]
fn keep_vb<T: 'static>(x: Vec<T>) -> Box<dyn Any> {
    Box::new(x)
}

fn main() {
    dep::exercise_dep(black_box(true));
    let mut acc = 0usize;
    acc ^= pin::<S687A>();
    acc ^= pin::<S687B>();
    acc ^= pin::<S469>();
    acc ^= pin::<S612>();
    acc ^= pin::<S500>();
    acc ^= pin::<S472>();
    acc ^= pin::<S455>();
    acc ^= pin::<S417>();
    acc ^= pin::<S153>();
    acc ^= pin::<WrapDeq40Vec96>();
    acc ^= pin::<OptPairUnw176Vec200>();
    acc ^= pin::<OptPairUnw176Vec248>();
    acc ^= pin::<OptPairUnw176Vec304>();
    acc ^= pin::<Vec8AndMap24>();
    acc ^= pin::<Vec8AndMap40>();
    acc ^= pin::<Vec168OrBTree>();
    acc ^= pin::<S124>();

    black_box(keep_it(BTreeMap::<u64, [u64; 4]>::new().into_iter()));
    black_box(keep_it(BTreeMap::<u64, [u64; 5]>::new().into_iter()));
    black_box(keep_it(BTreeMap::<u64, [u64; 8]>::new().into_iter()));
    black_box(keep_it(BTreeMap::<u64, [u64; 9]>::new().into_iter()));
    black_box(keep_it(BTreeMap::<u64, [u64; 10]>::new().into_iter()));
    black_box(keep_it(BTreeMap::<u64, [u64; 11]>::new().into_iter()));
    black_box(keep_it(BTreeMap::<[u8; 20], Vec<[u8; 32]>>::new().into_iter()));
    black_box(keep_it(BTreeMap::<[u8; 20], Str32Off8>::new().into_iter()));
    black_box(keep_it(BTreeMap::<[u8; 20], String>::new().into_iter()));
    black_box(keep_it_drop(BTreeMap::<u64, Vec<String>>::new().into_iter()));
    black_box(keep_it_drop(BTreeMap::<u64, [String; 3]>::new().into_iter()));
    black_box(keep_it_drop(BTreeMap::<u64, BTreeVal168>::new().into_iter()));
    black_box(keep_map_drop(UnwBTree::<4691>::new()));
    black_box(keep_map_drop(UnwBTree::<4692>::new()));
    black_box(keep_map_drop(UnwBTree::<612>::new()));
    black_box(keep_map_drop(UnwBTree::<4721>::new()));
    black_box(keep_map_drop(UnwBTree::<4551>::new()));
    black_box(keep_map_drop(UnwBTree::<4552>::new()));
    black_box(keep_map_drop(UnwBTree::<4553>::new()));
    black_box(keep_map_drop(BTreeMap::<u64, [u64; 12]>::new()));
    black_box(keep_bs(Vec::<BigSliceElem<6871, 48>>::new().into_boxed_slice()));
    black_box(keep_bs(Vec::<BigSliceElem<6872, 48>>::new().into_boxed_slice()));
    black_box(keep_bs(Vec::<BigSliceElem<4691, 24>>::new().into_boxed_slice()));
    black_box(keep_bs(Vec::<BigSliceElem<4692, 24>>::new().into_boxed_slice()));
    black_box(keep_bs(Vec::<BigSliceElem<4551, 24>>::new().into_boxed_slice()));
    black_box(keep_bs(Vec::<BigSliceElem<4552, 72>>::new().into_boxed_slice()));
    black_box(keep_bs(Vec::<Unw168>::new().into_boxed_slice()));
    black_box(keep_vb(Vec::<Unw168>::new()));
    black_box(acc);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts_match_target_abi_sizes() {
        assert_eq!(std::mem::size_of::<Elem40Str>(), 40);
        assert_eq!(std::mem::size_of::<Elem40Vec32>(), 40);
        assert_eq!(std::mem::size_of::<Str32Off8>(), 32);
        assert_eq!(std::mem::size_of::<Str32Off0>(), 32);
        assert_eq!(std::mem::size_of::<Elem104Off8>(), 104);
        assert_eq!(std::mem::size_of::<BigSliceElem<4691, 24>>(), 56);
        assert_eq!(std::mem::size_of::<BigSliceElem<6871, 48>>(), 80);
        assert_eq!(std::mem::size_of::<BigSliceElem<4552, 72>>(), 104);
        assert_eq!(std::mem::size_of::<Elem40Vec96>(), 40);
        assert_eq!(std::mem::size_of::<Unw176>(), 176);
        assert_eq!(std::mem::size_of::<Unw200>(), 200);
        assert_eq!(std::mem::size_of::<Unw248>(), 248);
        assert_eq!(std::mem::size_of::<Unw304>(), 304);
    }

    #[test]
    fn drop_semantics_populated_containers() {
        let _b = S500::Deq(VecDeque::from([Elem40Str {
            k: [1, 2],
            s: String::from("hl"),
        }]));
        let mut m = BTreeMap::new();
        m.insert([7u8; 20], String::from("v"));
        let _c = S417::BTree(m.into_iter());
        let _d = WrapDeq40Vec96(VecDeque::from([Elem40Vec96 {
            _k: [0, 0],
            v: vec![[3u8; 96]],
        }]));
    }

    #[test]
    fn empty_and_pinned_drops_do_not_panic() {
        let _p1 = S612 {
            f1: Deq40Vec32OrBTree::Deq(VecDeque::new()),
            f2: Deq40OrBTree612::Deq(VecDeque::new()),
            _pin: PhantomPinned,
        };
        let _p2 = S455 {
            f0: Deq56OrBTree455::Deq(VecDeque::new()),
            f1: Deq104OrBTree455::Deq(VecDeque::new()),
            _pin: PhantomPinned,
            _pad: [0; 5],
            f2: BTreeMap::new(),
        };
        let _s = S687A {
            s: String::new(),
            f1: Deq80A::Deq(VecDeque::new()),
            _pad: [0; 2],
            f2: Vec::new(),
            f3: Deq24A::Deq(VecDeque::new()),
        };
    }
}
