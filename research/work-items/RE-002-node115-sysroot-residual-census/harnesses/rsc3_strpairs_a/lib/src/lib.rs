#![forbid(unsafe_code)]
#![allow(dead_code)]
//! strpairs package, round 3: derived-Clone bodies of String-pair records, reproduced with std structs whose
//! Clone is #[derive]d (core::iter::Map<I, F> { iter, f } and core::iter::Scan<I, St, F> { iter, f, state }),
//! nested so that their fields carry #115's field types in #115's declaration order. Struct (not tuple)
//! wrappers matter twice: a derived Clone builds every field in a temporary before moving them into the result
//! (the tuple Clone shim writes in place), and struct fields are all reordered (a tuple keeps its last field
//! last). Field types and declaration order are read from #115's clone bodies (clone order) and unwind drop
//! glue (drop order). Enum fields are std Result/Option nests whose niche encoding matches #115's tag decoding.
//! Instantiated through fn pointers only: no harness closure, comparator or other harness code in any std
//! generic argument (the Map/Scan "closure" slots hold plain std data types).
use core::hint::black_box;
use core::iter::{Map, Scan};
use std::collections::{BTreeMap, VecDeque};

#[inline(never)]
pub fn cl<T: Clone + 'static>() {
    black_box(<T as Clone>::clone as fn(&T) -> T);
    black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}

type S = String;
type SS = (String, String);
// 3-variant field: dataful (String, String), empty at niche 0x8000..0, String at niche 0x8000..1 (+8)
type E3a = Result<Option<SS>, S>;
type E3b = Result<S, Option<SS>>;
// VecDeque-or-BTreeMap fields (niche in the VecDeque capacity)
type Xa = Result<VecDeque<(Vec<u8>, bool)>, BTreeMap<S, bool>>;
type Xb = Result<BTreeMap<S, bool>, VecDeque<(Vec<u8>, bool)>>;
type X2a = Result<VecDeque<SS>, BTreeMap<S, S>>;
type X2b = Result<BTreeMap<S, S>, VecDeque<SS>>;

#[inline(never)]
pub fn run_all(_n: usize) {
    // 0x2938770 (1070 B) / 0x2331270 (1098 B): fields (String, E3, (String, String), X) in declaration order,
    // laid out String@0, (String, String)@0x18, X@0x48, E3@0x68
    cl::<Scan<S, Map<SS, Xa>, E3a>>();
    cl::<Scan<S, Map<SS, Xa>, E3b>>();
    cl::<Scan<S, Map<SS, Xb>, E3a>>();
    cl::<Scan<S, Map<SS, Xb>, E3b>>();
    cl::<Map<S, Map<E3a, Map<SS, Xa>>>>();
    cl::<Map<S, Map<E3b, Map<SS, Xa>>>>();
    // 0x2941180 (456 B): fields (String, X2, String), laid out String@0, String@0x18, X2@0x30
    cl::<Scan<S, S, X2a>>();
    cl::<Scan<S, S, X2b>>();
    cl::<Map<S, Map<X2a, S>>>();
    cl::<Map<S, Map<X2b, S>>>();
    cl::<VecDeque<SS>>();
    cl::<E3a>();
    cl::<E3b>();
}
