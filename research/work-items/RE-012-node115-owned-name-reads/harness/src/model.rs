//! Result extents and out-of-line reader models. Their bodies carry no claim.
use myinner::error::ActionError;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[repr(C)]
pub struct State {
    pub opaque: [u64; 138],
    pub chain: Box<Chain>,
    pub tail: [u64; 3],
}

/// Only its address reaches the readers.
#[repr(C)]
pub struct Chain {
    pub opaque: [u64; 617],
}

/// Ring-or-tree map, as in RE-012-i3921-perp-dex-limits-result-drop.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

/// perpDexLimits result (destructor 0x29e4f80 and its copies).
pub type Limits = Result<Option<L1Map<String, u64>>, ActionError>;
/// Stand-ins for the perpAnnotation and meta results: 0x70 bytes whose success payload has no destructor.
pub struct AnnotationRow(pub [u64; 13]);
pub struct MetaRow(pub [u64; 13]);
pub type Annotation = Result<AnnotationRow, ActionError>;
pub type Meta = Result<MetaRow, ActionError>;
const _: () = assert!(size_of::<Limits>() == 0x70 && size_of::<Annotation>() == 0x70 && size_of::<Meta>() == 0x70);

#[inline(always)]
fn any<T>() -> T {
    black_box(None::<T>).unwrap()
}

macro_rules! reader {
    ($($name:ident -> $r:ty;)*) => {
        $(#[inline(never)]
        pub fn $name(mut dex: String, mut chain: &Chain) -> $r {
            black_box((&mut dex, &mut chain));
            any()
        })*
    };
}
reader! {
    perp_dex_limits -> Limits;
    perp_annotation -> Annotation;
    meta_by_name -> Meta;
}
