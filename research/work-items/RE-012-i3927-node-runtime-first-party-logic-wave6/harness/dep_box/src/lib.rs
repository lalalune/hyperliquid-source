#![forbid(unsafe_code)]
use std::any::Any;
use std::collections::BTreeMap;
use std::hint::black_box;

pub trait DynB: Send {}
impl DynB for u64 {}

pub struct UnwElem(pub [String; 6]);
impl Drop for UnwElem {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}

pub enum ThreeWayBoxDyn {
    Empty,
    Pair(BTreeMap<u64, UnwElem>, BTreeMap<u64, UnwElem>),
    Boxed(Box<dyn DynB>),
}

#[inline(never)]
pub fn keep_three_way_box_dyn(x: ThreeWayBoxDyn) -> Box<dyn Any> {
    Box::new(x)
}

#[inline(never)]
pub fn keep_btree_unw(x: BTreeMap<u64, UnwElem>) -> Box<dyn Any> {
    Box::new(x)
}
