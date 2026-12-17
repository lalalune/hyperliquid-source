#![forbid(unsafe_code)]
use std::any::Any;
use std::collections::BTreeMap;

// 1. Tag0OrOptBoxDyn (15x169 B = 2,535 B): defined in dep so Box<dyn DynA>::drop inlines pre-LTO
pub trait DynA: Send {}
impl DynA for u64 {}

pub struct DropSmall(pub [String; 5]);

#[repr(u32)]
pub enum Tag0OrOptBoxDyn {
    A(BTreeMap<u64, DropSmall>),
    B(Option<Option<Box<dyn DynA>>>),
    Empty,
}

#[inline(never)]
pub fn keep_tag0_box(x: Tag0OrOptBoxDyn) -> Box<dyn Any> {
    Box::new(x)
}

#[inline(never)]
pub fn keep_btree_small(x: BTreeMap<u64, DropSmall>) -> Box<dyn Any> {
    Box::new(x)
}
