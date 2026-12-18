//! Derived `Clone` of `SendToEvmWithDataAction`, whose `data` is a `bytes::Bytes`.
//! check.py says which functions equal which windows.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod action;

use action::SendToEvmWithDataAction;
use std::hint::black_box;

/// Callers. The type has several, so that its `clone` stays a separate function.
mod call {
    use std::hint::black_box;
    pub fn boxed<T: Clone>(value: &T) -> Box<T> {
        Box::new(value.clone())
    }
    pub fn assign<T: Clone>(value: &T, place: &mut T) {
        black_box(1u8);
        *place = value.clone();
    }
    pub fn list<T: Clone>(values: &Vec<T>) -> Vec<T> {
        values.clone()
    }
}

pub fn keep() {
    black_box(call::boxed::<SendToEvmWithDataAction> as *const ());
    black_box(call::assign::<SendToEvmWithDataAction> as *const ());
    black_box(call::list::<SendToEvmWithDataAction> as *const ());
}
