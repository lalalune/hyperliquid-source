//! Derived `Clone` of the `OrderAction` and `SetGlobalAction` payloads of `Action`.
//! check.py says which functions equal which windows.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod action;
mod l1_map;

use action::{Action, OrderAction, SetGlobalAction};
use std::hint::black_box;

/// Callers. Each type has several, so that its `clone` stays a separate function.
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
    pub fn maybe<T: Clone>(value: &Option<T>) -> Option<T> {
        value.clone()
    }
    pub fn pair<T: Clone>(value: &(T, u8)) -> (T, u8) {
        value.clone()
    }
}

macro_rules! clones {
    ($($name:ty;)*) => { $(
        black_box(call::boxed::<$name> as *const ());
        black_box(call::assign::<$name> as *const ());
        black_box(call::list::<$name> as *const ());
        black_box(call::maybe::<$name> as *const ());
        black_box(call::pair::<$name> as *const ());
    )* };
}

pub fn keep() {
    clones! { OrderAction; SetGlobalAction; Action; }
}
