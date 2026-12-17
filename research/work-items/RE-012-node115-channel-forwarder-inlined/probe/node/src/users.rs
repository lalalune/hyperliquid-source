//! The item type, and the only call that instantiates the worker for it.
use crate::{channel::delayed, release};
use chrono::NaiveDateTime;
use net_utils::channel::{Receiver, Sender};
use std::sync::Arc;

macro_rules! dropped {
    ($($name:ident $kind:literal $words:literal)*) => { $(
        pub struct $name([u64; $words]);
        impl Drop for $name {
            fn drop(&mut self) {
                unsafe { release(self as *mut _ as *mut u8, $kind) }
            }
        }
    )* };
}
dropped!(X 9 9 Y 8 3 Z 7 5);

pub enum Pair {
    A(Arc<Z>, Arc<Y>),
    B(Arc<X>),
}

pub type Ends<T> = (Sender<(NaiveDateTime, T)>, Receiver<T>);

#[inline(never)]
pub fn a(named: bool) -> Ends<Arc<X>> {
    delayed("a", named)
}

base::filler!(u0 33 u1 34 u2 35 u3 36 u4 37 u5 38 u6 39 u7 40 u8 41 u9 42 u10 43 u11 44 u12 45 u13 46 u14 47 u15 48 u16 49 u17 50 u18 51 u19 52 u20 53 u21 54 u22 55 u23 56 u24 57);
