//! The two item types, and calls that instantiate the workers for them.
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

pub type Ends<T> = ((Sender<(NaiveDateTime, T)>, Sender<T>), Receiver<T>);

#[inline(never)]
pub fn a(named: bool) -> Ends<Arc<X>> {
    delayed("a", named)
}

#[inline(never)]
pub fn b(named: bool) -> Ends<Pair> {
    delayed("b", named)
}

#[inline(never)]
pub fn a2(named: bool) -> Ends<Arc<X>> {
    delayed("a2", named)
}

#[inline(never)]
pub fn b2(named: bool) -> Ends<Pair> {
    delayed("b2", named)
}

#[cfg(feature = "workers")]
base::filler!(u0 33 u1 34 u2 35 u3 36);
