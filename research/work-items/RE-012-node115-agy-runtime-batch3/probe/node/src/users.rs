use crate::{channel::{delayed, delayed_extra, DelayedSender}, release};
use net_utils::channel::Receiver;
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

pub type Ends<T> = (DelayedSender<T>, Receiver<T>);

pub fn a(label: &'static str, named: bool) -> Ends<Arc<X>> { delayed(label, named) }
pub fn b(label: &'static str, named: bool) -> Ends<Pair> { delayed(label, named) }
pub fn a2(label: &'static str, named: bool) -> Ends<Arc<X>> { delayed_extra(label, named) }
pub fn b2(label: &'static str, named: bool) -> Ends<Pair> { delayed_extra(label, named) }

#[cfg(feature = "workers")]
base::filler!(u0 33 u1 34 u2 35 u3 36);
