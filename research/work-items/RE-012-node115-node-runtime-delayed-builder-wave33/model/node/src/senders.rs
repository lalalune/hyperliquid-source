//! Other senders, so that `send` has more than one caller.
use crate::users::{Pair, X};
use net_utils::channel::Sender;
use std::sync::Arc;

#[inline(never)]
pub fn more(x: &Sender<Arc<X>>, y: &Sender<Pair>, a: [Arc<X>; 2], b: [Pair; 2]) -> bool {
    let [a, c] = a;
    let [b, d] = b;
    x.send(a).is_ok() && y.send(b).is_ok() || x.send(c).is_ok() && y.send(d).is_ok()
}

#[cfg(feature = "workers")]
macro_rules! channels {
    ($($name:ident $f:ident $kind:literal)*) => { $(
        pub struct $name([u64; 4]);
        impl Drop for $name {
            fn drop(&mut self) {
                unsafe { crate::release(self as *mut _ as *mut u8, $kind) }
            }
        }
        #[inline(never)]
        pub fn $f(a: Arc<$name>, b: Arc<$name>) -> (bool, Sender<Arc<$name>>, net_utils::channel::Receiver<Arc<$name>>) {
            let (tx, rx) = net_utils::channel::channel(stringify!($name), $kind);
            let sent = tx.send(a).is_ok() && tx.send(b).is_ok();
            (sent, tx, rx)
        }
    )* };
}
#[cfg(feature = "workers")]
channels!(E0 e0 20 E1 e1 21 E2 e2 22);
