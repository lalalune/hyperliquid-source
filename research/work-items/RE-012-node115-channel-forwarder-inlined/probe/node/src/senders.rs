//! Other channels of the node crate.
use net_utils::channel::Sender;
use std::sync::Arc;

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
channels!(E0 e0 20 E1 e1 21 E2 e2 22 E3 e3 23 E4 e4 24 E5 e5 25);
