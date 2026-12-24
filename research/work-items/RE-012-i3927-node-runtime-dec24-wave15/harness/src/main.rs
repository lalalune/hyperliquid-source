//! Clean-room driver for the RE-012 dec24 wave 15 windows of node #115 (issue #3927).
//! Compiled and compared only; the program is never run. Type and function names are ours.
use std::hint::black_box;
use std::sync::Arc;
use tokio::sync::mpsc::UnboundedReceiver;

mod jem_shim;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

/// `None` ends the loop in #115. The 8 bytes after the pointer are not a plain integer in the model.
pub type Item = Option<(Arc<u64>, [u32; 2])>;

macro_rules! workers {
    ($($m:ident)*) => {$(
        pub mod $m {
            use super::*;
            #[inline(never)]
            pub fn worker(mut rx: UnboundedReceiver<Item>, f: &mut dyn FnMut(Item)) {
                while let Some(x) = rx.blocking_recv() {
                    f(x)
                }
            }
        }
    )*};
}
// Two callers, so that `block_on` stays a separate function.
workers! { first second }

fn main() {
    black_box((first::worker as fn(_, _), second::worker as fn(_, _)));
}
