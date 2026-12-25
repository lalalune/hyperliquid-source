//! Shared state of the tasks. An upstream crate releases every handle once, so the tasks call those instances.
use std::any::Any;
use std::hint::black_box;
use std::sync::Arc;
pub type Part = Box<dyn Any + Send + Sync>;
macro_rules! shared {
    ($($name:ident $n:literal $f:ident),*) => {$(
        pub struct $name(pub Part, pub [u64; $n]);
        #[inline(never)]
        pub fn $f(x: Arc<$name>) {
            drop(black_box(x));
        }
    )*};
}
shared!(Log 9 log, Book 5 book, Status 360 status, Peers 3 peers, Gossip 200 gossip, Rings 2 rings, Rows 4 rows, Trees 6 trees);
/// The semaphore of Tokio, released here as well.
#[inline(never)]
pub fn permits(x: Arc<tokio::sync::Semaphore>) {
    drop(black_box(x));
}
