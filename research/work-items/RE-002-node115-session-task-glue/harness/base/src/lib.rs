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
shared!(Log 9 log, Seen 5 seen, Table 51 table, Payload 6 payload, Cache 14 cache);
/// Text and two numbers: its release cannot unwind.
pub struct Version(pub Vec<u8>, pub [u64; 2]);
/// The semaphore of Tokio, released here as well.
#[inline(never)]
pub fn permits(x: Arc<tokio::sync::Semaphore>) {
    drop(black_box(x));
}
/// What the channels carry.
#[derive(Clone)]
pub struct Event(pub Vec<u8>, pub Vec<u64>, pub Vec<u16>);
/// The receiving end is released here too.
#[inline(never)]
pub fn events(x: tokio::sync::broadcast::Receiver<Event>) {
    drop(black_box(x));
}
