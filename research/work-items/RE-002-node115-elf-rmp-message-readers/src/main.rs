//! Compiles the MessagePack readers of every type. The program is never run.
use rmp_serde::decode::Error;
use serde::__private229::de::{ContentDeserializer, ContentRefDeserializer};
use serde::{de::IgnoredAny, Deserialize};
use std::hint::black_box;
use types::Reader;

mod renamed;
#[cfg(test)]
mod tests;

#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    extern "C" {
        fn malloc(size: usize) -> *mut u8;
        fn sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jemalloc;
    unsafe impl GlobalAlloc for Jemalloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 { malloc(l.size()) }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) { sdallocx(p, l.size(), 0) }
    }
    #[global_allocator]
    static ALLOCATOR: Jemalloc = Jemalloc;
}

/// The readers from MessagePack and from buffered contents.
fn keep<T: Deserialize<'static>>() {
    black_box(T::deserialize::<&'static mut Reader> as fn(_) -> _);
    black_box(T::deserialize::<renamed::Renamed> as fn(_) -> _);
    black_box(T::deserialize::<ContentDeserializer<'static, Error>> as fn(_) -> _);
    black_box(T::deserialize::<ContentRefDeserializer<'static, 'static, Error>> as fn(_) -> _);
    black_box(T::deserialize::<ContentRefDeserializer<'static, 'static, serde_json::Error>> as fn(_) -> _);
    black_box(T::deserialize::<ContentDeserializer<'static, serde_json::Error>> as fn(_) -> _);
}
macro_rules! all {
    ($($t:ty;)*) => { fn all() { $(keep::<$t>();)* } };
}
types::structs!(all);

/// Skips a value from another codegen unit, which keeps the arguments of the skipping function.
#[no_mangle]
#[inline(never)]
pub fn keep_ignore(d: &'static mut Reader) -> Result<IgnoredAny, Error> { Deserialize::deserialize(d) }

fn main() {
    all();
    black_box(keep_ignore as *const ());
}
