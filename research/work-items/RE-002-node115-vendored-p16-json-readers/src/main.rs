//! Compiles the derived JSON reader of every struct. The program is never run.
#![allow(dead_code, non_camel_case_types, non_snake_case, unused_imports)]
use serde::de::{Deserialize, IgnoredAny, Unexpected, Visitor};
use serde_json::{de::{Deserializer, StrRead}, Error};
use std::{hint::black_box, io, ptr::drop_in_place};

#[path = "../../RE-002-node115-elf-json-struct-readers/src/capture.rs"]
mod capture;
#[path = "../../RE-002-node115-elf-json-struct-readers/src/stand_ins.rs"]
mod stand_ins;
/// Structs of the earlier packet. Their readers keep shared serde_json helpers out of line.
#[path = "../../RE-002-node115-elf-json-struct-readers/src/second.rs"]
mod earlier;
mod keep;
mod structs;

type Reader = Deserializer<StrRead<'static>>;

#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    extern "C" {
        fn malloc(size: usize) -> *mut u8;
        fn sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jemalloc;
    /// Flags of tikv-jemallocator: the alignment is passed on only if the size does not imply it.
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 }
    }
    unsafe impl GlobalAlloc for Jemalloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 { malloc(l.size()) }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) { sdallocx(p, l.size(), flags(l)) }
    }
    #[global_allocator]
    static ALLOCATOR: Jemalloc = Jemalloc;
}

/// Other users of the io::Error drop in the codegen unit of `Deserializer`.
/// They keep it out of line, and let it take the error by value.
trait KeepDrop {
    fn one<T>(&mut self, p: *mut io::Error);
    fn two<T>(&mut self, p: *mut [io::Error; 2]);
}
impl KeepDrop for Reader {
    #[inline(never)]
    fn one<T>(&mut self, p: *mut io::Error) { black_box(size_of::<T>()); unsafe { drop_in_place(p) } }
    #[inline(never)]
    fn two<T>(&mut self, p: *mut [io::Error; 2]) { black_box(size_of::<T>()); unsafe { drop_in_place(p) } }
}
#[no_mangle]
#[inline(never)]
pub fn keep_drop() {
    #[cfg(feature = "second")]
    black_box([<Reader as KeepDrop>::one::<u8> as *const (), <Reader as KeepDrop>::two::<u8> as *const ()]);
    // Taking the address keeps the pointer argument.
    #[cfg(not(feature = "second"))]
    black_box(drop_in_place::<io::Error> as unsafe fn(_));
}

/// A second user of `Deserializer::ignore_value`.
#[no_mangle]
#[inline(never)]
pub fn keep_ignore(d: &mut Reader) -> Result<IgnoredAny, Error> { Deserialize::deserialize(d) }

/// Users of the error constructors with other `Expected` types, which keep the vtable argument.
struct Wide(u64);
struct Narrow(u8);
impl serde::de::Expected for Wide {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "{}", self.0) }
}
impl serde::de::Expected for Narrow {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "q{}", self.0) }
}
#[no_mangle]
#[inline(never)]
pub fn keep_errors(n: usize, m: usize, a: u64, b: u8) -> [Error; 4] {
    use serde::de::Error as _;
    [Error::invalid_length(n, &Wide(a)), Error::invalid_length(m, &Narrow(b)),
     Error::invalid_type(Unexpected::Unsigned(a), &Wide(a)),
     Error::invalid_type(Unexpected::Unsigned(n as u64), &Narrow(b))]
}

fn main() {
    black_box([keep_drop as *const (), keep_ignore as *const (), keep_errors as *const ()]);
    earlier::all();
    structs::all();
    keep::all();
}
