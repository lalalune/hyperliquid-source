//! Compiles the readers of one configuration record. The program is never run.
#[cfg(not(feature = "file"))]
use {serde::Deserialize, std::hint::black_box};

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

#[cfg(not(feature = "file"))]
fn keep<T: Deserialize<'static>>() {
    black_box(T::deserialize::<&'static mut types::Reader> as fn(_) -> _);
}

fn main() {
    #[cfg(feature = "alert")]
    keep::<types::AlertConfig>();
    #[cfg(feature = "file")]
    file();
}

/// The document reader and the other users of its helpers.
#[cfg(feature = "file")]
fn file() {
    let path = std::env::args().nth(1).unwrap_or_default();
    println!("{}", model::ext_a::is(&path) | model::ext_b::is(&path) | model::ext_c::is(&path));
    println!("{:?} {:?}", model::load(&path).ok(), model::write_default(&path).ok());
    println!("{:?} {:?}", model::other_json(&path), model::other_rmp(path.as_bytes()));
}
