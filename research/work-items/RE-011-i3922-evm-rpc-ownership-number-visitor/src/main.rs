use count_number_visitor_115::{decode, Number};
fn main() {
    std::hint::black_box(count_number_visitor_115::control as fn(&str) -> _);
    std::hint::black_box(count_number_visitor_115::ignored as fn(&str) -> _);
    for input in std::io::stdin().lines() {
        let input = input.unwrap();
        match decode(&input) {
            Ok(p) => match p.number {
                Number::Latest => println!("ok:0"), Number::Finalized => println!("ok:1"),
                Number::Safe => println!("ok:2"), Number::Earliest => println!("ok:3"),
                Number::Pending => println!("ok:4"), Number::Height(n) => println!("ok:5:{n}"),
            },
            Err(e) => println!("error:{e}"),
        }
    }
}

// Compile-only allocation ABI used by the existing struct-reader comparison.
// All executable fixtures use the default system allocator instead.
#[cfg(feature = "target-allocator")]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    extern "C" {
        fn malloc(size: usize) -> *mut u8;
        fn sdallocx(pointer: *mut u8, size: usize, flags: i32);
    }
    struct ComparisonAllocator;
    unsafe impl GlobalAlloc for ComparisonAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 { malloc(layout.size()) }
        unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
            sdallocx(pointer, layout.size(), 0)
        }
    }
    #[global_allocator]
    static ALLOCATOR: ComparisonAllocator = ComparisonAllocator;
}
