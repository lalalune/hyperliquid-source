#![cfg_attr(not(probe), no_std)]
extern crate alloc;
use alloc::string::String;
#[cfg(not(probe))]
mod unlinked {
    use core::alloc::{GlobalAlloc, Layout};
    struct Heap;
    extern "C" {
        fn sdallocx(p: *mut u8, n: usize, flags: i32);
        fn malloc(n: usize) -> *mut u8;
        fn mallocx(n: usize, flags: i32) -> *mut u8;
    }
    unsafe impl GlobalAlloc for Heap {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            if flags(l) == 0 {
                malloc(l.size())
            } else {
                mallocx(l.size(), flags(l))
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            sdallocx(p, l.size(), flags(l))
        }
    }
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    #[global_allocator]
    static GLOBAL: Heap = Heap;
}
#[cfg(not(probe))]
extern "C" {
    fn destroy(h: usize);
}
pub struct Handle(usize);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { destroy(self.0) }
    }
}
#[no_mangle]
pub fn release(iter: core::iter::Peekable<alloc::vec::IntoIter<(String, Handle)>>) {
    drop(iter)
}

#[cfg(probe)]
unsafe fn destroy(h: usize) {
    print!(" {h}");
}

#[cfg(probe)]
fn main() {
    use std::io::{self, BufRead};
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|x| x.parse::<usize>().unwrap());
        let [n, front, back, peek, extra] = std::array::from_fn(|_| fields.next().unwrap());
        let mut pairs = Vec::with_capacity(n + extra);
        for h in 1..=n {
            pairs.push((
                if h % 2 == 0 {
                    String::new()
                } else {
                    format!("é{h}")
                },
                Handle(h),
            ));
        }
        let mut iter = pairs.into_iter().peekable();
        for _ in 0..front {
            drop(iter.next().unwrap());
        }
        for _ in 0..back {
            drop(iter.next_back().unwrap());
        }
        for _ in 0..peek {
            let _ = iter.peek();
        }
        print!(" |");
        release(iter);
        println!();
    }
}
