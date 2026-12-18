#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAlloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for SizedAlloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            _rjem_mallocx(
                l.size(),
                if l.align() <= 16 && l.size() >= l.align() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            _rjem_sdallocx(
                p,
                l.size(),
                if l.align() <= 16 && l.size() >= l.align() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
    }
    #[global_allocator]
    static A: SizedAlloc = SizedAlloc;
}
#[repr(u8)]
pub enum Err18 {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
    I,
    J,
    K,
    L,
    M,
    N,
    O,
    Io(usize, std::io::Error),
    Other(&'static str),
    Owned(String),
}
#[no_mangle]
pub unsafe fn second(p: &mut Result<Greeting, Err18>) {
    match p {
        Ok(g) => release(g),
        Err(e) => std::ptr::drop_in_place(e),
    }
}
#[inline(never)]
unsafe fn release(g: &mut Greeting) {
    std::ptr::drop_in_place(g)
}
#[no_mangle]
pub unsafe fn io(p: &mut std::io::Error) {
    std::ptr::drop_in_place(p)
}
#[no_mangle]
pub unsafe fn outer(p: &mut Greeting) {
    release(p)
}
use std::collections::{BTreeMap, VecDeque};
pub enum L1Map {
    List(VecDeque<[u64; 12]>),
    Map(BTreeMap<u64, [u64; 11]>),
}

pub struct SignatureMaps {
    pub left: L1Map,
    pub right: L1Map,
}

/// The hash a state greeting carries. Only the storage each form owns is established here.
pub enum GreetingHash {
    Signatures(Vec<[u64; 9]>, Vec<[u64; 9]>),
    Maps(SignatureMaps),
    Fixed(Box<[u64; 0x1830 / 8]>),
}

/// 0xa0 bytes. Only the first form owns storage. The wire enum has six forms.
pub enum Greeting {
    State {
        blob: Vec<u8>,
        hash: GreetingHash,
        rest: [u64; 9],
    },
    Heights([u64; 3]),
    Kind2,
    Kind3,
    Kind4,
    Kind5,
}
