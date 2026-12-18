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
type WireSignature = [u64; 9];
type GreetingFixedPart = [u64; 258];
use std::collections::{BTreeMap, VecDeque};

pub type Address = [u8; 20];

#[derive(Debug, PartialEq, Eq)]
pub enum SignatureMap {
    Small(VecDeque<(Address, WireSignature)>),
    Tree(BTreeMap<Address, WireSignature>),
}

/// The destructors at 0x26b1a50 and 0x26aa030 both call 0x26b7430 for the pair.
#[derive(Debug, PartialEq, Eq)]
pub struct Maps {
    pub first: [u8; 32],
    pub left: SignatureMap,
    pub right: SignatureMap,
    pub last: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub enum GreetingHash {
    Signatures {
        first: [u8; 32],
        left: Vec<WireSignature>,
        right: Vec<WireSignature>,
        last: [u8; 32],
    },
    Maps(Maps),
    Fixed(Box<[GreetingFixedPart; 3]>),
}
#[repr(C)]
pub struct Packet([usize; 2], usize, *mut u8, usize, GreetingHash);
#[inline(never)]
unsafe fn hash(p: *mut GreetingHash) {
    std::ptr::drop_in_place(p)
}
#[no_mangle]
pub unsafe fn release(p: &mut Packet) {
    if (p.1 as isize) >= 0 {
        drop(Vec::from_raw_parts(p.2, 0, p.1));
        hash(&mut p.4)
    }
}

const _: () = {
    assert!(std::mem::size_of::<GreetingHash>() == 128);
    assert!(std::mem::offset_of!(Packet, 4) == 40);
};
