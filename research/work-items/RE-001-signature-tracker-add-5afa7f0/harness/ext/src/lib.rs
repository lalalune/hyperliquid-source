//! Types and stand-ins for what the target reaches through its GOT. Stand-in
//! bodies are opaque and may unwind; none of them is compared with the target.
use std::alloc::{GlobalAlloc, Layout};
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::hint::black_box;
use std::panic::Location;

mod error;
pub use error::Error;

macro_rules! fixed_bytes {
    ($name:ident, $len:literal) => {
        #[derive(Copy)]
        pub struct $name(pub [u8; $len]);
        impl Clone for $name {
            #[inline]
            fn clone(&self) -> Self {
                let mut out = $name([0; $len]);
                out.0.copy_from_slice(&self.0[..]);
                out
            }
        }
        impl PartialEq for $name {
            #[inline]
            fn eq(&self, other: &Self) -> bool {
                self.0[..] == other.0[..]
            }
        }
        impl Eq for $name {}
        impl Ord for $name {
            #[inline]
            fn cmp(&self, other: &Self) -> Ordering {
                self.0[..].cmp(&other.0[..])
            }
        }
        impl PartialOrd for $name {
            #[inline]
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }
    };
}
fixed_bytes!(Address, 20);
fixed_bytes!(Hash, 32);

#[repr(C)]
pub struct State {
    pub head: [u64; 6],
    pub validators: BTreeSet<Address>,
}

#[repr(C)]
pub struct Context {
    pub head: [u64; 11],
    pub chain: u64,
}

pub struct Signed(pub [u64; 9]);

/// The validator set borrowed once and handed on by reference.
pub struct Signers<'a>(&'a BTreeSet<Address>);

impl Signers<'_> {
    #[inline]
    pub fn has(&self, address: &Address) -> bool {
        self.0.contains(address)
    }
}

impl State {
    #[inline]
    pub fn signers(&self) -> Signers<'_> {
        Signers(&self.validators)
    }
}

pub fn may_unwind() {
    if black_box(false) {
        panic!()
    }
}

#[inline(never)]
pub fn is_known(state: &State, kind: u8, signed: &Signed) -> bool {
    may_unwind();
    black_box((state, kind, signed));
    black_box(false)
}

#[inline(never)]
pub fn signer(state: &State, signed: &Signed) -> Option<Address> {
    may_unwind();
    black_box((state, signed));
    black_box(None)
}

#[inline(never)]
pub fn recover(context: &Context, signed: &Signed, chain: u64) -> Result<Hash, Error> {
    may_unwind();
    black_box((context, signed, chain));
    black_box(Err(Error::V3(String::new())))
}

#[inline(never)]
#[track_caller]
pub fn alert(code: u8) {
    may_unwind();
    black_box((code, Location::caller()));
}

#[no_mangle]
#[inline(never)]
extern "C" fn mallocx(size: usize, flags: i32) -> *mut u8 {
    black_box((size, flags));
    std::ptr::null_mut()
}

#[no_mangle]
#[inline(never)]
extern "C" fn sdallocx(at: *mut u8, size: usize, flags: i32) {
    black_box((at, size, flags));
}

struct Sized;

fn flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for Sized {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        mallocx(layout.size(), flags(&layout))
    }
    #[inline]
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        sdallocx(at, layout.size(), flags(&layout))
    }
}

#[global_allocator]
static GLOBAL: Sized = Sized;
