//! Allocating order-book bodies of node 115 (pool "jem", see census.py). Built as an rlib and
//! ThinLTO-linked into a throwaway bin whose global allocator is the jemalloc-shaped shim below,
//! so Vec allocation inlines to direct malloc / sdallocx GOT calls as in the target.
//! Callee bodies are placeholders: only call boundaries and layouts are modelled.

use core::hint::black_box;

/// Global allocator shim with the call shape of a jemalloc GlobalAlloc: requests whose
/// alignment is at most 16 and at most the size go to malloc, others to mallocx with the
/// alignment flag; deallocation is sized (sdallocx). The symbols stay unresolved (never run).
pub mod jemalloc_shim {
    use core::alloc::{GlobalAlloc, Layout};

    unsafe extern "C" {
        fn malloc(size: usize) -> *mut u8;
        fn mallocx(size: usize, flags: i32) -> *mut u8;
        fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }

    const MIN_ALIGN: usize = 16;

    #[inline]
    fn flags(align: usize, size: usize) -> i32 {
        if align <= MIN_ALIGN && align <= size { 0 } else { align.trailing_zeros() as i32 }
    }

    pub struct Jemalloc;

    // SAFETY: forwards to the C allocator ABI; the build only inspects code, nothing runs.
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            match flags(l.align(), l.size()) {
                0 => unsafe { malloc(l.size()) },
                f => unsafe { mallocx(l.size(), f) },
            }
        }

        #[inline]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { sdallocx(p, l.size(), flags(l.align(), l.size())) }
        }
    }

    #[global_allocator]
    static ALLOC: Jemalloc = Jemalloc;
}

/// Error envelope; Result<(), L1Err> is 0x70 B with the Ok niche at tag 0x1a2.
#[repr(u16)]
pub enum L1Err {
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    List2(Vec<String>) = 2,
    Dyn3(Box<dyn core::any::Any + Send>) = 3,
    UnknownPdi = 0x156,
    Last = 0x1a1,
}

const _: [(); 0x70] = [(); core::mem::size_of::<Result<(), L1Err>>()];

/// Spot Book (0x120 B).
#[repr(C)]
pub struct Book(pub [u64; 0x120 / 8]);

/// Element of the 0x158-byte vector at exchange +0xa8; role unknown. Its Vec<usize> at +0x50
/// holds spot book indices.
#[repr(C)]
pub struct Group {
    _p0: [u8; 0x50],
    pub books: Vec<usize>,
    _p1: [u8; 0x158 - 0x68],
}

/// Field whose destructor may unwind (the target keeps a panic_in_cleanup terminate pad).
pub struct UnwindDrop(pub u64);

impl Drop for UnwindDrop {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self.0) == 0xdead_beef {
            panic!("drop");
        }
    }
}

/// Pending book event (layout beyond the drop behaviour not modelled).
pub struct Ev(pub [u64; 0x2b0 / 8], pub UnwindDrop);

/// Object 0x210 B past the spot book vector (receiver of target 0x5a1c770 / twin).
#[repr(C)]
pub struct Side(pub [u64; 4]);

unsafe extern "Rust" {
    /// Validator reached through the GOT (slot 0x64e7d10 in node 115): (&meta, group, user).
    #[link_name = "ob_jem_validate"]
    fn validate(meta: &u64, group: usize, user: [u8; 20]) -> Result<(), L1Err>;
}

macro_rules! exchange {
    ($ex:ident, $books:expr) => {
        /// Exchange state: interior-mutable depth counter at +0x58 (so &Self is not read-only
        /// and the book vector is reloaded per iteration), meta at +0x90, the group vector at
        /// +0xa8, the spot books, and the Side object 0x210 B after them.
        #[repr(C)]
        pub struct $ex {
            _p0: [u8; 0x58],
            pub depth: core::cell::Cell<u64>,
            _pa: [u8; 0x90 - 0x60],
            pub meta: u64,
            _p1: [u8; 0xa8 - 0x98],
            pub groups: Vec<Group>,
            _p2: [u8; $books - 0xc0],
            pub spot_books: Vec<Book>,
            _p3: [u8; 0x210 - 24],
            pub side: Side,
        }

        impl $ex {
            /// Book-side cancel placeholder (target 0x58f46b0 and twin).
            #[inline(never)]
            pub fn book_cancel(b: &Book, mut user: [u8; 20], all: bool, ex: &Self, ev: &mut Vec<Ev>, why: u8) {
                if black_box(why) == 0xff {
                    panic!("book cancel");
                }
                black_box(&mut user);
                black_box((b, all, ex, ev));
            }

            /// Side cancel placeholder (target 0x5a1c770 and twin).
            #[inline(never)]
            pub fn side_cancel(side: &Side, mut user: [u8; 20], all: u64, book: usize, ex: &Self, ev: &mut Vec<Ev>) {
                if black_box(book) == usize::MAX {
                    panic!("side cancel");
                }
                black_box(&mut user);
                black_box((side, all, ex, ev));
            }

            /// Event commit placeholder (target 0x593be40 and twin).
            #[inline(never)]
            pub fn flush(ev: Vec<Ev>, ex: &Self) {
                if black_box(ev.len()) == usize::MAX {
                    panic!("flush");
                }
                black_box((ev, ex));
            }
        }
    };
}
exchange!(ExL, 0x4648);
exchange!(ExM, 0x3ad8);

/// Validate (group, user); if all, cancel the user on every spot book listed by the group (a copy
/// of its index vector, made with the given method, is iterated), one event batch per book.
/// The node 115 copies differ only in how the index vector copy is lowered: 0x55c7b00 / 0x55c7e10
/// carry the overflow-checked allocation of to_vec, 0x2c55040 the unchecked one with an
/// early exit for an empty vector, which this rebuild gets from clone (a device, not recovered source).
macro_rules! group_cancel {
    ($ex:ident, $name:ident, $copy:ident) => {
        impl $ex {
            #[inline(never)]
            pub fn $name(&self, group: usize, user: &[u8; 20], all: bool) -> Result<(), L1Err> {
                // SAFETY: placeholder call boundary; never executed.
                unsafe { validate(&self.meta, group, *user) }?;
                if all {
                    let ids: Vec<usize> = self.groups.get(group).unwrap().books.$copy();
                    for id in ids {
                        let mut pending = Vec::new();
                        let book = self.spot_books.get(id).unwrap();
                        Self::book_cancel(book, *user, true, self, &mut pending, 0x10);
                        Self::side_cancel(&self.side, *user, 1, id, self, &mut pending);
                        Self::flush(pending, self);
                    }
                }
                Ok(())
            }
        }
    };
}
group_cancel!(ExL, ob_cancel_user_books_t55c7b00, to_vec);
group_cancel!(ExM, ob_cancel_user_books_t55c7e10, to_vec);
group_cancel!(ExM, ob_cancel_user_books_t2c55040, clone);

/// Keeps the entry points reachable from the throwaway bin.
pub static KEEP: (
    fn(&ExL, usize, &[u8; 20], bool) -> Result<(), L1Err>,
    fn(&ExM, usize, &[u8; 20], bool) -> Result<(), L1Err>,
    fn(&ExM, usize, &[u8; 20], bool) -> Result<(), L1Err>,
) = (ExL::ob_cancel_user_books_t55c7b00, ExM::ob_cancel_user_books_t55c7e10, ExM::ob_cancel_user_books_t2c55040);
