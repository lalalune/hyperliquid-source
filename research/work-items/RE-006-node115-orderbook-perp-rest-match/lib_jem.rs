//! Independently authored reconstruction of the three node #115 perp order-rest functions
//! `0x2c2c5c0`, `0x5568a80` and `0x5569000` (pool "jem", see census.py). Every `mod` is its own
//! codegen unit. Callee bodies are placeholders: only call boundaries and layouts are modelled.

use core::hint::black_box;

/// Global allocator shim with the call shape of a jemalloc GlobalAlloc (sized deallocation through
/// `sdallocx`). The symbols stay unresolved; nothing built here is ever run.
pub mod jemalloc_shim {
    use core::alloc::{GlobalAlloc, Layout};

    // Prefixed names: LLVM would treat a plain malloc / sdallocx declaration specially.
    unsafe extern "C" {
        #[link_name = "_rjem_malloc"]
        fn malloc(size: usize) -> *mut u8;
        #[link_name = "_rjem_mallocx"]
        fn mallocx(size: usize, flags: i32) -> *mut u8;
        #[link_name = "_rjem_sdallocx"]
        fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }

    const MIN_ALIGN: usize = 16;

    #[inline]
    fn flags(align: usize, size: usize) -> i32 {
        if align <= MIN_ALIGN && align <= size {
            0
        } else {
            align.trailing_zeros() as i32
        }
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

/// Node error envelope: 0x70 bytes, 16-aligned, `u16` tag. Only the tags used here are modelled.
#[repr(u16)]
pub enum L1Err {
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    List2(Vec<String>) = 2,
    Dyn3(Box<dyn core::any::Any + Send>) = 3,
    Msg4(String) = 4,
    List5(Vec<String>) = 5,
    Dyn6(Box<dyn core::any::Any + Send>) = 6,
    UnknownPdi = 0x156,
    Last = 0x1a1,
}
const _: [(); 0x70] = [(); size_of::<Result<u64, L1Err>>()];

impl core::fmt::Debug for L1Err {
    #[inline(never)]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("L1Err")
    }
}

unsafe extern "Rust" {
    #[link_name = "ob_release"]
    safe fn release(e: &mut Payload);
    /// Per-dex order check, reached through the GOT (slot 0x64e7b08).
    #[link_name = "ob_meta_check"]
    safe fn check(meta: &MetaDex, asset: usize, user: [u8; 20]) -> Result<(), L1Err>;
}

/// Event payload with an opaque, out-of-line destructor.
pub struct Payload(pub u64);
impl Drop for Payload {
    #[inline(never)]
    fn drop(&mut self) {
        release(self)
    }
}

/// Pending book event (0x2b8 B); only its size and its out-of-line drop are modelled.
#[repr(C)]
pub struct Event(pub Payload, pub [u64; 0x2b0 / 8]);
const _: [(); 0x2b8] = [(); size_of::<Event>()];

/// Order after price shaping (0xd8 B). The heap fields follow the drop glue `0x2ca5eb0`.
#[repr(C)]
pub struct Order {
    pub _p0: [u64; 6],
    pub children: Vec<u64>,
    _p1: [u64; 2],
    pub extra: Option<Vec<[u64; 4]>>,
    _p2: [u64; 6],
    /// Byte `+0xa0`; when set, the per-dex check is skipped.
    pub skip_check: bool,
    _p3: [u64; 6],
}
const _: [(); 0xd8] = [(); size_of::<Order>()];

/// Order as received; only the asset index is read here.
#[repr(C)]
pub struct RawOrder {
    _p0: [u64; 2],
    pub asset: usize,
}

/// `Book` (0x120 B).
#[repr(C)]
pub struct Book {
    _p0: [u8; 0x110],
    pub asset: usize,
    _p1: u64,
}

/// Per-dex book set (0x200 B).
#[repr(C)]
pub struct PerpDex {
    pub books: Vec<Book>,
    _p0: [u8; 0x200 - 24],
}

/// Per-dex metadata (0x510 B), receiver of the order check.
#[repr(C)]
pub struct MetaDex([u64; 0x510 / 8]);

/// Open perp book with its pending events.
pub struct PCursor<'a, X> {
    pub pending: Vec<Event>,
    pub book: &'a Book,
    pub ex: &'a X,
}

pub mod metas {
    use super::*;

    impl MetaDex {
        pub fn check_user(&self, asset: usize, user: &[u8; 20]) -> Result<(), L1Err> {
            check(self, asset, *user)
        }
    }
}

macro_rules! exchange {
    ($m:ident, $t:ident, $metas:expr, $dexes:expr) => {
        pub mod $m {
            use super::*;

            #[repr(C)]
            pub struct $t {
                _p0: [u8; 0x58],
                /// Interior-mutable, so `&Self` is not read-only.
                pub depth: core::cell::Cell<u64>,
                _p1: [u8; $metas - 0x60],
                pub metas: Vec<MetaDex>,
                _p2: [u8; $dexes - $metas - 24],
                pub perp_dexes: Vec<PerpDex>,
            }

            impl $t {
                #[inline]
                pub fn meta(&self, asset: usize) -> &MetaDex {
                    self.metas
                        .get(asset / 10_000)
                        .ok_or(L1Err::UnknownPdi)
                        .unwrap()
                }

                #[inline(always)]
                pub fn cursor(&self, asset: usize) -> PCursor<'_, $t> {
                    let dex: &PerpDex = self
                        .perp_dexes
                        .get(asset / 10_000)
                        .ok_or(L1Err::UnknownPdi)
                        .unwrap();
                    let scratch: Vec<Event> = Vec::new();
                    let local = asset % 10_000;
                    let book = dex.books.get(local).unwrap();
                    let c = PCursor {
                        pending: Vec::new(),
                        book,
                        ex: self,
                    };
                    drop(scratch);
                    c
                }
            }
        }
    };
}
exchange!(exm, ExM, 0x7c0, 0x3ac0);
exchange!(exl, ExL, 0x1330, 0x4630);

macro_rules! rest {
    ($m:ident, $callee:ident, $ex:ty, $name:ident) => {
        pub mod $callee {
            use super::*;

            /// Price shaping placeholder.
            #[inline(never)]
            pub fn shape(raw: &RawOrder, user: [u8; 20], ex: &$ex) -> Result<Order, L1Err> {
                if black_box(raw.asset) == 0xff {
                    panic!("shape");
                }
                black_box((raw, &user, ex));
                black_box(Err(L1Err::UnknownPdi))
            }

            /// Book insert placeholder.
            #[inline(never)]
            pub fn insert(
                b: &Book,
                asset: usize,
                mut o: Order,
                user: &[u8; 20],
                ex: &$ex,
                ev: &mut Vec<Event>,
            ) -> Result<u64, L1Err> {
                if black_box(asset) == 0xff {
                    panic!("insert");
                }
                // The target callee owns and may write its by-value argument.
                o._p0[0] = black_box(1);
                black_box((b, &mut o, user, ex, ev));
                black_box(Err(L1Err::UnknownPdi))
            }

            /// Pending-event flush placeholder.
            #[inline(never)]
            pub fn flush(ev: Vec<Event>, dex: usize, ex: &$ex) {
                if black_box(dex) == 0xff {
                    panic!("flush");
                }
                black_box((ev, ex));
            }

            pub fn finish(pending: Vec<Event>, asset: usize, ex: &$ex) {
                flush(pending, asset / 10_000, ex)
            }
        }

        pub mod $m {
            use super::{$callee::*, *};

            /// Shape one perp order, check it against its dex, rest it in its book and flush the events.
            #[inline(never)]
            pub fn $name(ex: &$ex, user: &[u8; 20], raw: &RawOrder) -> Result<u64, L1Err> {
                let asset = raw.asset;
                let order = shape(raw, *user, ex)?;
                if !order.skip_check {
                    let meta = ex.meta(asset);
                    meta.check_user(asset, user)?;
                }
                let PCursor {
                    mut pending,
                    book,
                    ex,
                } = ex.cursor(asset);
                let placed = insert(book, asset, order, user, ex, &mut pending)?;
                let asset = book.asset;
                finish(pending, asset, ex);
                Ok(placed)
            }
        }
    };
}
rest!(rest_a, callee_a, exm::ExM, ob_perp_rest_t2c2c5c0);
rest!(rest_b, callee_b, exl::ExL, ob_perp_rest_t5568a80);
rest!(rest_c, callee_c, exm::ExM, ob_perp_rest_t5569000);

type Rest<X> = fn(&X, &[u8; 20], &RawOrder) -> Result<u64, L1Err>;
pub static KEEP: (Rest<exm::ExM>, Rest<exl::ExL>, Rest<exm::ExM>) = (
    rest_a::ob_perp_rest_t2c2c5c0,
    rest_b::ob_perp_rest_t5568a80,
    rest_c::ob_perp_rest_t5569000,
);
