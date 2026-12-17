//! RE-006: independent reconstruction of the two node #115 "halt perp asset" functions.
//! Field names are inferred from layouts and call order. Callees are opaque placeholders.

use core::hint::black_box;
use std::collections::BTreeSet;
use std::sync::LazyLock;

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
}

/// Payload with an opaque, out-of-line destructor.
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

/// Item of the vector settled in the second phase (0x278 B).
#[repr(C)]
pub struct Position(pub Payload, pub [u64; 0x270 / 8]);
const _: [(); 0x278] = [(); size_of::<Position>()];

/// Perp book (0x120 B).
#[repr(C)]
pub struct Book([u64; 0x120 / 8]);

/// Object at `+0x188` of the per-dex book set.
#[repr(C)]
pub struct Triggers([u64; 4]);

/// Per-dex book set (0x200 B).
#[repr(C)]
pub struct PerpDex {
    pub books: Vec<Book>,
    _p0: [u8; 0x188 - 24],
    pub triggers: Triggers,
    _p1: [u8; 0x200 - 0x1a8],
}
const _: [(); 0x200] = [(); size_of::<PerpDex>()];

/// Per-dex metadata (0x510 B); `halted` is the asset set at `+0x4c8`.
#[repr(C)]
pub struct MetaDex {
    _p0: [u64; 0x4c8 / 8],
    pub halted: BTreeSet<usize>,
    _p1: [u64; 6],
}
const _: [(); 0x510] = [(); size_of::<MetaDex>()];

/// Origin of a settlement: tag byte plus a 32-byte hash.
#[repr(u8)]
pub enum Origin {
    None = 0,
    Tx([u8; 32]) = 1,
}

pub mod shared {
    use super::*;

    #[inline(never)]
    pub fn insert(s: &mut BTreeSet<usize>, a: usize) -> bool {
        if black_box(a) == 0xff {
            panic!("insert")
        }
        black_box(s);
        black_box(false)
    }

    #[inline(never)]
    pub fn tx_hash(chain: u8, height: u64, ctx: u64, i: u32) -> [u8; 32] {
        if black_box(ctx) == 0xff {
            panic!("tx_hash")
        }
        black_box((chain, height, i));
        black_box([1; 32])
    }
}

/// One exchange layout: metadata vector at `$meta`, chain byte at `$chain`, book sets at `$books`.
macro_rules! exchange {
    ($m:ident, $callee:ident, $Ex:ident, $positions:literal, $meta:literal, $chain:literal, $books:literal) => {
        #[repr(C)]
        pub struct $Ex {
            pub ctx: Option<u64>,
            _p0: [u8; 0x28 - 0x10],
            pub height: u64,
            _p1: [u8; $meta - 0x30],
            pub metas: Vec<MetaDex>,
            _p2: [u8; $chain - $meta - 24],
            pub chain: u8,
            _p3: [u8; $books - $chain - 1],
            pub perp_dexes: Vec<PerpDex>,
        }

        pub mod $m {
            use super::*;
            impl $Ex {
                #[inline]
                pub fn meta(&self, asset: usize) -> &MetaDex {
                    self.metas.get(asset / 10_000).ok_or(L1Err::UnknownPdi).unwrap()
                }

                #[inline]
                pub fn meta_mut(&mut self, asset: usize) -> &mut MetaDex {
                    self.metas.get_mut(asset / 10_000).ok_or(L1Err::UnknownPdi).unwrap()
                }

                #[inline]
                pub fn dex(&self, asset: usize) -> &PerpDex {
                    self.perp_dexes.get(asset / 10_000).ok_or(L1Err::UnknownPdi).unwrap()
                }

                /// Hash of the current transaction, or zeros outside of one.
                pub fn hash(&self) -> [u8; 32] {
                    match self.ctx {
                        Some(ctx) => shared::tx_hash(self.chain, self.height, ctx, 0),
                        None => [0; 32],
                    }
                }
            }
        }

        /// Opaque callees: only signatures and the ability to unwind are modelled.
        pub mod $callee {
            use super::*;

            unsafe extern "Rust" {
                #[link_name = $positions]
                pub safe fn positions(meta: &MetaDex, asset: usize, ex: &$Ex) -> Vec<Position>;
            }

            #[inline(never)]
            pub fn cancel_book(b: &Book, ex: &$Ex, ev: &mut Vec<Event>) {
                if black_box(1) == 0xff {
                    panic!("cancel_book")
                }
                black_box((b, ex, ev));
            }

            #[inline(never)]
            pub fn cancel_triggers(t: &Triggers, asset: usize, ex: &$Ex, ev: &mut Vec<Event>) {
                if black_box(asset) == 0xff {
                    panic!("cancel_triggers")
                }
                black_box((t, ex, ev));
            }

            #[inline(never)]
            pub fn flush(ev: Vec<Event>, dex: usize, ex: &$Ex) {
                if black_box(dex) == 0xff {
                    panic!("flush")
                }
                black_box((ev, ex));
            }

            #[inline(never)]
            pub fn settle(m: &MetaDex, p: &[Position], o: &Origin, x: Option<&u32>, k: u32, ev: &mut Vec<Event>) {
                if black_box(k) == 0xff {
                    panic!("settle")
                }
                black_box((m, p, o, x, ev));
            }
        }
    };
}
exchange!(exm, callee_m, ExM, "ob_dex_positions_m", 0x7c0, 0xb9a, 0x3ac0);
exchange!(exl, callee_l, ExL, "ob_dex_positions_l", 0x1330, 0x170a, 0x4630);

macro_rules! halt {
    ($m:ident, $callee:ident, $Ex:ident, $f:ident) => {
        pub mod $m {
            use super::{$callee::*, shared::insert, *};

            static METRICS: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([1, 2, 3]));

            fn settle_positions(ex: &$Ex, asset: usize) {
                let meta = ex.meta(asset);
                let positions = positions(meta, asset, ex);
                let mut pending: Vec<Event> = Vec::new();
                let h = ex.hash();
                settle(meta, &positions, &Origin::Tx(h), None, 0x30003, &mut pending);
                flush(pending, asset / 10_000, ex);
            }

            #[inline(never)]
            pub fn $f(ex: &mut $Ex, asset: usize) {
                let meta = ex.meta_mut(asset);
                if meta.halted.contains(&asset) {
                    LazyLock::force(&METRICS);
                    return;
                }
                insert(&mut meta.halted, asset);

                let dex = ex.dex(asset);
                let triggers = &dex.triggers;
                let mut pending: Vec<Event> = Vec::new();
                let book = dex.books.get(asset % 10_000).unwrap();
                cancel_book(book, ex, &mut pending);
                cancel_triggers(triggers, asset, ex, &mut pending);
                flush(pending, asset / 10_000, ex);
                LazyLock::force(&METRICS);

                settle_positions(ex, asset);
                LazyLock::force(&METRICS);
            }
        }
    };
}
halt!(halt_l, callee_l, ExL, ob_halt_perp_asset_t54c9c70);
halt!(halt_m, callee_m, ExM, ob_halt_perp_asset_t54ca190);

pub static KEEP: (fn(&mut ExL, usize), fn(&mut ExM, usize)) =
    (halt_l::ob_halt_perp_asset_t54c9c70, halt_m::ob_halt_perp_asset_t54ca190);
