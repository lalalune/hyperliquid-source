//! RE-006: independent reconstruction of the three node #115 "system spot order" functions.
//! Field names are inferred from layouts and call order. Callees are opaque placeholders.

use core::hint::black_box;
use core::mem::MaybeUninit;
use std::collections::{BTreeMap, VecDeque};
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

unsafe extern "Rust" {
    #[link_name = "ob_release"]
    safe fn release(e: &mut Payload);
    #[link_name = "ob_spot_touch"]
    safe fn spot_touch(s: &SpotState, a: Option<&u32>, b: Option<&u32>);
    #[link_name = "ob_qty_alert"]
    #[track_caller]
    safe fn qty_alert(kind: u32);
}

/// Payload with an opaque, out-of-line destructor.
pub struct Payload(pub u64);
impl Drop for Payload {
    #[inline(never)]
    fn drop(&mut self) {
        release(self)
    }
}

/// Pending spot event (0x2c8 B); only its size and its out-of-line drop are modelled.
#[repr(C)]
pub struct Event(pub Payload, pub [u64; 0x2c0 / 8]);
const _: [(); 0x2c8] = [(); size_of::<Event>()];

/// Fill record (0x288 B); `ntl` at `+0x268` is the only field read here.
#[repr(C)]
pub struct Fill {
    pub payload: Payload,
    _p0: [u64; 0x260 / 8],
    pub ntl: u64,
    _p1: [u64; 3],
}
const _: [(); 0x288] = [(); size_of::<Fill>()];

/// Two-representation ordered map: a sorted ring, or a B-tree under the `i64::MIN` capacity niche.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline(always)]
    fn get_with(&self, k: &K, search: fn(&VecDeque<(K, V)>, &K) -> Result<usize, usize>) -> Option<&V> {
        match self {
            L1Map::Small(ring) => search(ring, k).ok().and_then(|i| ring.get(i)).map(|(_, v)| v),
            L1Map::Large(tree) => tree.get(k),
        }
    }
}

/// Per-token spot balance.
#[derive(Copy, Clone, Default)]
#[repr(C)]
pub struct Balance {
    pub total: u64,
    pub hold: u64,
    pub entry_ntl: u64,
}

/// Per-user spot state (0x50 B).
#[repr(C)]
pub struct UserState {
    pub balances: L1Map<usize, Balance>,
    pub rest: [u64; 6],
}
const _: [(); 0x50] = [(); size_of::<UserState>()];

impl Default for UserState {
    #[inline(never)]
    fn default() -> Self {
        black_box(Self { balances: L1Map::Large(BTreeMap::new()), rest: [0; 6] })
    }
}

/// Spot clearinghouse prefix, up to the user map at `+0x370`.
#[repr(C)]
pub struct SpotState {
    _p0: [u8; 0x370],
    pub users: u64,
}

/// Clock at exchange `+0x60`: packed date, seconds, nanoseconds.
#[derive(Clone, Copy)]
pub struct Clock {
    date: i32,
    seconds: u32,
    nanos: u32,
}

impl Clock {
    /// Days from the common era of a date packed as year, ordinal and flags.
    fn days(self) -> i32 {
        let mut year = (self.date >> 13) - 1;
        let mut days = 0;
        if year < 0 {
            let excess = 1 + (-year) / 400;
            year += excess * 400;
            days -= excess * 146_097;
        }
        let century = year / 100;
        days += ((year * 1461) >> 2) - century + (century >> 2);
        days + ((self.date as u32 >> 4) & 0x1ff) as i32
    }

    #[inline]
    fn subsec_millis(self) -> u32 {
        self.nanos / 1_000_000
    }

    #[inline]
    fn timestamp(self) -> i64 {
        (self.days() as i64 - 719_163) * 86_400 + self.seconds as i64
    }

    #[inline]
    fn timestamp_millis(self) -> i64 {
        let as_ms = self.timestamp() * 1000;
        as_ms + self.subsec_millis() as i64
    }

    #[inline]
    fn millis(self) -> u64 {
        self.timestamp_millis().max(0) as u64
    }
}

/// Spot book (0x120 B).
#[repr(C)]
pub struct Book([u64; 0x120 / 8]);

/// Origin of a fill batch: tag byte plus a 32-byte hash. Passed through unread.
#[repr(u8)]
pub enum Origin {
    None = 0,
    Tx([u8; 32]) = 1,
}

/// Tag 1 carries the size in base units.
#[repr(C, u64)]
pub enum Size {
    Other = 0,
    Base(u64) = 1,
}

/// Order core (0xb8 B). Only the fields written here are named by position.
#[repr(C)]
pub struct Order {
    pub sz: Size,
    pub opt_10: Option<u64>,
    pub opt_20: Option<u64>,
    pub children: Vec<u64>,
    pub cause: u64,
    pub raw_50: MaybeUninit<u64>,
    pub extra: Option<(Vec<[u64; 4]>, [u64; 4])>,
    pub limit_px: u64,
    pub time: u64,
    pub flag_a0: bool,
    pub cloid: Option<[u8; 16]>,
    pub byte_b2: u8,
}

/// Order with its owner (0xe0 B). `prio` is declared last but laid out before `user`.
pub struct UserOrder {
    pub order: Order,
    pub user: [u8; 20],
    pub byte_dc: u8,
    pub prio: Option<u64>,
}
const _: () = assert!(
    size_of::<UserOrder>() == 0xe0
        && core::mem::offset_of!(UserOrder, prio) == 0xb8
        && core::mem::offset_of!(UserOrder, user) == 0xc8
        && core::mem::offset_of!(UserOrder, byte_dc) == 0xdc
);

/// Order error (0x20 B). 27 variants, so `Ok` takes niche `0x800000000000001b`; the variant that
/// owns a string is neither the first nor the last. Its exact index is not established.
pub enum OrderError {
    V0(u64), V1(u64), V2(u64), V3(u64), V4(u64), V5(u64), V6(u64), V7(u64), V8(u64), V9(u64),
    V10(u64), V11(u64), V12(u64),
    Text(String, u64),
    V14(u64), V15(u64), V16(u64), V17(u64), V18(u64), V19(u64), V20(u64), V21(u64), V22(u64),
    V23(u64), V24(u64), V25(u64), V26(u64),
}
const _: [(); 0x20] = [(); size_of::<Result<(u64, u64), OrderError>>()];

/// Result of a book insertion (0x58 B): the fills, a map, and the word returned to the caller.
#[repr(C)]
pub struct Placed {
    pub fills: Vec<Fill>,
    pub touched: L1Map<u64, (u64, Vec<u64>, u64)>,
    pub word_38: u64,
    _p: [u64; 3],
}
const _: [(); 0x58] = [(); size_of::<Placed>()];

/// Quantity addition: an overflow is reported and saturates.
#[inline]
pub fn add_qty(a: u64, b: u64) -> u64 {
    match a.checked_add(b) {
        Some(v) => v,
        None => {
            qty_alert(0);
            a.saturating_add(b)
        }
    }
}

/// The system address `0xeeee...ee`.
const SYSTEM: [u8; 20] = [0xee; 20];

#[inline]
pub fn system_address() -> [u8; 20] {
    [0xee; 20]
}

pub mod shared {
    use super::*;

    #[inline(never)]
    pub fn user_lookup<'a>(m: &'a u64, u: &[u8; 20]) -> Option<&'a UserState> {
        if black_box(1) == 2 {
            panic!("user_lookup")
        }
        black_box((m, u));
        black_box(None)
    }

    #[inline(never)]
    pub fn settle(s: &SpotState, f: &[Fill], o: &Origin, a: Option<&u32>, b: Option<&u32>, ev: &mut Vec<Event>) {
        if black_box(1) == 2 {
            panic!("settle")
        }
        black_box((s, f, o, a, b, ev));
    }
}

/// One exchange layout: spot books at `$books`.
macro_rules! exchange {
    ($m:ident, $Ex:ident, $books:literal) => {
        #[repr(C)]
        pub struct $Ex {
            _p0: [u8; 0x60],
            pub now: Clock,
            _p1: [u8; 0x80 - 0x6c],
            pub spot: SpotState,
            _p2: [u8; $books - 0x80 - 0x378],
            pub books: Vec<Book>,
        }

        pub mod $m {
            use super::*;

            impl $Ex {
                /// `books.rs:19:47`: an empty event batch is live across the lookup.
                #[inline]
                pub fn spot_book(&self, asset: usize) -> (&Book, &Self) {
                    let _pending: Vec<Event> = Vec::new();
                    (self.books.get(asset).unwrap(), self)
                }
            }

            #[inline(never)]
            pub fn insert(
                b: &Book, mut o: UserOrder, p: Option<u64>, ex: &$Ex, ev: &mut Vec<Event>,
            ) -> Result<Placed, OrderError> {
                if black_box(1) == 2 {
                    panic!("insert")
                }
                black_box((b, &mut o, p, ex, ev));
                black_box(Err(OrderError::V1(1)))
            }

            #[inline(never)]
            pub fn flush(ev: Vec<Event>, ex: &$Ex) {
                if black_box(1) == 2 {
                    panic!("flush")
                }
                black_box((ev, ex));
            }
        }
    };
}
exchange!(exm, ExM, 0x3ad8);
exchange!(exl, ExL, 0x4648);
exchange!(exm2, ExM2, 0x3ad8);

macro_rules! system_order {
    ($m:ident, $x:ident, $Ex:ident, $f:ident) => {
        pub mod $m {
            use super::{shared::*, $x::*, *};

            static EMPTY: LazyLock<UserState> = LazyLock::new(UserState::default);
            static METRICS: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([1, 2, 3]));

            /// Placeholder for `0x45584b0`. It stays in this unit and free of panics, so the
            /// compiler sees that it only reads memory.
            #[inline(never)]
            pub fn ring_search(r: &VecDeque<(usize, Balance)>, k: &usize) -> Result<usize, usize> {
                let (a, b) = r.as_slices();
                if let Some((x, _)) = b.first() {
                    if x <= k {
                        let n = a.len();
                        return b
                            .binary_search_by(|(key, _)| key.cmp(k))
                            .map(|i| i.wrapping_add(n))
                            .map_err(|i| i.wrapping_add(n));
                    }
                }
                a.binary_search_by(|(key, _)| key.cmp(k))
            }

            #[inline]
            fn user_state(s: &SpotState, user: [u8; 20]) -> &UserState {
                user_lookup(&s.users, &user).unwrap_or(&EMPTY)
            }

            #[inline]
            fn user_balance(s: &UserState, token: usize) -> Balance {
                s.balances.get_with(&token, ring_search).copied().unwrap_or_default()
            }

            #[inline]
            fn has_balance(s: &SpotState, user: [u8; 20], token: usize) -> bool {
                let state = user_state(s, user);
                user_balance(state, token).total != 0
            }

            #[inline(never)]
            fn $f(
                ex: &mut $Ex, asset: usize, px: u64, sz: u64, origin: &Origin, cause: u64,
            ) -> Result<(u64, u64), OrderError> {
                let spot = &ex.spot;
                if has_balance(spot, system_address(), 0) {
                    LazyLock::force(&METRICS);
                    spot_touch(spot, None, None);
                }
                let order = UserOrder {
                    order: Order {
                        sz: Size::Base(sz),
                        opt_10: None,
                        opt_20: None,
                        children: Vec::new(),
                        cause,
                        raw_50: MaybeUninit::uninit(),
                        extra: None,
                        limit_px: px,
                        time: ex.now.millis(),
                        flag_a0: false,
                        cloid: None,
                        byte_b2: 1,
                    },
                    user: SYSTEM,
                    byte_dc: 1,
                    prio: None,
                };

                let (book, ex) = ex.spot_book(asset);
                let mut pending = Vec::new();
                let r = 'place: {
                    let res = insert(book, order, None, ex, &mut pending);
                    let placed = match res {
                        Ok(p) => p,
                        Err(e) => break 'place Err(e),
                    };
                    settle(&ex.spot, &placed.fills, origin, None, None, &mut pending);
                    let mut ntl = 0;
                    for f in &placed.fills {
                        ntl = add_qty(ntl, f.ntl);
                    }
                    Ok((placed.word_38, ntl))
                };
                flush(pending, ex);
                r
            }

            /// Direct caller: the target body is internal (no `sret` return copy).
            #[inline(never)]
            pub fn call(ex: &mut $Ex, asset: usize, px: u64, sz: u64, o: &Origin, cause: u64) -> u64 {
                match $f(ex, asset, px, sz, o, cause) {
                    Ok((x, y)) => x ^ y,
                    Err(_) => 0,
                }
            }
        }
    };
}
system_order!(place_m2, exm2, ExM2, ob_system_spot_order_t2bedf20);
system_order!(place_m, exm, ExM, ob_system_spot_order_t54c8bf0);
system_order!(place_l, exl, ExL, ob_system_spot_order_t54c9200);

type Call<E> = fn(&mut E, usize, u64, u64, &Origin, u64) -> u64;
pub static KEEP: (Call<ExM2>, Call<ExM>, Call<ExL>) = (place_m2::call, place_m::call, place_l::call);
