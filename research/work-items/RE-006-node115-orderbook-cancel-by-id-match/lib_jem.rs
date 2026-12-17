//! RE-006 node #115: cancel one order by id (0x55f77c0, 0x55f8530, 0x2c6ad70), 1,589 B each.
//!
//! Independently authored from the disassembly. Names and field meanings are inferences; callees are
//! placeholders with the call shape seen in the target. Nothing built here is ever run.
//! One `mod` per function: codegen-units=256 puts each in its own unit, as the callees need.
use core::hint::black_box;
use std::collections::BTreeMap;
use std::time::Instant;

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

/// Error enum (0x70 B). Only `Reject` and `SpotOff` are built here. The owning variants are
/// placeholders: they keep the drop glue a large out-of-line function, as `0x5630000` is.
#[repr(u16)]
pub enum L1Err {
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    List2(Vec<String>) = 2,
    Dyn3(Box<dyn core::any::Any + Send>) = 3,
    Nested(Vec<Vec<String>>, Box<[String; 9]>) = 0x3d,
    Map(BTreeMap<String, Vec<String>>) = 0x9a,
    Reject { reason: u8, asset: u32 } = 0xc9,
    Pairs(Vec<(String, String)>, Vec<Box<dyn core::any::Any + Send>>) = 0xf1,
    SpotOff = 0x108,
    Mixed(BTreeMap<u64, String>, Vec<(Vec<u64>, String)>) = 0x160,
    Last = 0x1a1,
}
const _: [(); 0x70] = [(); size_of::<Result<(), L1Err>>()];

#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);
#[derive(Clone, Copy)]
pub struct Cloid(pub [u8; 16]);
#[derive(Clone, Copy)]
pub enum OrderId {
    Oid(u64),
    Cloid(Cloid),
}
#[derive(Clone, Copy)]
pub enum Market {
    Perp(usize),
    Spot(usize),
}
/// Reason byte of `L1Err::Reject`: 0 is an unknown client id, the book guard returns 0 or 1.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Why {
    Missing = 0,
    Other = 1,
}
/// Where the cancel comes from. The tag has at least three values (it is not lowered to `bool`).
#[derive(Clone, Copy)]
pub enum Origin {
    Action(u8),
    Other,
    Third,
}

pub struct UserMap(u64);
pub struct CloidMap(u64);
#[repr(C)]
pub struct UserOrders {
    _p: [u64; 7],
    pub by_cloid: CloidMap,
}
#[repr(C)]
pub struct Book {
    _p0: [u64; 7],
    pub users: UserMap,
    _p1: [u64; 28],
}
const _: [(); 0x120] = [(); size_of::<Book>()];
pub struct Registry(u64);
pub struct Meta(u64);
pub trait Observer {
    fn slot_18(&self);
    fn slot_20(&self);
    fn slot_28(&self);
    fn slot_30(&self);
    fn cancel(&mut self, user: &User, failed: bool, at: Instant);
}

unsafe extern "Rust" {
    /// GOT slot 0x64e5b38.
    #[link_name = "ob_resolve"]
    safe fn resolve(asset: u32, registry: &Registry, meta: &Meta) -> Result<Market, L1Err>;
    /// GOT slot 0x64e1028.
    #[link_name = "ob_one_in"]
    safe fn one_in(n: u32) -> bool;
}

/// Map lookups (0x4716950 and 0x4716730): opaque bodies, only the signatures matter.
pub mod callee {
    use super::*;
    #[inline(never)]
    pub fn get_user<'a>(m: &'a UserMap, u: &User) -> Option<&'a UserOrders> {
        if black_box(1) == 2 {
            panic!("u")
        }
        black_box((m, u));
        black_box(None)
    }
    #[inline(never)]
    pub fn get_cloid<'a>(m: &'a CloidMap, c: &Cloid) -> Option<&'a u64> {
        if black_box(1) == 2 {
            panic!("c")
        }
        black_box((m, c));
        black_box(None)
    }
}
impl UserMap {
    #[inline]
    pub fn of(&self, user: User) -> Option<&UserOrders> {
        callee::get_user(self, &user)
    }
}
impl Book {
    #[inline]
    pub fn by_cloid(&self, user: User, cloid: &Cloid) -> Option<u64> {
        let orders = self.users.of(user)?;
        callee::get_cloid(&orders.by_cloid, cloid).copied()
    }
}

/// One exchange layout and its opaque callees.
macro_rules! exchange {
    ($m:ident, $Ex:ident, $registry:literal, $count:literal, $books:literal, $obs:literal, $off:literal) => {
        #[repr(C)]
        pub struct $Ex {
            _p0: [u8; 0x90],
            pub meta: Meta,
            _p1: [u8; $registry - 0x98],
            pub registry: Registry,
            _p2: [u8; $count - $registry - 8],
            pub cancels: u64,
            _p3: [u8; $books - $count - 8],
            pub books: Vec<Book>,
            _p4: [u8; $obs - $books - 24],
            pub observer: Option<Box<dyn Observer>>,
            _p5: [u8; $off - $obs - 16],
            pub spot_off: bool,
        }
        pub mod $m {
            use super::*;
            #[inline(never)]
            pub fn perp_book(i: usize, ex: &$Ex) -> &Book {
                if black_box(1) == 2 {
                    panic!("b")
                }
                black_box((i, ex));
                black_box(&ex.books[0])
            }
            #[inline(never)]
            pub fn guard_perp(b: &Book, u: &User, oid: u64) -> Option<Why> {
                if black_box(1) == 2 {
                    panic!("p")
                }
                black_box((b, u, oid));
                black_box(None)
            }
            #[inline(never)]
            pub fn guard_spot(b: &Book, u: &User, oid: u64) -> Option<Why> {
                if black_box(1) == 2 {
                    panic!("s")
                }
                black_box((b, u, oid));
                black_box(None)
            }
            #[inline(never)]
            pub fn cancel_perp(ex: &mut $Ex, i: usize, oid: u64, u: &User, why: Option<Why>) -> Result<(), L1Err> {
                if black_box(1) == 2 {
                    panic!("p")
                }
                black_box((ex, i, u, oid, why));
                black_box(Ok(()))
            }
            #[inline(never)]
            pub fn cancel_spot(ex: &mut $Ex, i: usize, oid: u64, u: &User, why: Option<Why>) -> Result<(), L1Err> {
                if black_box(1) == 2 {
                    panic!("s")
                }
                black_box((ex, i, u, oid, why));
                black_box(Ok(()))
            }
        }
    };
}
exchange!(ex_l, ExL, 0x1330, 0x16c8, 0x4648, 0x4de8, 0x4e1c);
exchange!(ex_m, ExM, 0x7c0, 0xb58, 0x3ad8, 0x4278, 0x42ac);

/// The caller's four captured references, passed by pointer.
pub struct Cancel<'a> {
    pub user: &'a User,
    pub asset: &'a u32,
    pub id: &'a OrderId,
    pub check: &'a bool,
}

macro_rules! cancel {
    ($m:ident, $caller:ident, $x:ident, $Ex:ident, $f:ident) => {
        pub mod $m {
            use super::{$x::*, *};

            /// More users of the error drop glue, so it stays out of line.
            #[inline(never)]
            pub fn drop_one(e: L1Err, f: bool) {
                if f {
                    black_box(1);
                }
                drop(e)
            }
            #[inline(never)]
            pub fn drop_all(e: Vec<L1Err>) {
                drop(e)
            }

            /// Resolve the id to an order id and, if asked, run the book's guard.
            fn find(
                user: &User,
                book: &Book,
                id: OrderId,
                check: bool,
                guard: impl Fn(&Book, &User, u64) -> Option<Why>,
            ) -> Result<u64, Why> {
                let oid = match id {
                    OrderId::Oid(oid) => oid,
                    OrderId::Cloid(cloid) => book.by_cloid(*user, &cloid).ok_or(Why::Missing)?,
                };
                if check {
                    if let Some(why) = guard(book, user, oid) {
                        return Err(why);
                    }
                }
                Ok(oid)
            }

            fn perp(ex: &mut $Ex, user: &User, asset: u32, i: usize, id: OrderId, check: bool) -> Result<(), L1Err> {
                let owner = *user;
                let oid = find(&owner, perp_book(i, ex), id, check, guard_perp)
                    .map_err(|why| L1Err::Reject { reason: why as u8, asset })?;
                cancel_perp(ex, i, oid, user, None)
            }

            fn spot(ex: &mut $Ex, user: User, asset: u32, i: usize, id: OrderId, check: bool) -> Result<(), L1Err> {
                let owner = user;
                let oid = find(&owner, &ex.books[i], id, check, guard_spot)
                    .map_err(|why| L1Err::Reject { reason: why as u8, asset })?;
                cancel_spot(ex, i, oid, &user, None)
            }

            fn cancel(ex: &mut $Ex, user: User, asset: u32, id: OrderId, check: bool) -> Result<(), L1Err> {
                let market = resolve(asset, &ex.registry, &ex.meta)?;
                let at = Instant::now();
                let res = match market {
                    Market::Spot(i) => {
                        if ex.spot_off {
                            return Err(L1Err::SpotOff);
                        }
                        spot(ex, user, asset, i, id, check)
                    }
                    Market::Perp(i) => perp(ex, &user, asset, i, id, check),
                };
                if let Some(o) = &mut ex.observer {
                    o.cancel(&user, res.is_err(), at);
                }
                if res.is_ok() {
                    ex.cancels = ex.cancels.saturating_add(1);
                }
                res
            }

            /// Time `f`: always for most action kinds, one call in 50 for the frequent ones.
            fn timed<R>(ex: &mut $Ex, origin: Origin, f: impl FnOnce(&mut $Ex) -> R) -> R {
                let timed = match origin {
                    Origin::Action(kind) if !matches!(kind, 0 | 2 | 3 | 4 | 12 | 14) => true,
                    _ => one_in(50),
                };
                let start = timed.then(Instant::now);
                let res = f(ex);
                if let Some(start) = start {
                    let _ = start.elapsed();
                }
                res
            }

            #[inline(never)]
            pub fn $f(ex: &mut $Ex, origin: Origin, c: Cancel) -> Result<(), L1Err> {
                timed(ex, origin, |ex| {
                    let c = c;
                    cancel(ex, *c.user, *c.asset, *c.id, *c.check)
                })
            }
        }
        /// Caller in another unit: the function keeps external linkage.
        pub mod $caller {
            use super::{$m::*, *};
            pub fn call(ex: &mut $Ex, origin: Origin, c: Cancel) -> Result<(), L1Err> {
                $f(ex, origin, c)
            }
        }
    };
}
cancel!(cancel_a, caller_a, ex_l, ExL, ob_cancel_order_t55f77c0);
cancel!(cancel_b, caller_b, ex_m, ExM, ob_cancel_order_t55f8530);
cancel!(cancel_c, caller_c, ex_m, ExM, ob_cancel_order_t2c6ad70);

type Call<E> = fn(&mut E, Origin, Cancel) -> Result<(), L1Err>;
type Drops = (fn(L1Err, bool), fn(Vec<L1Err>));
pub static KEEP: (Call<ExL>, Call<ExM>, Call<ExM>, Drops, Drops, Drops) = (
    caller_a::call,
    caller_b::call,
    caller_c::call,
    (cancel_a::drop_one, cancel_a::drop_all),
    (cancel_b::drop_one, cancel_b::drop_all),
    (cancel_c::drop_one, cancel_c::drop_all),
);
