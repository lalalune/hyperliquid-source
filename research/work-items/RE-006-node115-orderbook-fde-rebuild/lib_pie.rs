//! Independently authored reconstructions of node #115 `l1` order-book
//! functions (PIE relocation model pool). Each `mod` is its own codegen unit
//! (`-C codegen-units=256`), so cross-module helpers are only inlined by the
//! post-link ThinLTO pass, as in the multi-CGU `l1` crate of the target.
#![forbid(unsafe_code)]
#![allow(dead_code)]

/// `l1/src/qtys`-style alerting saturating arithmetic on raw sizes.
pub mod qty {
    use core::panic::Location;

    #[inline]
    #[track_caller]
    pub fn sat_sub_bug_assign(dst: &mut u64, b: u64) {
        match dst.checked_sub(b) {
            Some(v) => *dst = v,
            None => {
                ob_stubs::bug_log(0, Location::caller());
                *dst = 0;
            }
        }
    }

    #[inline]
    #[track_caller]
    pub fn sat_add_bug_assign(dst: &mut u64, b: u64) {
        match dst.checked_add(b) {
            Some(v) => *dst = v,
            None => {
                ob_stubs::bug_log(0, Location::caller());
                *dst = dst.saturating_add(b);
            }
        }
    }
}

/// Per-user resting-size aggregate, maintained outside the book module.
pub mod user_state {
    use crate::qty::{sat_add_bug_assign, sat_sub_bug_assign};

    /// Per-user resting-size aggregate (`total_sz` at +0x70).
    #[repr(C)]
    pub struct UserLevelState {
        _pad0: [u8; 0x70],
        pub total_sz: u64,
    }

    impl UserLevelState {
        pub fn replace_sz(&mut self, old_sz: u64, new_sz: u64) {
            sat_sub_bug_assign(&mut self.total_sz, old_sz);
            sat_add_bug_assign(&mut self.total_sz, new_sz);
        }
    }
}

pub mod book {
    use crate::qty::{sat_add_bug_assign, sat_sub_bug_assign};
    use crate::user_state::UserLevelState;
    use ob_stubs::{InnerDiff2b0, InnerDiff2c0, OuterDiff2b8, OuterDiff2c8};

    /// Resting book order (fields used here only).
    #[repr(C)]
    pub struct BookOrder {
        _pad0: [u8; 0xb0],
        pub limit_px: i64,
        _pad1: [u8; 0xd2 - 0xb8],
        pub side: u8,
        _pad2: [u8; 0xe0 - 0xd3],
        pub sz: u64,
        _pad3: [u8; 8],
        pub oid: u64,
        pub user: [u8; 20],
    }

    macro_rules! modify_order_sz {
        ($name:ident, $outer:ident, $inner:ident) => {
            #[inline(never)]
            pub fn $name(
                order: &mut BookOrder,
                asset: usize,
                new_sz: u64,
                diffs: &mut Vec<$outer>,
                level_total_sz: &mut u64,
                user_state: Option<&mut UserLevelState>,
            ) {
                let old_sz = order.sz;
                if new_sz == old_sz {
                    return;
                }
                let side = order.side;
                order.sz = new_sz;
                let user = order.user;
                let limit_px = order.limit_px;
                let oid = order.oid;
                diffs.push($outer::Inner($inner::Modify { old_sz, new_sz, limit_px, asset, oid, user, side }));
                sat_sub_bug_assign(level_total_sz, old_sz);
                sat_add_bug_assign(level_total_sz, new_sz);
                if let Some(us) = user_state {
                    us.replace_sz(old_sz, new_sz);
                } else {
                    let _ = u64::try_from(limit_px).unwrap();
                }
            }
        };
    }
    modify_order_sz!(ob_modify_order_sz_t25da200, OuterDiff2c8, InnerDiff2c0);
    modify_order_sz!(ob_modify_order_sz_t25da3e0, OuterDiff2b8, InnerDiff2b0);
}

/// Shared node #115 `l1` error envelope (0x70 B, 16-aligned, `u16` tag). The
/// node's enum has > 0x1a0 variants, many owning heap data, so its drop glue
/// is a large out-of-line function that may unwind; the payload variants
/// below only model that shape.
pub mod err {
    #[repr(u16)]
    pub enum L1Err {
        Pad([u128; 6]) = 0,
        Msg1(String) = 1,
        List2(Vec<String>) = 2,
        Dyn3(Box<dyn core::any::Any + Send>) = 3,
        Msg4(String) = 4,
        List5(Vec<String>) = 5,
        Dyn6(Box<dyn core::any::Any + Send>) = 6,
        Msg7(String) = 7,
        List8(Vec<String>) = 8,
        Dyn9(Box<dyn core::any::Any + Send>) = 9,
        Msg10(String) = 10,
        List11(Vec<String>) = 11,
        Dyn12(Box<dyn core::any::Any + Send>) = 12,
        Opaque13(ob_stubs::UnwindDrop) = 13,
        UnknownPdi = 0x156,
        Last = 0x1a1,
    }

    impl core::fmt::Debug for L1Err {
        #[inline(never)]
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("L1Err")
        }
    }
}

/// `l1/src/books.rs:19:47`: perp book cursor. A wire asset id selects the perp
/// dex (`asset / 10_000`, `UnknownPdi` = 0x156 when absent) and its local
/// book (`asset % 10_000`); the cursor starts with no pending events.
pub mod cursor {
    use crate::err::L1Err;
    use ob_stubs::{OuterDiff2b8, OuterDiff2c8};

    /// `Book` (0x120 B).
    #[repr(C)]
    pub struct Book(pub [u64; 0x120 / 8]);

    /// Per-dex book set (0x200 B).
    #[repr(C)]
    pub struct PerpDex {
        pub books: Vec<Book>,
        _pad: [u8; 0x200 - 24],
    }

    pub struct Cursor<'a, T, X> {
        pub pending: Vec<T>,
        pub book: &'a Book,
        pub ex: &'a X,
    }

    macro_rules! exchange {
        ($t:ident, $off:expr) => {
            /// Exchange state with the perp dex vector at the given offset.
            #[repr(C)]
            pub struct $t {
                _p0: [u8; $off],
                pub perp_dexes: Vec<PerpDex>,
            }
        };
    }
    exchange!(ExM, 0x3ac0);
    exchange!(ExL, 0x4630);

    macro_rules! perp_cursor {
        ($name:ident, $ex:ident, $ev:ident) => {
            impl $ex {
                #[inline(never)]
                pub fn $name(&self, asset: usize) -> Cursor<'_, $ev, $ex> {
                    let dex = self.perp_dexes.get(asset / 10_000).ok_or(L1Err::UnknownPdi).unwrap();
                    let local = asset % 10_000;
                    let scratch: Vec<$ev> = Vec::new();
                    let book = dex.books.get(local).unwrap();
                    let c = Cursor { pending: Vec::new(), book, ex: self };
                    drop(scratch);
                    c
                }
            }
        };
    }
    perp_cursor!(ob_perp_cursor_t2c68a80, ExM, OuterDiff2c8);
    perp_cursor!(ob_perp_cursor_t55e9f00, ExM, OuterDiff2b8);
    perp_cursor!(ob_perp_cursor_t55e9dd0, ExL, OuterDiff2b8);
}

/// `l1/src/books.rs:14:16`: price both legs of an asset pair. A leg equal to
/// the reference asset keeps its book price; any other leg is converted by an
/// out-of-crate helper that returns a non-zero price or a one-byte error.
pub mod legs {
    use ob_stubs::{convert_px, PxCtx, PxErr, PxExtra};

    /// `Book` (0x120 B) with the price word at +0x108.
    #[repr(C)]
    pub struct Book {
        _p0: [u8; 0x108],
        pub px: u64,
        _p1: [u8; 0x10],
    }

    #[repr(C)]
    pub struct Books {
        pub books: Vec<Book>,
    }

    pub enum Leg {
        Px(u64),
        Err(PxErr),
    }

    pub struct Pair<T>(pub T, pub T);

    impl<T: Copy> Pair<T> {
        #[inline(never)]
        pub fn ob_map_t46deb90<U>(&self, f: impl Fn(T) -> U) -> Pair<U> {
            let Pair(a, b) = *self;
            Pair(f(a), f(b))
        }
    }

    pub fn leg_prices(books: &Books, reference: &usize, ctx: &PxCtx, extra: &PxExtra, pair: &Pair<usize>) -> Pair<Leg> {
        pair.ob_map_t46deb90(|i| {
            let px = books.books[i].px;
            if i == *reference {
                Leg::Px(px)
            } else {
                let c = convert_px(ctx, i, px, extra);
                if c.px == 0 {
                    Leg::Err(c.status)
                } else {
                    Leg::Px(c.px)
                }
            }
        })
    }
}

/// `l1/src/books.rs:19:47`: cancel one resting order by `(user, oid)` on the
/// book of a spot asset, queue the completion marker, flush the pending
/// events and map a non-success status to error 0xc9 with the wire asset id.
pub mod cancel {
    use crate::cursor::{Book, Cursor};
    use core::mem::MaybeUninit;
    use ob_stubs::{Marker, OuterDiff2c8};

    pub type Address = [u8; 20];

    /// Status byte returned by the book cancel; 2 is success.
    #[repr(u8)]
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum CancelStatus {
        S0 = 0,
        S1 = 1,
        Done = 2,
        S3 = 3,
    }

    #[repr(C)]
    pub struct Meta(pub [u64; 16]);

    pub enum Asset {
        Perp(usize),
        Spot(usize),
    }

    /// Result envelope: `Ok` is tag 0x1a2, the cancel failure is tag 0xc9.
    #[repr(u16)]
    pub enum Outcome {
        Pad([u128; 6]) = 0,
        CancelFailed { status: CancelStatus, asset: u32 } = 0xc9,
        Ok = 0x1a2,
    }

    macro_rules! exchange {
        ($t:ident, $off:expr) => {
            #[repr(C)]
            pub struct $t {
                _p0: [u8; 0x90],
                pub meta: Meta,
                _p1: [u8; $off - 0x90 - 0x80],
                pub books: Vec<Book>,
            }
        };
    }
    exchange!(ExM, 0x3ad8);
    exchange!(ExL, 0x4648);

    macro_rules! cursor {
        ($ex:ident) => {
            impl $ex {
                /// `Books::cursor(idx)` (`books.rs:19:47`), inlined into its callers.
                #[inline(always)]
                pub fn cursor(&self, idx: usize) -> Cursor<'_, OuterDiff2c8, $ex> {
                    let scratch: Vec<OuterDiff2c8> = Vec::new();
                    let book = self.books.get(idx).unwrap();
                    let c = Cursor { pending: Vec::new(), book, ex: self };
                    drop(scratch);
                    c
                }
            }
        };
    }
    cursor!(ExM);
    cursor!(ExL);

    macro_rules! cancel_by_oid {
        ($name:ident, $ex:ident, $cancel:ident, $flush:ident) => {
            #[inline(never)]
            pub fn $name(out: &mut MaybeUninit<Outcome>, ex: &$ex, idx: usize, oid: u64, user: &Address, flag: bool) {
                let Cursor { mut pending, book, ex: _ } = ex.cursor(idx);
                let status = crate::cancel_impl::$cancel(book, user, oid, ex, &mut pending, flag);
                pending.push(OuterDiff2c8::Flush(Marker::Done));
                crate::cancel_impl::$flush(pending, ex);
                if status == CancelStatus::Done {
                    out.write(Outcome::Ok);
                } else {
                    out.write(Outcome::CancelFailed { status, asset: crate::cancel_impl::wire_asset_id(Asset::Spot(idx), &ex.meta) });
                }
            }
        };
    }
    cancel_by_oid!(ob_cancel_by_oid_t2c31ae0, ExM, book_cancel_a, flush_a);
    cancel_by_oid!(ob_cancel_by_oid_t5573680, ExL, book_cancel_b, flush_b);
    cancel_by_oid!(ob_cancel_by_oid_t5573bb0, ExM, book_cancel_c, flush_c);
}

/// Out-of-line callees of `cancel` (placeholder bodies, call boundary only).
pub mod cancel_impl {
    use crate::cancel::{Address, Asset, CancelStatus, ExL, ExM, Meta};
    use crate::cursor::Book;
    use core::hint::black_box;
    use ob_stubs::OuterDiff2c8;

    macro_rules! callees {
        ($cancel:ident, $flush:ident, $ex:ident) => {
            #[inline(never)]
            pub fn $cancel(book: &Book, user: &Address, oid: u64, ex: &$ex, pending: &mut Vec<OuterDiff2c8>, flag: bool) -> CancelStatus {
                black_box((book, user, oid, ex as *const $ex, pending, flag));
                black_box(CancelStatus::Done)
            }
            #[inline(never)]
            pub fn $flush(pending: Vec<OuterDiff2c8>, ex: &$ex) {
                black_box((&pending, ex as *const $ex));
            }
        };
    }
    callees!(book_cancel_a, flush_a, ExM);
    callees!(book_cancel_b, flush_b, ExL);
    callees!(book_cancel_c, flush_c, ExM);

    #[inline(never)]
    pub fn wire_asset_id(asset: Asset, meta: &Meta) -> u32 {
        black_box((&asset, meta));
        black_box(0)
    }
}

/// Minimal model of the vendored `indexmap` call boundary used by the book:
/// `get_index_of` stays out of line, `get` indexes the entry vector.
pub mod omap {
    use core::hint::black_box;

    pub struct Bucket<V> {
        pub hash: u64,
        pub key: u64,
        pub value: V,
    }

    #[repr(C)]
    pub struct OidMap<V> {
        pub entries: Vec<Bucket<V>>,
        pub table: [usize; 4],
    }

    impl<V> OidMap<V> {
        #[inline(never)]
        pub fn get_index_of(&self, key: u64) -> Option<usize> {
            black_box((self as *const Self, key));
            black_box(None)
        }

        /// Hash-table probe (`0x26f5c10` in node #115), out of line.
        #[inline(never)]
        pub fn probe(&self, hash: u64, key: &u64) -> Option<usize> {
            black_box((self as *const Self, hash, key));
            black_box(None)
        }

        /// Entry-count fast paths around the probe, as in the vendored map.
        #[inline]
        pub fn index_of(&self, key: &u64) -> Option<usize> {
            match self.entries.as_slice() {
                [] => None,
                [only] => (*key == only.key).then_some(0),
                _ => {
                    let hash = key.wrapping_mul(0xf135_7aea_2e62_a9c5).rotate_left(20);
                    self.probe(hash, key)
                }
            }
        }

        #[inline]
        pub fn get_fast(&self, key: &u64) -> Option<&V> {
            if let Some(i) = self.index_of(key) {
                let entry = &self.entries[i];
                Some(&entry.value)
            } else {
                None
            }
        }

        #[inline]
        pub fn get(&self, key: u64) -> Option<&V> {
            if let Some(i) = self.get_index_of(key) {
                let entry = &self.entries[i];
                Some(&entry.value)
            } else {
                None
            }
        }
    }
}

/// `l1/src/slab/slab.rs` + `l1/src/book/book_orders.rs` storage layout.
pub mod slab {
    /// Resting order node (0x110 B): two optional links, then the order.
    #[repr(C)]
    pub struct Node {
        pub prev: Option<usize>,
        pub next: Option<usize>,
        _p0: [u8; 0xb0 - 0x20],
        pub limit_px: u64,
        _p1: [u8; 0xd2 - 0xb8],
        pub side: u8,
        _p2: [u8; 0xe0 - 0xd3],
        pub sz: u64,
        _p3: [u8; 8],
        pub oid: u64,
        pub user: [u8; 20],
        _p4: [u8; 4],
    }

    /// Slab slot; the vacant discriminant (2) lives in the first link's tag.
    pub enum Entry {
        Occupied(Node),
        Vacant(usize),
    }

    #[repr(C)]
    pub struct Slab {
        pub entries: Vec<Entry>,
        pub len: usize,
        pub next: usize,
    }

    impl Slab {
        #[inline]
        pub fn get(&self, key: usize) -> Option<&Node> {
            match self.entries.get(key) {
                Some(Entry::Occupied(node)) => Some(node),
                _ => None,
            }
        }
    }

    const _: [(); 0x110] = [(); core::mem::size_of::<Entry>()];
}

/// `l1/src/books.rs:14:16`: look up a user's resting order by oid on a spot
/// book and evaluate it with an out-of-line helper; 0 when absent or failed.
pub mod lookup {
    use crate::err::L1Err;
    use crate::omap::OidMap;
    use crate::slab::Slab;
    use core::hint::black_box;

    /// `Book` (0x120 B): oid index at +0, order slab at +0x80.
    #[repr(C)]
    pub struct Book {
        pub by_oid: OidMap<usize>,
        _p0: [u8; 0x80 - 0x38],
        pub orders: Slab,
        _p1: [u8; 0x120 - 0x80 - 0x28],
    }

    impl Book {
        /// Resting order for `oid`, through the inlined entry-count fast paths.
        #[inline]
        pub fn order(&self, oid: u64) -> Option<&crate::slab::Node> {
            let key = self.by_oid.get_fast(&oid)?;
            self.orders.get(*key)
        }
    }

    macro_rules! exchange {
        ($t:ident, $off:expr) => {
            #[repr(C)]
            pub struct $t {
                _p0: [u8; $off],
                pub books: Vec<Book>,
            }
        };
    }
    exchange!(ExM, 0x3ad8);
    exchange!(ExL, 0x4648);

    macro_rules! order_value {
        ($name:ident, $ex:ident, $eval:ident) => {
            #[inline(never)]
            pub fn $eval(kind: u32, idx: usize, px: u64, sz: u64, ex: &$ex) -> Result<u64, L1Err> {
                black_box((kind, idx, px, sz, ex as *const $ex));
                black_box(Ok(0))
            }

            impl $ex {
                #[inline(never)]
                pub fn $name(&self, kind: u32, idx: usize, user: &[u8; 20], oid: u64) -> u64 {
                    let book = &self.books[idx];
                    let Some(&key) = book.by_oid.get(oid) else { return 0 };
                    let Some(order) = book.orders.get(key) else { return 0 };
                    if order.user != *user {
                        return 0;
                    }
                    match $eval(kind, idx, order.limit_px, order.sz, self) {
                        Ok(v) => v,
                        Err(_e) => 0,
                    }
                }
            }
        };
    }
    order_value!(ob_order_value_t556c5e0, ExM, eval_a);
    order_value!(ob_order_value_t556c780, ExL, eval_b);

    #[inline(never)]
    pub fn eval_c(kind: u32, idx: usize, px: u64, sz: u64, ex: &ExM) -> Result<u64, L1Err> {
        black_box((kind, idx, px, sz, ex as *const ExM));
        black_box(Ok(0))
    }

    impl ExM {
        #[inline(never)]
        pub fn ob_order_value_t2c2de60(&self, kind: u32, idx: usize, user: &[u8; 20], oid: u64) -> u64 {
            let book = &self.books[idx];
            let Some(order) = book.order(oid) else { return 0 };
            if order.user != *user {
                return 0;
            }
            match eval_c(kind, idx, order.limit_px, order.sz, self) {
                Ok(v) => v,
                Err(_e) => 0,
            }
        }
    }
}

/// `l1/src/books.rs:19:47`: run one perp book operation under the exchange's
/// saturating re-entrancy counter (+0x58), then flush the pending events.
pub mod guard {
    use crate::cursor::{Book, PerpDex};
    use crate::err::L1Err;
    use core::cell::Cell;
    use core::hint::black_box;
    use core::mem::MaybeUninit;
    use ob_stubs::{OuterDiff2b8, OuterDiff2c8, UnwindDrop};

    /// 32-byte by-value operation argument.
    #[derive(Clone, Copy)]
    pub struct OpArg(pub [u64; 4]);

    /// 0x58-byte operation result with an out-of-line, possibly unwinding destructor.
    pub struct OpResult {
        pub a: Vec<String>,
        pub b: Vec<String>,
        pub c: UnwindDrop,
        pub d: [u64; 4],
    }
    const _: [(); 0x58] = [(); core::mem::size_of::<OpResult>()];

    macro_rules! exchange {
        ($t:ident, $off:expr) => {
            #[repr(C)]
            pub struct $t {
                _p0: [u8; 0x58],
                pub depth: Cell<u64>,
                _p1: [u8; $off - 0x60],
                pub perp_dexes: Vec<PerpDex>,
            }
        };
    }
    exchange!(ExM, 0x3ac0);
    exchange!(ExL, 0x4630);

    /// `l1/src/dex_registry/perp_dex.rs:34:33`: dex by index or `UnknownPdi`.
    #[inline(always)]
    pub fn perp_dex(dexes: &[PerpDex], pdi: usize) -> &PerpDex {
        dexes.get(pdi).ok_or(L1Err::UnknownPdi).unwrap()
    }

    /// `l1/src/books.rs:19:47`: book of a dex plus an empty pending-event vector.
    #[inline(always)]
    pub fn dex_cursor<T>(dex: &PerpDex, local: usize) -> (&Book, Vec<T>) {
        let scratch: Vec<T> = Vec::new();
        let book = dex.books.get(local).unwrap();
        let pending: Vec<T> = Vec::new();
        drop(scratch);
        (book, pending)
    }

    /// Captured operands of the guarded operation (four references, passed by value).
    pub struct Captures<'a> {
        pub asset: &'a usize,
        pub arg: &'a OpArg,
        pub a: &'a u64,
        pub b: &'a u64,
    }

    macro_rules! perp_op {
        ($name:ident, $ex:ident, $ev:ident, $op:ident, $flush:ident) => {
            #[inline(never)]
            pub fn $op(book: &Book, arg: OpArg, a: u64, b: u64, ex: &$ex, pending: &mut Vec<$ev>) -> OpResult {
                if black_box((book, &arg, a, b, ex as *const $ex, pending)).2 == 1 {
                    panic!("op");
                }
                OpResult { a: Vec::new(), b: Vec::new(), c: UnwindDrop(0), d: black_box([0; 4]) }
            }
            #[inline(never)]
            pub fn $flush(pending: Vec<$ev>, pdi: usize, ex: &$ex) {
                if black_box((&pending, pdi, ex as *const $ex)).1 == 1 {
                    panic!("flush");
                }
            }
            #[inline(never)]
            pub fn $name(out: &mut MaybeUninit<OpResult>, c: Captures<'_>, ex: &$ex) {
                ex.depth.set(ex.depth.get().saturating_add(1));
                let Captures { asset, arg, a, b } = c;
                let asset = *asset;
                let pdi = asset / 10_000;
                let dex = perp_dex(&ex.perp_dexes, pdi);
                let (book, mut pending) = dex_cursor::<$ev>(dex, asset % 10_000);
                let r = $op(book, *arg, *a, *b, ex, &mut pending);
                $flush(pending, pdi, ex);
                out.write(r);
                ex.depth.set(ex.depth.get().saturating_sub(1));
            }
        };
    }
    perp_op!(ob_guarded_perp_op_t2c3f390, ExM, OuterDiff2c8, op_a, flush_a);
    perp_op!(ob_guarded_perp_op_t5593ec0, ExM, OuterDiff2b8, op_b, flush_b);
    perp_op!(ob_guarded_perp_op_t559cb10, ExL, OuterDiff2b8, op_c, flush_c);
}
