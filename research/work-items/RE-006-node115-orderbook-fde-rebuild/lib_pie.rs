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
    use ob_stubs::{OuterDiff2b8, OuterDiff2c8, SpotEv2b8};

    /// `Book` (0x120 B).
    #[repr(C)]
    pub struct Book {
        pub w: [u64; 0x108 / 8],
        /// Book word read by the pair projection (non-zero).
        pub px: core::num::NonZeroU64,
        pub t: [u64; 2],
    }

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
        ($t:ident, $doff:expr, $off:expr) => {
            /// Exchange state with the perp dex vector at the given offset.
            #[repr(C)]
            pub struct $t {
                _p0: [u8; 0x58],
                /// Saturating nesting counter around book operations.
                pub depth: core::cell::Cell<u64>,
                _pa: [u8; 0x90 - 0x60],
                /// Asset metadata handed to the spot-op asset-id callee.
                pub meta: u64,
                _p1: [u8; $doff - 0x98],
                /// Dex-indexed vector; only its length is read (perp cancel asset id bound).
                pub dex_info: Vec<u64>,
                _p2: [u8; $off - $doff - 24],
                pub perp_dexes: Vec<PerpDex>,
                /// Spot books, directly after the perp dex vector.
                pub spot_books: Vec<Book>,
            }
        };
    }
    exchange!(ExM, 0x7c0, 0x3ac0);
    exchange!(ExL, 0x1330, 0x4630);

    macro_rules! perp_cursor {
        ($name:ident, $ex:ident, $ev:ident, $pend:ident) => {
            impl $ex {
                #[inline(never)]
                pub fn $name(&self, asset: usize) -> Cursor<'_, $pend, $ex> {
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
    perp_cursor!(ob_perp_cursor_t2c68a80, ExM, OuterDiff2c8, SpotEv2b8);
    perp_cursor!(ob_perp_cursor_t55e9f00, ExM, OuterDiff2b8, SpotEv2b8);
    perp_cursor!(ob_perp_cursor_t55e9dd0, ExL, OuterDiff2b8, SpotEv2b8);
}

/// Two-asset book value projection (0x46deb90): both indices are read before either lookup,
/// each lookup is a checked books[i] (two panic sites), the book word at +0x108 is returned
/// unchanged for the excluded asset and converted through the GOT callee otherwise.
pub mod pair {
    use crate::cursor::Book;
    use core::num::NonZeroU64;
    use ob_stubs::ConvErr;

    pub struct Ctx<'a> {
        pub books: &'a Vec<Book>,
        pub skip: &'a usize,
        pub conv_ctx: &'a u64,
        pub conv_table: &'a u64,
    }

    #[inline]
    fn one(c: &Ctx, asset: usize) -> Result<NonZeroU64, ConvErr> {
        let v = c.books[asset].px;
        if asset == *c.skip {
            return Ok(v);
        }
        ob_stubs::convert(c.conv_ctx, asset, v.get(), c.conv_table).map(|(_, n)| n)
    }

    #[inline(never)]
    pub fn ob_pair_values_t46deb90(p: &(usize, usize), c: &Ctx) -> [Result<NonZeroU64, ConvErr>; 2] {
        let (a, b) = *p;
        [one(c, a), one(c, b)]
    }
}

/// `l1/src/books.rs:19:47`: spot book operation (`0x2c31ae0`, ExL twin `0x5573680`, second ExM
/// copy `0x5573bb0`). The spot cursor (`spot_books.get(i).unwrap()`, empty pending vector, a
/// scratch vector live across the unwrap) is inlined; the book callee gets `(book, b, a,
/// exchange, &mut pending, reason)` and returns a 3-state byte (2 = no error). A marker event
/// (discriminant 3, inner niche word `0x8000000000000002`) is pushed, the pending vector is
/// flushed by value, and a code other than 2 becomes error variant `0xc9` with fields
/// `(code, asset)`, the asset id coming from `(1, i, &exchange+0x90)`. The op is internal to
/// its codegen unit (only called from the local driver), so its `sret` pointer is not returned
/// in `rax`, as in the target.
pub mod spot {
    use crate::cursor::{Book, ExL, ExM};
    use ob_stubs::{OuterDiff2c8, SpotEv2c8, SpotNiche};

    /// Error envelope with the spot-op variant at tag `0xc9` (`u8` at `+2`, `u32` at `+4`).
    #[repr(u16)]
    pub enum SpotErr {
        Pad([u128; 6]) = 0,
        Msg1(String) = 1,
        List2(Vec<String>) = 2,
        Dyn3(Box<dyn core::any::Any + Send>) = 3,
        Code(u8, u32) = 0xc9,
        Last = 0x1a1,
    }

    pub struct SpotCursor<'a, X> {
        pub pending: Vec<SpotEv2c8>,
        pub book: &'a Book,
        pub ex: &'a X,
    }

    macro_rules! spot_op {
        ($m:ident, $ex:ident, $name:ident) => {
            pub mod $m {
                use super::*;

                #[inline]
                fn cursor(ex: &$ex, i: usize) -> SpotCursor<'_, $ex> {
                    // Element type unknown; the target drops it with a different function than
                    // the pending vector, so a different event type is used here.
                    let scratch: Vec<OuterDiff2c8> = Vec::new();
                    let book = ex.spot_books.get(i).unwrap();
                    let c = SpotCursor { pending: Vec::new(), book, ex };
                    drop(scratch);
                    c
                }

                /// Book callee placeholder (target 0x23cdf70 and twins).
                #[inline(never)]
                pub fn book_op(b: &Book, x: u64, y: u64, ex: &$ex, ev: &mut Vec<SpotEv2c8>, why: u8) -> Option<bool> {
                    // May unwind, like the target callee (the caller keeps a landing pad).
                    if core::hint::black_box(why) == 0xff {
                        panic!("book op");
                    }
                    core::hint::black_box((b, x, y, ex, ev));
                    core::hint::black_box(None)
                }

                /// Pending-event flush placeholder (target 0x241a3c0 and twins).
                #[inline(never)]
                pub fn flush(ev: Vec<SpotEv2c8>, ex: &$ex) {
                    core::hint::black_box((ev, ex));
                }

                /// Asset-id callee placeholder (target 0x46aae30).
                #[inline(never)]
                pub fn asset_of(kind: u32, i: usize, meta: &u64) -> u32 {
                    core::hint::black_box((kind, i, meta)).0
                }

                #[inline(never)]
                fn $name(ex: &$ex, i: usize, a: u64, b: u64, why: u8) -> Result<(), SpotErr> {
                    let SpotCursor { mut pending, book, ex: exr } = cursor(ex, i);
                    let r = book_op(book, b, a, exr, &mut pending, why);
                    pending.push(SpotEv2c8::Marker(SpotNiche::N2));
                    flush(pending, ex);
                    match r {
                        None => Ok(()),
                        Some(s) => Err(SpotErr::Code(s as u8, asset_of(1, i, &ex.meta))),
                    }
                }

                /// Local caller with opaque arguments (keeps the op internal and out of line).
                #[inline(never)]
                pub fn drive(ex: &$ex, n: usize, a: u64, b: u64, why: u8, out: &mut [u32; 2]) {
                    for i in 0..n {
                        if let Err(SpotErr::Code(c, v)) = $name(ex, i, a, b, why) {
                            out[0] = c as u32;
                            out[1] = v;
                        }
                    }
                }
            }
        };
    }
    spot_op!(m_2c31ae0, ExM, ob_spot_op_dup_2c31ae0);
    spot_op!(l_5573680, ExL, ob_spot_op_dup_5573680);
    spot_op!(m_5573bb0, ExM, ob_spot_op_dup_5573bb0);
}

/// `l1/src/books.rs:19:47` via the inlined perp cursor: perp book operation closure
/// (`0x2c3f390` on ExM, `0x5593ec0` second ExM copy, `0x559cb10` on ExL). Called with
/// `&(&asset, &[u64; 4], &u64, &u64)` and the exchange: a saturating nesting counter at
/// exchange `+0x58` is incremented; the perp cursor (`perp_dexes.get(asset / 10_000)` or
/// `UnknownPdi` unwrap, scratch vector, `books.get(asset % 10_000).unwrap()`, empty pending
/// vector) is inlined; the book callee gets `(book, [u64; 4] by value, x, y, exchange,
/// &mut pending)` and returns a 0x58-byte value; the pending vector is flushed by value with the
/// dex index; the result is moved to the return slot before the counter is decremented
/// (saturating). Internal to its codegen unit, so the `sret` pointer is not returned in `rax`.
pub mod perp_op {
    use crate::cursor::{Book, ExL, ExM, PerpDex};
    use crate::err::L1Err;
    use ob_stubs::{OuterDiff2b8, OuterDiff2c8};

    /// 0x58-byte book-op result (layout only; it owns droppable data).
    pub enum OpOut {
        Words([u64; 10]),
        Msg(String),
        List(Vec<String>),
        Dyn(Box<dyn core::any::Any + Send>),
    }
    const _: [(); 0x58] = [(); core::mem::size_of::<OpOut>()];

    /// Saturating nesting counter around a book operation.
    #[inline]
    pub fn with_depth<X: HasDepth, R>(ex: &X, f: impl FnOnce(&X) -> R) -> R {
        let d = ex.depth();
        d.set(d.get().saturating_add(1));
        let r = f(ex);
        d.set(d.get().saturating_sub(1));
        r
    }

    pub trait HasDepth {
        fn depth(&self) -> &core::cell::Cell<u64>;
    }
    impl HasDepth for ExM {
        #[inline]
        fn depth(&self) -> &core::cell::Cell<u64> {
            &self.depth
        }
    }
    impl HasDepth for ExL {
        #[inline]
        fn depth(&self) -> &core::cell::Cell<u64> {
            &self.depth
        }
    }

    pub struct PCursor<'a, X> {
        pub pending: Vec<OuterDiff2c8>,
        pub book: &'a Book,
        pub ex: &'a X,
    }

    macro_rules! perp_op {
        ($m:ident, $ex:ident, $name:ident) => {
            pub mod $m {
                use super::*;

                #[inline]
                fn cursor(ex: &$ex, asset: usize) -> (usize, PCursor<'_, $ex>) {
                    let di = asset / 10_000;
                    let dex: &PerpDex = ex.perp_dexes.get(di).ok_or(L1Err::UnknownPdi).unwrap();
                    let local = asset % 10_000;
                    let scratch: Vec<OuterDiff2b8> = Vec::new();
                    let book = dex.books.get(local).unwrap();
                    let c = PCursor { pending: Vec::new(), book, ex };
                    drop(scratch);
                    (di, c)
                }

                /// Book callee placeholder (target 0x23e0ef0 and twins).
                #[inline(never)]
                pub fn book_op(b: &Book, a: [u64; 4], x: u64, y: u64, ex: &$ex, ev: &mut Vec<OuterDiff2c8>) -> OpOut {
                    if core::hint::black_box(x) == 0xff {
                        panic!("book op");
                    }
                    core::hint::black_box((b, a, y, ex, ev));
                    core::hint::black_box(OpOut::Words([0; 10]))
                }

                /// Pending-event flush placeholder (target 0x2419810 and twins).
                #[inline(never)]
                pub fn flush(ev: Vec<OuterDiff2c8>, dex: usize, ex: &$ex) {
                    if core::hint::black_box(dex) == 0xff {
                        panic!("flush");
                    }
                    core::hint::black_box((ev, ex));
                }

                #[inline(never)]
                fn $name(args: &(&usize, &[u64; 4], &u64, &u64), ex: &$ex) -> OpOut {
                    with_depth(ex, |ex| {
                        let (asset, a, x, y) = *args;
                        let (di, PCursor { mut pending, book, ex: exr }) = cursor(ex, *asset);
                        let out = book_op(book, *a, *x, *y, exr, &mut pending);
                        flush(pending, di, ex);
                        out
                    })
                }

                /// Local caller (keeps the op internal and out of line).
                #[inline(never)]
                pub fn drive(args: &[(&usize, &[u64; 4], &u64, &u64)], ex: &$ex, sink: &mut [u64; 10]) {
                    for a in args {
                        if let OpOut::Words(w) = $name(a, ex) {
                            *sink = w;
                        }
                    }
                }
            }
        };
    }
    perp_op!(m_2c3f390, ExM, ob_perp_op_t2c3f390);
    perp_op!(l_559cb10, ExL, ob_perp_op_t559cb10);
    perp_op!(m_5593ec0, ExM, ob_perp_op_t5593ec0);
}

/// `l1/src/books.rs:14:16` (0x2c2de60): resting-order lookup on a spot book of `ExM` (books at
/// `+0x3ad8`). The oid is looked up in the book's insertion-ordered index map (indexmap-style
/// `get_index_of`: no entries -> none, one entry -> direct key compare, else Fx hash and the
/// out-of-line core lookup 0x26f5c10 plus a checked entry index), the mapped slab slot must be
/// in range and occupied (dword tag 2 = vacant) and carry the caller's 20-byte user; then the
/// callee 0x2bbfd50 gets (flag, book index, limit_px, sz, exchange) and its `Result` is
/// reduced to `Option` (the error is dropped through 0x2c94f00).
pub mod orderref {
    use core::hint::black_box;
    use core::num::NonZeroU64;

    /// Error envelope (0x70 B, `Ok` niche at tag 0x1a2); its drop glue is large enough to stay
    /// out of line, like the target's (0x2c94f00).
    #[repr(u16)]
    pub enum L1Err {
        Pad([u128; 6]) = 0,
        V1([u64; 1], String, Vec<String>) = 1,
        V2([u64; 2], String, Vec<String>) = 2,
        V3([u64; 3], String, Vec<String>) = 3,
        V4([u64; 4], String, Vec<String>) = 4,
        V5([u64; 5], String, Vec<String>) = 5,
        V6([u64; 0], String, Vec<String>) = 6,
        V7([u64; 1], String, Vec<String>) = 7,
        V8([u64; 2], String, Vec<String>) = 8,
        V9([u64; 3], String, Vec<String>) = 9,
        V10([u64; 4], String, Vec<String>) = 10,
        V11([u64; 5], String, Vec<String>) = 11,
        V12([u64; 0], String, Vec<String>) = 12,
        V13([u64; 1], String, Vec<String>) = 13,
        V14([u64; 2], String, Vec<String>) = 14,
        V15([u64; 3], String, Vec<String>) = 15,
        V16([u64; 4], String, Vec<String>) = 16,
        V17([u64; 5], String, Vec<String>) = 17,
        V18([u64; 0], String, Vec<String>) = 18,
        V19([u64; 1], String, Vec<String>) = 19,
        V20([u64; 2], String, Vec<String>) = 20,
        V21([u64; 3], String, Vec<String>) = 21,
        V22([u64; 4], String, Vec<String>) = 22,
        V23([u64; 5], String, Vec<String>) = 23,
        V24([u64; 0], String, Vec<String>) = 24,
        V25([u64; 1], String, Vec<String>) = 25,
        V26([u64; 2], String, Vec<String>) = 26,
        V27([u64; 3], String, Vec<String>) = 27,
        V28([u64; 4], String, Vec<String>) = 28,
        V29([u64; 5], String, Vec<String>) = 29,
        V30([u64; 0], String, Vec<String>) = 30,
        V31([u64; 1], String, Vec<String>) = 31,
        V32([u64; 2], String, Vec<String>) = 32,
        V33([u64; 3], String, Vec<String>) = 33,
        V34([u64; 4], String, Vec<String>) = 34,
        V35([u64; 5], String, Vec<String>) = 35,
        V36([u64; 0], String, Vec<String>) = 36,
        V37([u64; 1], String, Vec<String>) = 37,
        V38([u64; 2], String, Vec<String>) = 38,
        V39([u64; 3], String, Vec<String>) = 39,
        V40([u64; 4], String, Vec<String>) = 40,
        V41([u64; 5], String, Vec<String>) = 41,
        V42([u64; 0], String, Vec<String>) = 42,
        V43([u64; 1], String, Vec<String>) = 43,
        V44([u64; 2], String, Vec<String>) = 44,
        V45([u64; 3], String, Vec<String>) = 45,
        V46([u64; 4], String, Vec<String>) = 46,
        V47([u64; 5], String, Vec<String>) = 47,
        V48([u64; 0], String, Vec<String>) = 48,
        V49([u64; 1], String, Vec<String>) = 49,
        V50([u64; 2], String, Vec<String>) = 50,
        V51([u64; 3], String, Vec<String>) = 51,
        V52([u64; 4], String, Vec<String>) = 52,
        V53([u64; 5], String, Vec<String>) = 53,
        V54([u64; 0], String, Vec<String>) = 54,
        V55([u64; 1], String, Vec<String>) = 55,
        V56([u64; 2], String, Vec<String>) = 56,
        V57([u64; 3], String, Vec<String>) = 57,
        V58([u64; 4], String, Vec<String>) = 58,
        V59([u64; 5], String, Vec<String>) = 59,
        V60([u64; 0], String, Vec<String>) = 60,
        Last = 0x1a1,
    }

    const _: [(); 0x70] = [(); core::mem::size_of::<Result<NonZeroU64, L1Err>>()];

    #[repr(C)]
    pub struct Bucket {
        pub hash: u64,
        pub key: u64,
        pub value: usize,
    }

    #[repr(C)]
    pub struct Core {
        pub entries: Vec<Bucket>,
        pub indices: [u64; 4],
    }

    impl Core {
        /// Out-of-line hashed lookup placeholder (target 0x26f5c10).
        #[inline(never)]
        pub fn find(&self, hash: u64, key: &u64) -> Option<usize> {
            black_box((self, hash, key));
            black_box(None)
        }

        #[inline]
        pub fn get_index_of(&self, key: &u64) -> Option<usize> {
            match self.entries.as_slice() {
                [] => None,
                [x] => (*key == x.key).then_some(0),
                _ => {
                    let hash = key.wrapping_mul(0xf1357aea2e62a9c5).rotate_left(20);
                    self.find(hash, key)
                }
            }
        }

        #[inline]
        pub fn get(&self, key: &u64) -> Option<&usize> {
            let i = self.get_index_of(key)?;
            Some(&self.entries[i].value)
        }
    }

    /// Slab slot (0x110 B); tag 2 marks a vacant slot.
    #[repr(C)]
    pub struct Slot {
        pub tag: u32,
        _p0: [u8; 0xb0 - 4],
        pub limit_px: u64,
        _p1: [u8; 0xe0 - 0xb8],
        pub sz: u64,
        _p2: [u8; 0xf8 - 0xe8],
        pub user: [u8; 20],
        _p3: [u8; 4],
    }

    /// Spot `Book` (0x120 B): oid index at +0, order slab at +0x80.
    #[repr(C)]
    pub struct Book {
        pub oids: Core,
        _p0: [u8; 0x80 - 0x38],
        pub slab: Vec<Slot>,
        _p1: [u8; 0x120 - 0x98],
    }

    #[repr(C)]
    pub struct ExM {
        _p0: [u8; 0x3ad8],
        pub books: Vec<Book>,
    }

    /// Second user of the `L1Err` drop glue in this codegen unit, so that the glue
    /// (target 0x2c94f00) stays out of line as in the many-caller target crate.
    #[inline(never)]
    pub fn discard(r: Result<NonZeroU64, L1Err>) -> bool {
        r.is_ok()
    }

    /// Callee placeholder (target 0x2bbfd50).
    #[inline(never)]
    pub fn act(flag: u32, idx: usize, px: u64, sz: u64, ex: &ExM) -> Result<NonZeroU64, L1Err> {
        black_box((flag, idx, px, sz, ex));
        black_box(Err(L1Err::Last))
    }

    #[inline(never)]
    pub fn ob_order_ref_t2c2de60(ex: &ExM, flag: u32, idx: usize, user: &[u8; 20], oid: u64) -> Option<NonZeroU64> {
        let book = &ex.books[idx];
        let si = {
            let k = oid;
            *book.oids.get(&k)?
        };
        let slot = book.slab.get(si)?;
        if slot.tag == 2 || slot.user != *user {
            return None;
        }
        match act(flag, idx, slot.limit_px, slot.sz, ex) {
            Ok(v) => Some(v),
            Err(e) => {
                drop(e);
                None
            }
        }
    }
}

/// Perp cancel op (`0x2c31910` on ExM through cursor `0x2c68a80`; `0x55739e0` on ExM through
/// `0x55e9f00`; `0x5573810` on ExL through `0x55e9dd0`), the perp sibling of `spot`. The perp
/// cursor is called out of line; the book callee gets `(book, b, a, exchange, &mut pending,
/// reason)` and returns a 3-state byte (2 = no error); a marker event (discriminant 3, niche word
/// `0x8000000000000002`) is pushed; the pending vector is flushed with the dex index
/// `asset / 10_000`. A code other than 2 checks the dex index against the length of a
/// dex-indexed exchange vector (`UnknownPdi` unwrap) and becomes error variant `0xc9` with
/// `(code, wire asset id)`: the asset itself below 10_000, `asset + 100_000` up to 99_899_999,
/// `u32::MAX` above.
pub mod perp_cancel {
    use crate::cursor::{Book, Cursor, ExL, ExM};
    use crate::err::L1Err;
    use crate::spot::SpotErr;
    use ob_stubs::{SpotEv2b8, SpotNiche};

    macro_rules! perp_cancel {
        ($m:ident, $ex:ident, $cur:ident, $name:ident) => {
            pub mod $m {
                use super::*;

                /// Book callee placeholder (target 0x23cdb30 and twins).
                #[inline(never)]
                pub fn book_op(b: &Book, x: u64, y: u64, ex: &$ex, ev: &mut Vec<SpotEv2b8>, why: u8) -> Option<bool> {
                    if core::hint::black_box(why) == 0xff {
                        panic!("book op");
                    }
                    core::hint::black_box((b, x, y, ex, ev));
                    core::hint::black_box(None)
                }

                /// Pending-event flush placeholder (target 0x2419810 and twins).
                #[inline(never)]
                pub fn flush(ev: Vec<SpotEv2b8>, dex: usize, ex: &$ex) {
                    if core::hint::black_box(dex) == 0xff {
                        panic!("flush");
                    }
                    core::hint::black_box((ev, ex));
                }

                #[inline(never)]
                fn $name(ex: &$ex, asset: usize, a: u64, b: u64, why: u8) -> Result<(), SpotErr> {
                    let Cursor { book, ex: exr, mut pending } = ex.$cur(asset);
                    let r = book_op(book, b, a, exr, &mut pending, why);
                    pending.push(SpotEv2b8::Marker(SpotNiche::N2));
                    flush(pending, asset / 10_000, exr);
                    let dex = asset / 10_000;
                    match r {
                        None => Ok(()),
                        Some(s) => Err(SpotErr::Code(s as u8, crate::perp_wire::checked_wire_id(&ex.dex_info, dex, asset))),
                    }
                }

                /// Local caller with opaque arguments (keeps the op internal and out of line).
                #[inline(never)]
                pub fn drive(ex: &$ex, n: usize, a: u64, b: u64, why: u8, out: &mut [u32; 2]) {
                    for i in 0..n {
                        if let Err(SpotErr::Code(c, v)) = $name(ex, i, a, b, why) {
                            out[0] = c as u32;
                            out[1] = v;
                        }
                    }
                }
            }
        };
    }
    perp_cancel!(m_2c31910, ExM, ob_perp_cursor_t2c68a80, ob_perp_cancel_t2c31910);
    perp_cancel!(m_55739e0, ExM, ob_perp_cursor_t55e9f00, ob_perp_cancel_t55739e0);
    perp_cancel!(l_5573810, ExL, ob_perp_cursor_t55e9dd0, ob_perp_cancel_t5573810);
}

/// Dex bound check and wire asset id of the perp cancel error path. Modelling device: a plain
/// public function in its own module (own codegen unit) is a call until the ThinLTO link and is
/// inlined after it, which keeps the single Ok/Err tag store of the target; inlined in the match
/// arm it is not (see README). The cold_path hint reproduces the block placement of the
/// asset + 100_000 arm and is not claimed as source.
pub mod perp_wire {
    use crate::err::L1Err;
    pub fn checked_wire_id(info: &Vec<u64>, dex: usize, asset: usize) -> u32 {
        info.get(dex).ok_or(L1Err::UnknownPdi).unwrap();
        if dex == 0 { asset as u32 } else if asset >= 99_900_000 { u32::MAX } else { core::hint::cold_path(); (asset + 100_000) as u32 }
    }
}

/// Pair price context (0x3c059f0): looks a key up in an IndexMap of asset pairs owned by the
/// caller struct (map at +0x90), resolves both asset indices through a table of 0x158-byte asset
/// records (one shared unwrap Location), requires each record to hold exactly one id, requires one
/// of the ids to be the excluded asset and then projects both through pair_values (0x46deb90).
pub mod pairctx {
    use crate::cursor::Book;
    use crate::pair::{ob_pair_values_t46deb90, Ctx};
    use core::hint::black_box;
    use core::num::NonZeroU64;
    use ob_stubs::ConvErr;

    #[derive(Clone, Copy)]
    #[repr(C)]
    pub struct Hs(pub u64, pub u64);

    /// Hasher placeholder (target 0x47172c0).
    #[inline(never)]
    pub fn hash_one(h: Hs, key: u64) -> u64 {
        black_box(h.0 ^ h.1 ^ key)
    }

    #[repr(C)]
    pub struct PairIds {
        pub w0: [u64; 3],
        pub a: usize,
        pub w1: [u64; 3],
        pub b: usize,
        pub rest: [u64; 10],
    }

    #[repr(C)]
    pub struct Bucket {
        pub value: PairIds,
        pub hash: u64,
        pub key: u64,
    }

    #[repr(C)]
    pub struct Core {
        pub entries: Vec<Bucket>,
        pub table: [u64; 4],
    }

    impl Core {
        /// Probe placeholder (target 0x3ed2280).
        #[inline(never)]
        pub fn find(&self, hash: u64, key: &u64) -> Option<usize> {
            black_box((self, hash, key));
            black_box(None)
        }
    }

    #[repr(C)]
    pub struct IdxMap {
        pub core: Core,
        pub hasher: Hs,
    }

    impl IdxMap {
        #[inline]
        pub fn get_index_of(&self, key: &u64) -> Option<usize> {
            match self.core.entries.as_slice() {
                [] => None,
                [x] => (*key == x.key).then_some(0),
                _ => {
                    let h = hash_one(self.hasher, *key);
                    self.core.find(h, key)
                }
            }
        }
        #[inline]
        pub fn get(&self, key: &u64) -> Option<&PairIds> {
            if let Some(i) = self.get_index_of(key) {
                Some(&self.core.entries[i].value)
            } else {
                None
            }
        }
    }

    #[repr(C)]
    pub struct Owner {
        pub head: u64,
        pub pad: [u64; 0x90 / 8 - 1],
        pub pairs: IdxMap,
    }

    #[repr(C)]
    pub struct Asset {
        pub pad: [u64; 0x50 / 8],
        pub ids: Vec<usize>,
        pub tail: [u8; 0x158 - 0x68],
    }

    #[repr(C)]
    pub struct Table {
        pub head: u64,
        pub pad: [u64; 2],
        pub assets: Vec<Asset>,
    }

    impl Table {
        #[inline]
        fn asset(&self, i: usize) -> &Asset {
            self.assets.get(i).unwrap()
        }
    }

    #[inline]
    fn join([a, b]: [Result<NonZeroU64, ConvErr>; 2]) -> Result<(NonZeroU64, NonZeroU64), ConvErr> {
        Ok((a?, b?))
    }

    #[inline]
    fn single(a: &Asset) -> Option<usize> {
        match a.ids.as_slice() {
            [x] => Some(*x),
            _ => None,
        }
    }

    #[inline(never)]
    pub fn ob_pair_ctx_t3c059f0(s: &Owner, key: u64, skip: usize, books: &Vec<Book>, tbl: &Table) -> Result<(NonZeroU64, NonZeroU64), ConvErr> {
        let p = s.pairs.get(&{ key }).ok_or(ConvErr::E4)?;
        let x = single(tbl.asset(p.a));
        let y = single(tbl.asset(p.b));
        let Some(pair) = x.zip(y) else { return Err(ConvErr::E0) };
        if pair.0 != skip && pair.1 != skip {
            return Err(ConvErr::E30);
        }
        let res = ob_pair_values_t46deb90(&pair, &Ctx { books, skip: &skip, conv_ctx: &s.head, conv_table: &tbl.head });
        join(res)
    }
}
