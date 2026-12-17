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

/// Two-asset book value projection (0x46deb90): both indices are read before either lookup,
/// each lookup is a checked books[i] (two panic sites), the book word at +0x108 is returned
/// unchanged for the excluded asset and converted through the GOT callee otherwise.
pub mod pair {
    use crate::cursor::Book;
    use ob_stubs::ConvErr;

    pub struct Ctx<'a> {
        pub books: &'a Vec<Book>,
        pub skip: &'a usize,
        pub conv_ctx: &'a u64,
        pub conv_table: &'a u64,
    }

    #[inline]
    fn one(c: &Ctx, asset: usize) -> Result<u64, ConvErr> {
        let v = c.books[asset].0[0x108 / 8];
        if asset == *c.skip {
            return Ok(v);
        }
        ob_stubs::convert(c.conv_ctx, asset, v, c.conv_table).map(|(_, n)| n.get())
    }

    #[inline(never)]
    pub fn ob_pair_values_t46deb90(p: &(usize, usize), c: &Ctx) -> [Result<u64, ConvErr>; 2] {
        let (a, b) = *p;
        [one(c, a), one(c, b)]
    }
}
