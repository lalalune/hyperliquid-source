//! Clean-room rebuild of node 115 FDEs 0x5af1de0 (state layout St) and 0x5af1fb0 (state layout St2), 452 B each
//! (issue 3915): a wrapper that resolves a level through a GOT callee, runs an action with an event buffer, applies
//! the events to the state and returns the action result. Offsets, call shapes and unwind paths are read from the
//! target disassembly; names and types are invented (MIT).
#![allow(dead_code, unused_macros)]
use support::{Lv, Px};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// 0x70-byte, 16-aligned error enum with a u16 tag; Ok of Result<(), L1Error> is the niche 0x1a2. The variants only
/// give it that size, alignment (cfg neg_align8 drops the u128) and a drop glue that can unwind.
#[repr(u16)]
pub enum L1Error {
    Pad([u64; 13]) = 0,
    Small(u16, u32) = 1,
    S1(String) = 2,
    S2(String, String) = 3,
    #[cfg(not(neg_align8))]
    Wide(u128) = 4,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    S3(String) = 0x100,
    Missing = 0x10a,
    E0(String, Vec<String>) = 0x110,
    E1(String, Vec<String>) = 0x111,
    E2(String, Vec<String>) = 0x112,
    E3(String, Vec<String>) = 0x113,
    E4(String, Vec<String>) = 0x114,
    E5(String, Vec<String>) = 0x115,
    E6(String, Vec<String>) = 0x116,
    E7(String, Vec<String>) = 0x117,
    E8(String, Vec<String>) = 0x118,
    E9(String, Vec<String>) = 0x119,
    E10(String, Vec<String>) = 0x11a,
    E11(String, Vec<String>) = 0x11b,
    B2(Box<dyn core::any::Any>, String) = 0x130,
    V2(Vec<Vec<String>>) = 0x131,
    Last = 0x1a1,
}

/// 0x58-byte action, moved in by pointer. Its drop glue (0x5b0cee0 in the target) frees two optional strings at
/// +0 and +0x20 unless the first word is the niche 0x8000000000000001. The word at +0x38 goes to the level lookup.
#[repr(C)]
pub struct Named { pub a: Option<String>, pub x: u64, pub b: Option<String> }
pub enum Kind { Named(Named), Plain }
#[repr(C)]
pub struct Action { pub kind: Kind, pub asset: u64, pub rest: [u64; 3] }

/// 0x2c8-byte event. Its drop can unwind (cfg neg_plain_ev makes it nounwind, which moves the terminate block).
pub struct Ev {
    pub s: String,
    #[cfg(not(neg_plain_ev))]
    pub d: Option<Box<dyn core::any::Any>>,
    #[cfg(not(neg_plain_ev))]
    pub rest: [u64; (0x2c8 - 0x28) / 8],
    #[cfg(neg_plain_ev)]
    pub rest: [u64; (0x2c8 - 0x18) / 8],
}

pub struct Base { _p: [u64; 0x10] }
pub struct Book([u64; 8]);

/// Context passed by pointer to the shared callee (0x5a1d7d0). Offsets in the target: action +0, level +0x58,
/// &state+0x80 +0x60, state +0x68, &events +0x70, time +0x78, user +0x80. With repr(Rust) and user declared
/// first, rustc gives exactly that layout and the target store order; repr(C) in memory order (cfg neg_repr_c_ctx)
/// does not. The level is a reference: a niche field, so rustc keeps it next to the action.
#[cfg(not(neg_repr_c_ctx))]
pub struct Ctx<'a> {
    pub user: [u8; 20],
    pub action: Action,
    pub lv: &'a Lv,
    pub lvs: &'a Lv,
    pub base: &'a Base,
    pub events: &'a mut Vec<Ev>,
    pub time: u64,
}
#[cfg(neg_repr_c_ctx)]
#[repr(C)]
pub struct Ctx<'a> {
    pub action: Action,
    pub lv: &'a Lv,
    pub lvs: &'a Lv,
    pub base: &'a Base,
    pub events: &'a mut Vec<Ev>,
    pub time: u64,
    pub user: [u8; 20],
}

/// Stand-in for the shared callee; only its boundary matters. It must be able to unwind (cfg neg_nounwind).
#[inline(never)]
pub fn process(book: &Book, ctx: Ctx<'_>) -> Result<(), L1Error> {
    std::hint::black_box((book as *const Book, &ctx));
    if std::hint::black_box(false) {
        return Err(L1Error::Missing);
    }
    #[cfg(not(neg_nounwind))]
    if std::hint::black_box(0u8) == 99 {
        panic!()
    }
    Ok(())
}

macro_rules! state {
    ($t:ident, $px:expr, $time:expr, $book:expr) => {
        #[repr(C)]
        pub struct $t {
            pub base: Base,
            pub lvs: Lv,
            _p: [u8; $time - 0xa0],
            pub time: u64,
            _q: [u8; $px - $time - 8],
            pub px: Px,
            _r: [u8; $book - $px - 0x20],
            pub book: Book,
        }
        impl $t {
            /// Stand-in for the per-layout event applier (0x593be40 / 0x593cad0).
            #[inline(never)]
            pub fn emit(events: Vec<Ev>, st: &mut $t) {
                std::hint::black_box((events, st as *mut $t));
                #[cfg(not(neg_nounwind))]
                if std::hint::black_box(0u8) == 99 {
                    panic!()
                }
            }
            pub fn run(user: &[u8; 20], action: Action, st: &mut $t) -> Result<(), L1Error> {
                let lv = support::ctx_lv(&st.lvs, action.asset, &st.px);
                let mut events = Vec::new();
                let r = process(&st.book, Ctx { action, lv, lvs: &st.lvs, base: &st.base, events: &mut events, time: st.time, user: *user });
                Self::emit(events, st);
                r
            }
        }
    };
}
state!(St, 0x4648, 0x4540, 0x4858);
state!(St2, 0x3ad8, 0x39d0, 0x3ce8);

/// Other owners of L1Error in the same module (so in the same codegen unit as run): its drop glue then keeps
/// several callers, stays out of line, and the Ok test of the Result drop is inlined as in the target
/// (cfg neg_no_drop_users leaves them out).
#[cfg(not(neg_no_drop_users))]
pub fn d1(e: L1Error) { drop(e) }
#[cfg(not(neg_no_drop_users))]
pub fn d2(e: Vec<L1Error>) { drop(e) }
#[cfg(not(neg_no_drop_users))]
pub fn d3(e: Option<L1Error>) { drop(e) }
#[cfg(not(neg_no_drop_users))]
pub fn d4(e: (L1Error, String)) { drop(e) }
#[cfg(not(neg_no_drop_users))]
pub fn d5(e: Box<L1Error>) { drop(e) }

fn main() {
    use std::hint::black_box as b;
    // Taken by address, so both copies keep the external calling convention.
    b(St::run as fn(_, _, _) -> _);
    b(St2::run as fn(_, _, _) -> _);
    #[cfg(not(neg_no_drop_users))]
    b((d1 as fn(_), d2 as fn(_), d3 as fn(_), d4 as fn(_), d5 as fn(_)));
}
