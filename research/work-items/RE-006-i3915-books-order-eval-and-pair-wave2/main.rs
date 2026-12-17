//! Independently authored clean-room Rust reconstructions of 3 first-party
//! `orderbook` (`l1/src/books.rs:14:16`) FDEs from Linux x86-64 `hl-node` #115
//! (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
//!
//! 1. `0x46deb90..0x46decad` (285 B): paired `Books::books[idx].last_trade_px` (`+0x108`) lookup
//! 2. `0x556c5e0..0x556c774` (404 B): perp `Books` (`+0x3ae0`) OID -> slab owner check -> eval
//! 3. `0x556c780..0x556c914` (404 B): spot `Books` (`+0x4650`) OID -> slab owner check -> eval
#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::hint::black_box;
use stubs::{BookPxOut, book_px_helper};

// ==================== 1. 0x46deb90..0x46decad (285 B) ====================

#[repr(C)]
pub struct Book288Pair {
    pub _head: [u8; 0x108],
    pub last_trade_px: u64,
    pub _tail: [u8; 0x120 - 0x110],
}

#[repr(C)]
pub struct BooksStorePair {
    pub books: Vec<Book288Pair>,
}

#[repr(C)]
pub struct BookPairCtx<'a> {
    pub books: &'a BooksStorePair,
    pub skip_asset: &'a usize,
    pub arg_rsi: &'a mut u64,
    pub arg_r8: &'a u64,
}

#[derive(Copy, Clone)]
pub enum PairSlot {
    Direct(u64),
    Resolved(u8, u64),
}

#[inline(never)]
pub fn ob_books_pair_285(pair: &(usize, usize), ctx: &mut BookPairCtx<'_>) -> (PairSlot, PairSlot) {
    let (a, b) = *pair;
    let px_a = ctx.books.books[a].last_trade_px;
    let slot_a = if a == *ctx.skip_asset {
        PairSlot::Direct(px_a)
    } else {
        let out: BookPxOut = book_px_helper(ctx.arg_rsi, a, px_a, ctx.arg_r8);
        if out.px == 0 {
            PairSlot::Resolved(out.tag, 0)
        } else {
            PairSlot::Direct(out.px)
        }
    };
    let px_b = ctx.books.books[b].last_trade_px;
    let slot_b = if b == *ctx.skip_asset {
        PairSlot::Direct(px_b)
    } else {
        let out: BookPxOut = book_px_helper(ctx.arg_rsi, b, px_b, ctx.arg_r8);
        if out.px == 0 {
            PairSlot::Resolved(out.tag, 0)
        } else {
            PairSlot::Direct(out.px)
        }
    };
    (slot_a, slot_b)
}

// ==================== 2 & 3. 0x556c5e0 & 0x556c780 (404 B each) ====================

#[repr(C)]
pub struct OidEntry24 {
    pub _f0: u64,
    pub _f8: u64,
    pub slab_idx: usize,
}

#[repr(C)]
pub struct SlabOrder272 {
    pub tag: u32,
    pub _pad0: [u8; 0xb0 - 4],
    pub field_b0: u64,
    pub _pad1: [u8; 0xe0 - 0xb8],
    pub field_e0: u64,
    pub _pad2: [u8; 0xf8 - 0xe8],
    pub user: [u8; 20],
    pub _tail: [u8; 0x110 - 0x10c],
}

#[repr(C)]
pub struct Book288Full {
    pub oid_entries: Vec<OidEntry24>,
    pub _mid: [u8; 0x80 - 0x18],
    pub slab: Vec<SlabOrder272>,
    pub _tail: [u8; 0x120 - 0x98],
}

#[repr(C)]
pub struct ExchangePerp {
    pub _head: [u8; 0x3ad8],
    pub books: Vec<Book288Full>,
}

#[repr(C)]
pub struct ExchangeSpot {
    pub _head: [u8; 0x4648],
    pub books: Vec<Book288Full>,
}

pub enum OidLookup {
    Absent,
    Present(usize),
    Other,
}

#[inline(never)]
pub fn lookup_oid_idx(book: &Book288Full, oid: &u64) -> OidLookup {
    black_box((book, oid));
    black_box(OidLookup::Absent)
}

macro_rules! make_err_tag {
    ($($v:ident),*) => {
        #[repr(u16)]
        pub enum ErrTag418 {
            $($v,)*
        }
    };
}
make_err_tag!(
    V0,V1,V2,V3,V4,V5,V6,V7,V8,V9,V10,V11,V12,V13,V14,V15,V16,V17,V18,V19,
    V20,V21,V22,V23,V24,V25,V26,V27,V28,V29,V30,V31,V32,V33,V34,V35,V36,V37,V38,V39,
    V40,V41,V42,V43,V44,V45,V46,V47,V48,V49,V50,V51,V52,V53,V54,V55,V56,V57,V58,V59,
    V60,V61,V62,V63,V64,V65,V66,V67,V68,V69,V70,V71,V72,V73,V74,V75,V76,V77,V78,V79,
    V80,V81,V82,V83,V84,V85,V86,V87,V88,V89,V90,V91,V92,V93,V94,V95,V96,V97,V98,V99,
    V100,V101,V102,V103,V104,V105,V106,V107,V108,V109,V110,V111,V112,V113,V114,V115,V116,V117,V118,V119,
    V120,V121,V122,V123,V124,V125,V126,V127,V128,V129,V130,V131,V132,V133,V134,V135,V136,V137,V138,V139,
    V140,V141,V142,V143,V144,V145,V146,V147,V148,V149,V150,V151,V152,V153,V154,V155,V156,V157,V158,V159,
    V160,V161,V162,V163,V164,V165,V166,V167,V168,V169,V170,V171,V172,V173,V174,V175,V176,V177,V178,V179,
    V180,V181,V182,V183,V184,V185,V186,V187,V188,V189,V190,V191,V192,V193,V194,V195,V196,V197,V198,V199,
    V200,V201,V202,V203,V204,V205,V206,V207,V208,V209,V210,V211,V212,V213,V214,V215,V216,V217,V218,V219,
    V220,V221,V222,V223,V224,V225,V226,V227,V228,V229,V230,V231,V232,V233,V234,V235,V236,V237,V238,V239,
    V240,V241,V242,V243,V244,V245,V246,V247,V248,V249,V250,V251,V252,V253,V254,V255,V256,V257,V258,V259,
    V260,V261,V262,V263,V264,V265,V266,V267,V268,V269,V270,V271,V272,V273,V274,V275,V276,V277,V278,V279,
    V280,V281,V282,V283,V284,V285,V286,V287,V288,V289,V290,V291,V292,V293,V294,V295,V296,V297,V298,V299,
    V300,V301,V302,V303,V304,V305,V306,V307,V308,V309,V310,V311,V312,V313,V314,V315,V316,V317,V318,V319,
    V320,V321,V322,V323,V324,V325,V326,V327,V328,V329,V330,V331,V332,V333,V334,V335,V336,V337,V338,V339,
    V340,V341,V342,V343,V344,V345,V346,V347,V348,V349,V350,V351,V352,V353,V354,V355,V356,V357,V358,V359,
    V360,V361,V362,V363,V364,V365,V366,V367,V368,V369,V370,V371,V372,V373,V374,V375,V376,V377,V378,V379,
    V380,V381,V382,V383,V384,V385,V386,V387,V388,V389,V390,V391,V392,V393,V394,V395,V396,V397,V398,V399,
    V400,V401,V402,V403,V404,V405,V406,V407,V408,V409,V410,V411,V412,V413,V414,V415,V416,V417
);

#[repr(C, align(16))]
pub struct BigErr112 {
    pub tag: ErrTag418,
    pub words: [u64; 13],
}

impl Drop for BigErr112 {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.words);
    }
}

#[inline(never)]
pub fn eval_order_perp(
    a: u32,
    asset: usize,
    f_b0: u64,
    f_e0: u64,
    ex: &ExchangePerp,
) -> Result<u64, BigErr112> {
    black_box((a, asset, f_b0, f_e0, ex));
    black_box(Ok(0))
}

#[inline(never)]
pub fn eval_order_spot(
    a: u32,
    asset: usize,
    f_b0: u64,
    f_e0: u64,
    ex: &ExchangeSpot,
) -> Result<u64, BigErr112> {
    black_box((a, asset, f_b0, f_e0, ex));
    black_box(Ok(0))
}

#[inline(never)]
pub fn ob_eval_perp_404(
    ex: &ExchangePerp,
    a: u32,
    asset: usize,
    user: &[u8; 20],
    oid: &u64,
) -> u64 {
    let book = &ex.books[asset];
    let OidLookup::Present(idx) = lookup_oid_idx(book, oid) else {
        return 0;
    };
    let slab_idx = book.oid_entries[idx].slab_idx;
    let Some(order) = book.slab.get(slab_idx) else {
        return 0;
    };
    if order.tag == 2 {
        return 0;
    }
    if order.user != *user {
        return 0;
    }
    match eval_order_perp(a, asset, order.field_b0, order.field_e0, ex) {
        Ok(v) => v,
        Err(_e) => 0,
    }
}

#[inline(never)]
pub fn ob_eval_spot_404(
    ex: &ExchangeSpot,
    a: u32,
    asset: usize,
    user: &[u8; 20],
    oid: &u64,
) -> u64 {
    let book = &ex.books[asset];
    let OidLookup::Present(idx) = lookup_oid_idx(book, oid) else {
        return 0;
    };
    let slab_idx = book.oid_entries[idx].slab_idx;
    let Some(order) = book.slab.get(slab_idx) else {
        return 0;
    };
    if order.tag == 2 {
        return 0;
    }
    if order.user != *user {
        return 0;
    }
    match eval_order_spot(a, asset, order.field_b0, order.field_e0, ex) {
        Ok(v) => v,
        Err(_e) => 0,
    }
}

fn main() {
    black_box(ob_books_pair_285 as fn(&(usize, usize), &mut BookPairCtx<'_>) -> (PairSlot, PairSlot));
    black_box(lookup_oid_idx as fn(&Book288Full, &u64) -> OidLookup);
    black_box(eval_order_perp as fn(u32, usize, u64, u64, &ExchangePerp) -> Result<u64, BigErr112>);
    black_box(eval_order_spot as fn(u32, usize, u64, u64, &ExchangeSpot) -> Result<u64, BigErr112>);
    black_box(ob_eval_perp_404 as fn(&ExchangePerp, u32, usize, &[u8; 20], &u64) -> u64);
    black_box(ob_eval_spot_404 as fn(&ExchangeSpot, u32, usize, &[u8; 20], &u64) -> u64);
}
