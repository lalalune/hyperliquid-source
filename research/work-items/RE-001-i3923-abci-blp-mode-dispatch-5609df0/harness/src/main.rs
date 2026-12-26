//! Clean-room `#![forbid(unsafe_code)]` reconstruction of node #115 FDE
//! `0x5609df0..0x5609fa1` (`433 B`, FDE index `107382`, `LSDA = None`).
//!
//! All crate, type, field, and function names below are clean-room descriptive
//! placeholders grounded in observed layouts, constants, and call edges
//! (referencing prior static observations in `RE-008-blp-mode-call-115` and
//! sibling mode-priced dispatch `RE-001-i3925-vaults-mode-order`), not
//! recovered private identifiers.
#![forbid(unsafe_code)]
#![allow(dead_code, unused_variables)]

use core::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TimestampWords(pub [u32; 3]);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AccountAddr(pub [u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum BlpMode {
    M0 = 0,
    M1 = 1,
    M2 = 2,
    M3 = 3,
    M4 = 4,
    M5 = 5,
    M6 = 6,
    M7 = 7,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ModePrice {
    P0(u64),
    P1(u64),
    P2(u64),
}

#[repr(C)]
pub struct SpotTables(pub [u8; 0x5f0]);

#[repr(C)]
pub struct BlpBooks(pub [u8; 0x58]);

#[repr(C)]
pub struct AuxMeta(pub [u8; 32]);

#[repr(C)]
pub struct ExchangeState {
    pub pad0: [u8; 0x60],
    pub time: TimestampWords,
    pub pad1: [u8; 0x14],
    pub tables: SpotTables,
    pub books: BlpBooks,
    pub aux: AuxMeta,
}

#[repr(C)]
pub struct ModePriceCtx<'a> {
    pub tables: &'a SpotTables,
    pub user: &'a AccountAddr,
    pub asset: &'a u64,
}

pub struct TakerRequest<'a> {
    pub time: TimestampWords,
    pub user: AccountAddr,
    pub asset: u64,
    pub px: ModePrice,
    pub limit: Option<u64>,
    pub flag_a: bool,
    pub flag_b: bool,
    pub tables: &'a SpotTables,
    pub aux: &'a AuxMeta,
    pub zero: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum MatchSmallErr {
    E0 = 0, E1, E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E16,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct MatchOutcome {
    pub first: Option<u64>,
    pub body_words: [u64; 0x1f],
    pub total: u64,
    pub notional: u64,
}

const _: () = {
    assert!(core::mem::size_of::<MatchOutcome>() == 0x118);
    assert!(core::mem::size_of::<Result<Option<MatchOutcome>, MatchSmallErr>>() == 0x118);
    assert!(core::mem::size_of::<TakerRequest<'static>>() == 0x68);
    assert!(core::mem::size_of::<ModePriceCtx<'static>>() == 0x18);
};

macro_rules! def_dispatch_err_418 {
    () => {
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        #[allow(non_camel_case_types)]
        pub enum DispatchErr {
            V000,V001,V002,V003,V004,V005,V006,V007,V008,V009,V010,V011,V012,V013,V014,V015,
            V016,V017,V018,V019,V020,V021,V022,V023,V024,V025,V026,V027,V028,V029,V030,V031,
            V032,V033,V034,V035,V036,V037,V038,V039,V040,V041,V042,V043,V044,V045,V046,V047,
            V048,V049,V050,V051,V052,V053,V054,V055,V056,V057,V058,V059,V060,V061,V062,V063,
            V064,V065,V066,V067,V068,V069,V070,V071,V072,V073,V074,V075,V076,V077,V078,V079,
            V080,V081,V082,V083,V084,V085,V086,V087,V088,V089,V090,V091,V092,V093,V094,V095,
            V096,V097,V098,V099,V100,V101,V102,V103,V104,V105,V106,V107,V108,V109,V110,V111,
            V112,V113,V114,V115,V116,V117,V118,V119,V120,V121,V122,V123,V124,V125,V126,V127,
            V128,V129,V130,V131,V132,V133,V134,V135,V136,V137,V138,V139,V140,V141,V142,V143,
            V144,V145,V146,V147,V148,V149,V150,V151,V152,V153,V154,V155,V156,V157,V158,V159,
            V160,V161,V162,V163,V164,V165,V166,V167,V168,V169,V170,V171,V172,V173,V174,V175,
            V176,V177,V178,V179,V180,V181,V182,V183,V184,V185,V186,V187,V188,V189,V190,V191,
            V192,V193,V194,V195,V196,V197,V198,V199,V200,V201,V202,V203,V204,V205,V206,V207,
            V208,V209,V210,V211,V212,V213,V214,V215,V216,V217,V218,V219,V220,V221,V222,V223,
            V224,V225,V226,V227,V228,V229,V230,V231,V232,V233,V234,V235,V236,V237,V238,V239,
            V240,
            Match(MatchSmallErr), // 241 = 0xf1
            V242,V243,V244,V245,V246,V247,V248,V249,V250,V251,V252,V253,V254,V255,V256,V257,
            V258,V259,V260,V261,V262,V263,V264,V265,V266,V267,V268,V269,V270,V271,V272,V273,
            V274,V275,V276,V277,V278,V279,V280,V281,V282,V283,V284,V285,V286,V287,V288,V289,
            V290,V291,V292,V293,V294,V295,V296,V297,V298,V299,V300,V301,V302,V303,V304,V305,
            V306,V307,V308,V309,V310,V311,V312,V313,V314,V315,V316,V317,V318,V319,V320,V321,
            V322,V323,V324,V325,V326,V327,V328,V329,V330,V331,V332,V333,V334,V335,V336,V337,
            V338,V339,V340,V341,V342,V343,V344,V345,V346,V347,V348,V349,V350,V351,V352,V353,
            V354,V355,V356,V357,V358,V359,V360,V361,V362,V363,V364,V365,V366,V367,V368,V369,
            V370,V371,V372,V373,V374,V375,V376,V377,V378,V379,V380,V381,V382,V383,V384,V385,
            V386,V387,V388,V389,V390,V391,V392,V393,V394,V395,V396,V397,V398,V399,V400,V401,
            V402,V403,V404,V405,V406,V407,V408,V409,V410,V411,V412,V413,V414,V415,V416,
            WidePayload(u64, u64), // 417 = 0x1a1 -> Result::Ok tag = 418 = 0x1a2
        }
    };
}
def_dispatch_err_418!();

impl From<MatchSmallErr> for DispatchErr {
    #[inline(always)]
    fn from(e: MatchSmallErr) -> Self {
        DispatchErr::Match(e)
    }
}

#[inline(always)]
fn call_boundary() {
    assert!(black_box(true));
}

/// Stand-in for `0x57cbe30` (`node115-i3908-spot-available-by-mode-57cbe30`).
#[inline(never)]
fn resolve_mode_price(mode: BlpMode, ctx: &ModePriceCtx<'_>) -> ModePrice {
    call_boundary();
    black_box((mode as u8, ctx));
    black_box(ModePrice::P0(2))
}

/// Stand-in for `0x5492440` (book-match step returning `Result<Option<MatchOutcome>, MatchSmallErr>`).
#[inline(never)]
fn execute_book_match(
    books: &mut BlpBooks,
    mut req: TakerRequest<'_>,
) -> Result<Option<MatchOutcome>, MatchSmallErr> {
    call_boundary();
    black_box((books, &mut req));
    black_box(Ok(None))
}

/// Stand-in for `0x55a05d0` (`node115-node115-exchange-health-check-55a05d0`).
#[inline(never)]
fn settle_mode_outcome(
    ex: &mut ExchangeState,
    mut user: AccountAddr,
    asset: u64,
    mode: BlpMode,
    mut outcome: MatchOutcome,
    flag: bool,
) -> Result<(), MatchSmallErr> {
    call_boundary();
    black_box((ex, &mut user, asset, mode as u8, &mut outcome, flag));
    black_box(Ok(()))
}

fn copy_account_addr(u: &AccountAddr) -> AccountAddr {
    let mut b = [0u8; 20];
    b.copy_from_slice(&u.0);
    AccountAddr(b)
}

#[inline(never)]
pub fn dispatch_blp_mode_op(
    ex: &mut ExchangeState,
    user: &AccountAddr,
    asset: u64,
    mode: BlpMode,
    limit: Option<u64>,
    flag_a: bool,
    flag_b: bool,
) -> Result<u64, DispatchErr> {
    let matched = execute_book_match(&mut ex.books, {
        let px = resolve_mode_price(
            mode,
            &ModePriceCtx {
                tables: &ex.tables,
                user,
                asset: &asset,
            },
        );
        TakerRequest {
            time: ex.time,
            user: *user,
            asset,
            px,
            limit,
            flag_a,
            flag_b,
            tables: &ex.tables,
            aux: &ex.aux,
            zero: 0,
        }
    })?;
    match matched {
        None => Ok(0),
        Some(matched) => {
            let total = matched.total;
            match settle_mode_outcome(ex, copy_account_addr(user), asset, mode, matched, false) {
                Ok(()) => Ok(total),
                Err(_) => Err(DispatchErr::Match(MatchSmallErr::E12)),
            }
        }
    }
}

fn main() {
    let mut ex = ExchangeState {
        pad0: [0; 0x60],
        time: TimestampWords([1, 2, 3]),
        pad1: [0; 0x14],
        tables: SpotTables([0; 0x5f0]),
        books: BlpBooks([0; 0x58]),
        aux: AuxMeta([0; 32]),
    };
    let u = AccountAddr([0; 20]);
    let _ = black_box(settle_mode_outcome(
        black_box(&mut ex),
        black_box(u),
        black_box(1),
        black_box(BlpMode::M1),
        black_box(MatchOutcome {
            first: None,
            body_words: [0; 0x1f],
            total: 1,
            notional: 1,
        }),
        black_box(true),
    ));
    let res = dispatch_blp_mode_op(
        black_box(&mut ex),
        black_box(&u),
        black_box(1),
        black_box(BlpMode::M0),
        black_box(Some(2)),
        black_box(false),
        black_box(true),
    );
    let _ = black_box(res);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::offset_of;

    #[test]
    fn exchange_state_offsets_match_binary() {
        assert_eq!(offset_of!(ExchangeState, time), 0x60);
        assert_eq!(offset_of!(ExchangeState, tables), 0x80);
        assert_eq!(offset_of!(ExchangeState, books), 0x670);
        assert_eq!(offset_of!(ExchangeState, aux), 0x6c8);
    }

    #[test]
    fn taker_request_layout_matches_binary() {
        assert_eq!(core::mem::size_of::<TakerRequest<'static>>(), 0x68);
        assert_eq!(offset_of!(TakerRequest<'static>, limit), 0x00);
        assert_eq!(offset_of!(TakerRequest<'static>, px), 0x10);
        assert_eq!(offset_of!(TakerRequest<'static>, tables), 0x20);
        assert_eq!(offset_of!(TakerRequest<'static>, aux), 0x28);
        assert_eq!(offset_of!(TakerRequest<'static>, asset), 0x30);
        assert_eq!(offset_of!(TakerRequest<'static>, zero), 0x38);
        assert_eq!(offset_of!(TakerRequest<'static>, time), 0x40);
        assert_eq!(offset_of!(TakerRequest<'static>, user), 0x4c);
        assert_eq!(offset_of!(TakerRequest<'static>, flag_a), 0x60);
        assert_eq!(offset_of!(TakerRequest<'static>, flag_b), 0x61);
    }

    #[test]
    fn match_outcome_and_result_sizes_match_binary() {
        assert_eq!(core::mem::size_of::<MatchOutcome>(), 0x118);
        assert_eq!(offset_of!(MatchOutcome, total), 0x108);
        assert_eq!(core::mem::size_of::<Result<Option<MatchOutcome>, MatchSmallErr>>(), 0x118);
        assert_eq!(core::mem::size_of::<Result<u64, DispatchErr>>(), 24);
    }

    #[test]
    fn copy_account_addr_preserves_bytes() {
        let src = AccountAddr([7u8; 20]);
        assert_eq!(copy_account_addr(&src), src);
    }

    #[test]
    fn dispatch_returns_ok_zero_when_book_match_is_none() {
        let mut ex = ExchangeState {
            pad0: [0; 0x60],
            time: TimestampWords([10, 20, 30]),
            pad1: [0; 0x14],
            tables: SpotTables([0; 0x5f0]),
            books: BlpBooks([0; 0x58]),
            aux: AuxMeta([0; 32]),
        };
        let u = AccountAddr([3u8; 20]);
        assert_eq!(
            dispatch_blp_mode_op(&mut ex, &u, 42, BlpMode::M3, None, false, false),
            Ok(0)
        );
    }
}
