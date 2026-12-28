#![forbid(unsafe_code)]

use core::hint::black_box;
use core::num::NonZeroI32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum BoleOp {
    Borrow = 0,
    Supply = 1,
    Repay = 2,
    Withdraw = 3,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BoleOpWithSpot {
    Borrow,
    Supply(u64),
    Repay(u64),
    Withdraw,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum BoleErr {
    E0, E1, E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E16,
}

macro_rules! define_l1_error {
    (
        before: [$($a:ident),* $(,)?],
        after: [$($b:ident),* $(,)?],
    ) => {
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        #[allow(dead_code)]
        pub enum L1Error {
            $($a,)*
            Bole(BoleErr),
            $($b,)*
            WithWord(u64),
        }
    };
}

// 241 unit variants before Bole(BoleErr) (tag 0xf1), 175 unit variants + WithWord(u64) after
// -> Result<u64, L1Error> niche-packs Ok at 0x1a2, Err(L1Error::Bole(e)) at 0xf1 with e at +2.
define_l1_error! {
    before: [
        A000, A001, A002, A003, A004, A005, A006, A007, A008, A009,
        A010, A011, A012, A013, A014, A015, A016, A017, A018, A019,
        A020, A021, A022, A023, A024, A025, A026, A027, A028, A029,
        A030, A031, A032, A033, A034, A035, A036, A037, A038, A039,
        A040, A041, A042, A043, A044, A045, A046, A047, A048, A049,
        A050, A051, A052, A053, A054, A055, A056, A057, A058, A059,
        A060, A061, A062, A063, A064, A065, A066, A067, A068, A069,
        A070, A071, A072, A073, A074, A075, A076, A077, A078, A079,
        A080, A081, A082, A083, A084, A085, A086, A087, A088, A089,
        A090, A091, A092, A093, A094, A095, A096, A097, A098, A099,
        A100, A101, A102, A103, A104, A105, A106, A107, A108, A109,
        A110, A111, A112, A113, A114, A115, A116, A117, A118, A119,
        A120, A121, A122, A123, A124, A125, A126, A127, A128, A129,
        A130, A131, A132, A133, A134, A135, A136, A137, A138, A139,
        A140, A141, A142, A143, A144, A145, A146, A147, A148, A149,
        A150, A151, A152, A153, A154, A155, A156, A157, A158, A159,
        A160, A161, A162, A163, A164, A165, A166, A167, A168, A169,
        A170, A171, A172, A173, A174, A175, A176, A177, A178, A179,
        A180, A181, A182, A183, A184, A185, A186, A187, A188, A189,
        A190, A191, A192, A193, A194, A195, A196, A197, A198, A199,
        A200, A201, A202, A203, A204, A205, A206, A207, A208, A209,
        A210, A211, A212, A213, A214, A215, A216, A217, A218, A219,
        A220, A221, A222, A223, A224, A225, A226, A227, A228, A229,
        A230, A231, A232, A233, A234, A235, A236, A237, A238, A239,
        A240,
    ],
    after: [
        B000, B001, B002, B003, B004, B005, B006, B007, B008, B009,
        B010, B011, B012, B013, B014, B015, B016, B017, B018, B019,
        B020, B021, B022, B023, B024, B025, B026, B027, B028, B029,
        B030, B031, B032, B033, B034, B035, B036, B037, B038, B039,
        B040, B041, B042, B043, B044, B045, B046, B047, B048, B049,
        B050, B051, B052, B053, B054, B055, B056, B057, B058, B059,
        B060, B061, B062, B063, B064, B065, B066, B067, B068, B069,
        B070, B071, B072, B073, B074, B075, B076, B077, B078, B079,
        B080, B081, B082, B083, B084, B085, B086, B087, B088, B089,
        B090, B091, B092, B093, B094, B095, B096, B097, B098, B099,
        B100, B101, B102, B103, B104, B105, B106, B107, B108, B109,
        B110, B111, B112, B113, B114, B115, B116, B117, B118, B119,
        B120, B121, B122, B123, B124, B125, B126, B127, B128, B129,
        B130, B131, B132, B133, B134, B135, B136, B137, B138, B139,
        B140, B141, B142, B143, B144, B145, B146, B147, B148, B149,
        B150, B151, B152, B153, B154, B155, B156, B157, B158, B159,
        B160, B161, B162, B163, B164, B165, B166, B167, B168, B169,
        B170, B171, B172, B173, B174,
    ],
}

impl From<BoleErr> for L1Error {
    #[inline]
    fn from(err: BoleErr) -> Self {
        L1Error::Bole(err)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct Address(pub [u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Time {
    pub date: NonZeroI32,
    pub secs: u32,
    pub frac: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Skips {
    pub a: bool,
    pub b: bool,
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Done {
    pub reserve_head: Option<u64>,
    pub rest: [u64; 31],
    pub amount: u64,
    pub up: bool,
}

#[repr(C)]
pub struct SpotCtx<'a>(pub &'a SpotClearinghouse, pub &'a Address, pub &'a u64);
#[repr(C)]
pub struct SpotClearinghouse(pub [u64; 4]);
#[repr(C)]
pub struct BoleState(pub [u64; 4]);
#[repr(C)]
pub struct Reserves(pub [u64; 4]);
#[repr(C)]
pub struct UserBole(pub [u64; 4]);

#[repr(C)]
pub struct Exchange {
    pub pad0: [u8; 0x60],
    pub time: Time,
    pub pad1: [u8; 0x80 - 0x6c],
    pub spot: SpotClearinghouse,
    pub pad2: [u8; 0x670 - 0xa0],
    pub bole: BoleState,
    pub pad3: [u8; 0x6c8 - 0x690],
    pub reserves: Reserves,
}

pub struct PlainRequest<'a> {
    pub time: Time,
    pub address: Address,
    pub token: u64,
    pub op: BoleOpWithSpot,
    pub amount: Option<u64>,
    pub skips: Skips,
    pub spot: &'a SpotClearinghouse,
    pub reserves: &'a Reserves,
    pub user: Option<&'a UserBole>,
}

#[inline(never)]
fn spot_available(op: BoleOp, ctx: &SpotCtx<'_>) -> BoleOpWithSpot {
    let ctx = black_box(ctx);
    let avail = black_box(ctx.0 .0[0]) ^ black_box(ctx.1 .0[0] as u64) ^ black_box(*ctx.2);
    match black_box(op) {
        BoleOp::Borrow => BoleOpWithSpot::Borrow,
        BoleOp::Supply => BoleOpWithSpot::Supply(avail),
        BoleOp::Repay => BoleOpWithSpot::Repay(avail),
        BoleOp::Withdraw => BoleOpWithSpot::Withdraw,
    }
}

#[inline(never)]
fn plain_attempt(bole: &BoleState, req: PlainRequest<'_>) -> Result<Option<Done>, BoleErr> {
    let bole = black_box(bole);
    let req = black_box(req);
    match bole.0[0] {
        0 => Ok(None),
        1 => Ok(Some(Done {
            reserve_head: Some(req.token),
            rest: [0; 31],
            amount: req.amount.unwrap_or(0) ^ bole.0[1],
            up: req.skips.a,
        })),
        _ => Err(BoleErr::E5),
    }
}

#[inline(never)]
fn apply_health_checked(
    ex: &mut Exchange,
    user: &Address,
    token: u64,
    op: BoleOp,
    done: Done,
    flag: bool,
) -> Result<(), BoleErr> {
    let ex = black_box(ex);
    let _user = black_box(user);
    let _token = black_box(token);
    let _op = black_box(op);
    let done = black_box(done);
    let _flag = black_box(flag);
    if ex.reserves.0[0] == 1 {
        Err(BoleErr::E3)
    } else {
        ex.reserves.0[1] = done.amount;
        Ok(())
    }
}

#[inline(never)]
pub fn bole_apply_2a8bc40(
    ex: &mut Exchange,
    user: &Address,
    token: u64,
    op: BoleOp,
    amount: Option<u64>,
    flag1: bool,
    flag2: bool,
) -> Result<u64, L1Error> {
    let Some(done) = plain_attempt(
        &ex.bole,
        {
            let op_with_spot = spot_available(op, &SpotCtx(&ex.spot, user, &token));
            PlainRequest {
                time: ex.time,
                address: *user,
                token,
                op: op_with_spot,
                amount,
                skips: Skips { a: flag1, b: flag2 },
                spot: &ex.spot,
                reserves: &ex.reserves,
                user: None,
            }
        },
    )? else {
        return Ok(0);
    };
    let out = done.amount;
    let addr = *user;
    apply_health_checked(ex, &addr, token, op, done, false).map_err(|_| L1Error::Bole(BoleErr::E12))?;
    Ok(out)
}

fn main() {
    let mut ex = Exchange {
        pad0: [0; 0x60],
        time: Time {
            date: NonZeroI32::new(1).unwrap(),
            secs: 2,
            frac: 3,
        },
        pad1: [0; 0x80 - 0x6c],
        spot: SpotClearinghouse([10, 20, 30, 40]),
        pad2: [0; 0x670 - 0xa0],
        bole: BoleState([1, 2, 3, 4]),
        pad3: [0; 0x6c8 - 0x690],
        reserves: Reserves([0, 0, 0, 0]),
    };
    let user = Address([7; 20]);
    let res = bole_apply_2a8bc40(
        black_box(&mut ex),
        black_box(&user),
        black_box(42),
        black_box(BoleOp::Supply),
        black_box(Some(100)),
        black_box(false),
        black_box(true),
    );
    let _ = black_box(res);
    // Anchor all callee parameter variations so IPA/DAE cannot specialize internal callees.
    let ctx = SpotCtx(&ex.spot, &user, &42);
    let _ = black_box(spot_available(black_box(BoleOp::Borrow), black_box(&ctx)));
    let _ = black_box(apply_health_checked(
        black_box(&mut ex),
        black_box(&user),
        black_box(1),
        black_box(BoleOp::Withdraw),
        black_box(Done {
            reserve_head: None,
            rest: [0; 31],
            amount: 0,
            up: true,
        }),
        black_box(true),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_exchange(bole_mode: u64, reserve_fail: u64) -> Exchange {
        Exchange {
            pad0: [0; 0x60],
            time: Time {
                date: NonZeroI32::new(20261227).unwrap(),
                secs: 100,
                frac: 200,
            },
            pad1: [0; 0x80 - 0x6c],
            spot: SpotClearinghouse([11, 22, 33, 44]),
            pad2: [0; 0x670 - 0xa0],
            bole: BoleState([bole_mode, 0, 0, 0]),
            pad3: [0; 0x6c8 - 0x690],
            reserves: Reserves([reserve_fail, 0, 0, 0]),
        }
    }

    #[test]
    fn none_attempt_returns_zero() {
        let mut ex = mk_exchange(0, 0);
        let user = Address([1; 20]);
        assert_eq!(bole_apply_2a8bc40(&mut ex, &user, 7, BoleOp::Borrow, Some(500), false, false), Ok(0));
    }

    #[test]
    fn some_attempt_applies_and_returns_done_amount() {
        let mut ex = mk_exchange(1, 0);
        let user = Address([2; 20]);
        assert_eq!(bole_apply_2a8bc40(&mut ex, &user, 9, BoleOp::Supply, Some(777), true, false), Ok(777));
        assert_eq!(ex.reserves.0[1], 777);
    }

    #[test]
    fn plain_attempt_error_propagates_bole_err() {
        let mut ex = mk_exchange(2, 0);
        let user = Address([3; 20]);
        assert_eq!(bole_apply_2a8bc40(&mut ex, &user, 3, BoleOp::Repay, None, false, true), Err(L1Error::Bole(BoleErr::E5)));
    }

    #[test]
    fn health_check_failure_maps_to_bole_e12() {
        let mut ex = mk_exchange(1, 1);
        let user = Address([4; 20]);
        assert_eq!(bole_apply_2a8bc40(&mut ex, &user, 5, BoleOp::Withdraw, Some(123), false, false), Err(L1Error::Bole(BoleErr::E12)));
    }
}
