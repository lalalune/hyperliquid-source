//! Closure body 0x2c62590: quote one leg, store the quoted bole and reserve, return the amount.
use base::l1_map::L1Map;
use base::{Reserve, Time, UserBole};
use std::hint::black_box;

#[derive(Clone, Copy)]
pub enum Op { Borrow, Supply(u64), Repay(u64), Withdraw }

pub struct Engine(pub [u64; 4]);
pub struct Meta(pub u64);

#[repr(C)]
pub struct State {
    pub head: [u64; 12],
    pub now: Time,
    pub pad: [u32; 5],
    pub meta: Meta,
    pub mid: [u64; 189],
    pub engine: Engine,
}

pub enum BoleRef<'a> { Owned(UserBole), Borrowed(&'a UserBole) }

impl<'a> BoleRef<'a> {
    #[inline]
    pub fn get(&self) -> &UserBole {
        match self { BoleRef::Owned(b) => b, BoleRef::Borrowed(b) => b }
    }
}

/// Field order is the store order of #115; the default Rust layout then gives its offsets.
pub struct Req<'a> {
    pub now: Time,
    pub user: [u8; 20],
    pub token: u64,
    pub op: Op,
    pub limit: Option<u64>,
    pub side: u8,
    pub level: u8,
    pub meta: &'a Meta,
    pub reserves: &'a L1Map<u64, Reserve>,
    pub bole: Option<&'a UserBole>,
}

/// 0x118 bytes with the tag, as copied by 0x2762570; `capped` is its byte at +0x110.
pub struct Quote { pub reserve: Reserve, pub bole: UserBole, pub rest: [u64; 4], pub amount: u64, pub capped: bool }
pub enum Quoted { Applied(Quote), Nothing }
/// One-byte code at +8 when the tag is 3 (0x2762570 writes 10 and 12).
#[derive(Clone, Copy)]
pub enum Refusal { A, B, C }

/// Direct callee 0x2762570 (774 B), body not modelled.
#[inline(never)]
pub(crate) fn quote(engine: &Engine, req: Req<'_>) -> Result<Quoted, Refusal> {
    black_box((engine, &req));
    black_box(Err(Refusal::A))
}

/// Caller stand-in for 0x2c62380: the closure is called with Withdraw (3) and Borrow (0).
#[inline(never)]
pub fn settle_two(state: &State, user: &[u8; 20], token: &u64, margin: &bool, bole: &mut BoleRef<'_>,
                  reserves: &mut L1Map<u64, Reserve>) -> (u64, u64) {
    let mut leg = move |op: Op| -> u64 {
        let state = state;
        let user = user;
        let token = *token;
        let margin = *margin;
        let bole = &mut *bole;
        let reserves = &mut *reserves;
        let engine = &state.engine;
        let level = margin as u8 ^ 3;
        let side = if margin { 0u8 } else { 2 };
        let Ok(quoted) = quote(engine, Req {
            now: state.now,
            user: *user,
            token,
            op,
            limit: None,
            side,
            level,
            meta: &state.meta,
            reserves,
            bole: Some(bole.get()),
        }) else { return 0 };
        let Quoted::Applied(q) = quoted else { return 0 };
        *bole = BoleRef::Owned(q.bole);
        reserves.insert(token, q.reserve);
        q.amount
    };
    let a = leg(Op::Withdraw);
    let b = leg(Op::Borrow);
    (a, b)
}

/// Second consumer of the position tree (build device, see shared findings on BTreeMap drop inlining).
#[inline(never)]
pub fn drain(bole: UserBole) -> Vec<(u64, base::Position)> {
    match bole.positions {
        L1Map::Large(tree) => tree.into_iter().collect(),
        L1Map::Small(rows) => rows.into_iter().collect(),
    }
}

pub fn anchor() {
    let s: &State = black_box(None).unwrap();
    let u: &[u8; 20] = black_box(None).unwrap();
    let t: &u64 = black_box(None).unwrap();
    let m: &bool = black_box(None).unwrap();
    let b: &mut BoleRef<'_> = black_box(None).unwrap();
    let r: &mut L1Map<u64, Reserve> = black_box(None).unwrap();
    black_box(settle_two(s, u, t, m, b, r));
    let x: UserBole = black_box(None).unwrap();
    black_box(drain(x));
}
