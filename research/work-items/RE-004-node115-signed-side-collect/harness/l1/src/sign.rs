#![forbid(unsafe_code)]
//! Variant of collect: keep an id unless its signed position agrees with the market side.

use std::hint::black_box;

use crate::fast::FastMap;
/// 20-byte user address.
pub type User = [u8; 20];

#[repr(C)]
pub struct Market {
    pub tag: u32,
    pub words: [u64; 25],
    pub pad: [u8; 2],
    pub is_buy: bool,
    pub rest: [u8; 5],
    pub tail: [u64; 7],
}

pub struct Pos {
    pub words: [i64; 4],
}

/// Boundary for the GOT callee (body not claimed).
#[inline(never)]
pub fn signed(pos: &Pos, user: User, token: u64) -> i64 {
    pos.words[(token & 3) as usize] + i64::from(user[0])
}

pub struct Ctx<'a> {
    pub spots: &'a FastMap<usize>,
    pub markets: &'a Vec<Market>,
    pub token: &'a u64,
    pub pos: &'a Pos,
    pub user: &'a User,
    pub out: &'a mut Vec<u64>,
}

#[inline(never)]
pub fn keep_2427bc0(captured: &mut &mut Ctx<'_>, item: &u64) -> bool {
    let captured = &mut **captured;
    let item = *item;
    let Some(&index) = captured.spots.get(&item) else { return false };
    let Some(market) = captured.markets.get(index).filter(|m| m.tag != 2) else { return false };
    let token = *captured.token;
    let pos = captured.pos;
    let user = *captured.user;
    let is_buy = market.is_buy;
    let s = signed(pos, user, token);
    let keep = s == 0 || (s > 0) != is_buy;
    if !keep {
        return true;
    }
    captured.out.push(item);
    false
}

#[inline(never)]
pub fn anchor() {
    black_box(keep_2427bc0 as fn(&mut &mut Ctx<'_>, &u64) -> bool);
}
