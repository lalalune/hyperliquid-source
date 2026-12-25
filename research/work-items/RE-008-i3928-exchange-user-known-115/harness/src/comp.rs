use crate::types::*;
#[inline(never)]
pub fn cu0(c: &Clearinghouse, u: &Address) -> u64 { c.user_states.get(u).map(|s| s.0[0]).unwrap_or(0) }
#[inline(never)]
pub fn cs0(e: &Exchange<()>, u: &Address) -> u64 { e.spot_users.get(u).map(|s| s.0[0]).unwrap_or(0) }
#[inline(never)]
pub fn cu1(c: &Clearinghouse, u: &Address) -> u64 { c.user_states.get(u).map(|s| s.0[1]).unwrap_or(0) }
#[inline(never)]
pub fn cs1(e: &Exchange<()>, u: &Address) -> u64 { e.spot_users.get(u).map(|s| s.0[1]).unwrap_or(0) }
#[inline(never)]
pub fn cu2(c: &Clearinghouse, u: &Address) -> u64 { c.user_states.get(u).map(|s| s.0[2]).unwrap_or(0) }
#[inline(never)]
pub fn cs2(e: &Exchange<()>, u: &Address) -> u64 { e.spot_users.get(u).map(|s| s.0[2]).unwrap_or(0) }
#[inline(never)]
pub fn cu3(c: &Clearinghouse, u: &Address) -> u64 { c.user_states.get(u).map(|s| s.0[3]).unwrap_or(0) }
#[inline(never)]
pub fn cs3(e: &Exchange<()>, u: &Address) -> u64 { e.spot_users.get(u).map(|s| s.0[3]).unwrap_or(0) }
#[inline(never)]
pub fn cu4(c: &Clearinghouse, u: &Address) -> u64 { c.user_states.get(u).map(|s| s.0[4]).unwrap_or(0) }
#[inline(never)]
pub fn cs4(e: &Exchange<()>, u: &Address) -> u64 { e.spot_users.get(u).map(|s| s.0[4]).unwrap_or(0) }
#[inline(never)]
pub fn cu5(c: &Clearinghouse, u: &Address) -> u64 { c.user_states.get(u).map(|s| s.0[5]).unwrap_or(0) }
#[inline(never)]
pub fn cs5(e: &Exchange<()>, u: &Address) -> u64 { e.spot_users.get(u).map(|s| s.0[5]).unwrap_or(0) }
#[inline(never)]
pub fn ru0(c: &mut Clearinghouse, u: &Address) -> u64 { c.user_states.swap_remove(u).map(|s| s.0[0]).unwrap_or(0) }
#[inline(never)]
pub fn rs0(e: &mut Exchange<()>, u: &Address) -> u64 { e.spot_users.swap_remove(u).map(|s| s.0[0]).unwrap_or(0) }
#[inline(never)]
pub fn ru1(c: &mut Clearinghouse, u: &Address) -> u64 { c.user_states.swap_remove(u).map(|s| s.0[1]).unwrap_or(0) }
#[inline(never)]
pub fn rs1(e: &mut Exchange<()>, u: &Address) -> u64 { e.spot_users.swap_remove(u).map(|s| s.0[1]).unwrap_or(0) }
#[inline(never)]
pub fn ru2(c: &mut Clearinghouse, u: &Address) -> u64 { c.user_states.swap_remove(u).map(|s| s.0[2]).unwrap_or(0) }
#[inline(never)]
pub fn rs2(e: &mut Exchange<()>, u: &Address) -> u64 { e.spot_users.swap_remove(u).map(|s| s.0[2]).unwrap_or(0) }
