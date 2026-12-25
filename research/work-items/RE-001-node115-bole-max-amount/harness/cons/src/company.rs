//! Other users of the shared map readers. Build context only.
use base::l1_map::L1Map;
use l1::bole::reserve::{Reserve, Token};
use l1::bole::user_state::Position;
use std::hint::black_box as bb;
#[inline(never)] pub fn c1(m: &L1Map<Token, Reserve>, k: Token) { bb(m.contains_key(&k)); }
#[inline(never)] pub fn c2(m: &L1Map<Token, Reserve>, k: Token) { bb(m.contains_key(&k) && m.contains_key(&Token(k.0 + 1))); }
#[inline(never)] pub fn c3(m: &L1Map<u64, Position>, k: u64) { bb(m.contains_key(&k)); }
#[inline(never)] pub fn c4(m: &L1Map<u64, Position>, k: u64) { bb(m.contains_key(&k) && m.contains_key(&(k + 1))); }
#[inline(never)] pub fn c7(m: &L1Map<Token, Reserve>, k: &Token) { bb(m.get(k).is_some()); }
#[inline(never)] pub fn c8(m: &L1Map<u64, Position>, k: &u64) { bb(m.get(k).is_some()); }
pub fn keep() { bb((c1 as *const (), c2 as *const (), c3 as *const (), c4 as *const (), c7 as *const (), c8 as *const ())); }
