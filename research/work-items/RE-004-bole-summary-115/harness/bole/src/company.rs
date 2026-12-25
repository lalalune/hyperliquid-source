//! Extra users of the shared map helpers. Build context only.
use super::*;
use std::collections::BTreeMap;
#[inline(never)] pub fn c1(m:&L1Map<u64,Position>)->u64{let mut t=0u64;for(k,p)in m.iter(){t^=k.wrapping_mul(p.supply.shares)}t}
#[inline(never)] pub fn c2(m:&L1Map<u64,Position>)->u64{let mut t=0u64;for(k,p)in m.iter(){if p.borrow.shares>*k{t+=1}}t}
#[inline(never)] pub fn c3(m:&L1Map<u64,Reserve>,k:u64)->u64{m.get(&k).map_or(0,|r|r.price)}
#[inline(never)] pub fn c4(m:&L1Map<u64,Reserve>,k:u64)->u64{m.get(&k).map_or(1,|r|r.supply.index)}
#[inline(never)] pub fn c5(m:&L1Map<u64,Reserve>,k:u64)->bool{m.get(&k).is_some_and(|r|r.ltv.is_some())}
#[inline(never)] pub fn d1(m:&mut BTreeMap<u64,Reserve>,k:u64,v:Reserve)->bool{m.remove(&(k+1));m.insert(k,v).is_some()}
#[inline(never)] pub fn d2(m:&mut BTreeMap<u64,Position>,k:u64,v:Position)->bool{m.remove(&(k+1));m.insert(k,v).is_some()}
#[inline(never)] pub fn d3(m:&mut BTreeMap<u32,Position>,k:u32,v:Position)->bool{m.remove(&(k+1));m.insert(k,v).is_some()}
#[inline(never)] pub fn d4(v:Vec<(u64,Position)>)->BTreeMap<u64,Position>{v.into_iter().collect()}
#[inline(never)] pub fn d5(v:Vec<(u64,Reserve)>)->BTreeMap<u64,Reserve>{v.into_iter().collect()}
pub fn keep(){for f in [c1 as *const () as usize,c2 as *const () as usize,c3 as *const () as usize,c4 as *const () as usize,c5 as *const () as usize,d1 as *const () as usize,d2 as *const () as usize,d3 as *const () as usize,d4 as *const () as usize,d5 as *const () as usize]{std::hint::black_box(f);}}
