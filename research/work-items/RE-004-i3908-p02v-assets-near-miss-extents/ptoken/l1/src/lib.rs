#![forbid(unsafe_code)]
//! Node #115 0x46dfe20: check both tokens of a spot pair against the seen map and the pending set.
use indexmap::IndexMap;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    First = 0,
    Repeated = 0x1b,
    Unknown = 0x1c,
    Other = 0x24,
    Last = 0x60,
}

pub type Token = u64;

pub struct Ctx<'a> {
    pub value: &'a u64,
    pub pending: &'a mut BTreeSet<Token>,
    pub seen: &'a mut IndexMap<Token, u64>,
    pub extra: &'a u64,
}

impl Ctx<'_> {
    #[inline]
    fn one(&mut self, token: Token) -> Result<Token, Kind> {
        match self.seen.insert(token, *self.value) { Some(_) => Err(Kind::Repeated), None => if self.pending.remove(&token) { Ok(token) } else { Err(Kind::Unknown) } }
    }

}

pub mod pair_check {
    use super::*;
pub fn check(pair: &[(String, Token); 2], ctx: &mut Ctx) -> [Result<Token, Kind>; 2] {
        [ctx.one(pair[0].1), ctx.one(pair[1].1)]
    }
}
pub use pair_check::check;

pub struct State {
    pub seen: IndexMap<Token, u64>,
    pub pad: [u64; 37],
    pub value: u64,
    pub pad2: [u64; 10],
    pub pending: BTreeSet<Token>,
}

pub fn register(state: &mut State, pair: [(String, Token); 2], extra: &u64) -> Result<(), Kind> {
    let mut ctx = Ctx { value: &state.value, pending: &mut state.pending, seen: &mut state.seen, extra };
    let [a, b] = check(&pair, &mut ctx);
    a?;
    b?;
    std::hint::black_box(ctx.extra);
    Ok(())
}

pub fn register_b(state: &mut State, pair: &[(String, Token); 2], extra: &u64) -> bool {
    let mut ctx = Ctx { value: &state.value, pending: &mut state.pending, seen: &mut state.seen, extra };
    check(pair, &mut ctx).iter().all(|r| r.is_ok())
}

pub fn register_c(state: &mut State, pairs: &[[(String, Token); 2]], extra: &u64) -> usize {
    let mut ctx = Ctx { value: &state.value, pending: &mut state.pending, seen: &mut state.seen, extra };
    pairs.iter().map(|p| check(p, &mut ctx)).filter(|r| r[0].is_err()).count()
}

pub fn register_d(state: &mut State, pair: &[(String, Token); 2], extra: &u64) -> Option<Kind> {
    let mut ctx = Ctx { value: &state.value, pending: &mut state.pending, seen: &mut state.seen, extra };
    check(pair, &mut ctx)[1].err()
}

pub mod others {
    use super::*;
    pub fn s1(m: &mut IndexMap<u32, u64>, k: u32) -> Option<u64> { std::hint::black_box(m.get(&k)); m.insert(k, 0) }
    pub fn s2(m: &mut IndexMap<u16, u64>, k: u16) -> Option<u64> { std::hint::black_box(m.get(&k)); m.insert(k, 0) }
    pub fn take(set: &mut BTreeSet<Token>, t: &[Token]) -> usize {
        t.iter().filter(|x| set.remove(x)).count()
    }
    pub fn take2(set: &mut BTreeSet<Token>, a: Token, b: Token) -> bool {
        set.remove(&a) && set.remove(&b)
    }
    pub fn h1(map: &IndexMap<Token, u64>, a: Token) -> bool {
        map.contains_key(&a)
    }
    pub fn h2(map: &IndexMap<Token, u64>, a: Token) -> Option<u64> {
        map.get(&a).copied()
    }
    pub fn h3(map: &mut IndexMap<Token, u64>, a: Token) -> Option<u64> {
        map.swap_remove(&a)
    }
    pub fn h4(map: &mut IndexMap<Token, u64>, a: Token) {
        if let Some(v) = map.get_mut(&a) {
            *v += 1;
        }
    }
    pub fn h5(map: &IndexMap<Token, u64>, a: &[Token]) -> usize {
        a.iter().filter(|x| map.contains_key(*x)).count()
    }
    pub fn hash3(map: &IndexMap<Token, u64>, a: Token) -> Option<usize> {
        map.get_index_of(&a)
    }
}

pub fn anchor_all() {
    std::hint::black_box(others::s1 as fn(&mut IndexMap<u32, u64>, u32) -> Option<u64>);
    std::hint::black_box(others::s2 as fn(&mut IndexMap<u16, u64>, u16) -> Option<u64>);
    std::hint::black_box(others::take as fn(&mut BTreeSet<Token>, &[Token]) -> usize);
    std::hint::black_box(others::take2 as fn(&mut BTreeSet<Token>, Token, Token) -> bool);
    std::hint::black_box(others::h1 as fn(&IndexMap<Token, u64>, Token) -> bool);
    std::hint::black_box(others::h2 as fn(&IndexMap<Token, u64>, Token) -> Option<u64>);
    std::hint::black_box(others::h3 as fn(&mut IndexMap<Token, u64>, Token) -> Option<u64>);
    std::hint::black_box(others::h4 as fn(&mut IndexMap<Token, u64>, Token));
    std::hint::black_box(others::h5 as fn(&IndexMap<Token, u64>, &[Token]) -> usize);
    std::hint::black_box(others::hash3 as fn(&IndexMap<Token, u64>, Token) -> Option<usize>);
    std::hint::black_box(register_b as fn(&mut State, &[(String, Token); 2], &u64) -> bool);
    std::hint::black_box(register_c as fn(&mut State, &[[(String, Token); 2]], &u64) -> usize);
    std::hint::black_box(register_d as fn(&mut State, &[(String, Token); 2], &u64) -> Option<Kind>);
    std::hint::black_box(register as fn(&mut State, [(String, Token); 2], &u64) -> Result<(), Kind>);
}
