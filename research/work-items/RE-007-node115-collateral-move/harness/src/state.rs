//! The part of the exchange state that a move of collateral uses. `GAP` is the space that differs between the two state layouts.
use base::{PeriodCounter, Time, User};
use l1err::L1Error;
use lookup::Dex;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[repr(C)]
pub struct Counter { pub first: PeriodCounter, pub second: PeriodCounter, pub admitted: u64, pub moves: u64 }
pub struct Counters(u64);
pub struct Entry([u64; 8]);
impl Counters {
    /// 0x4ef46d0
    #[inline(never)]
    pub fn entry(&mut self, user: User) -> Entry {
        if black_box(false) { panic!() }
        black_box(self);
        let word = u64::from_le_bytes([user[0], user[3], user[7], user[9], user[12], user[15], user[18], user[19]]);
        black_box(Entry([word; 8]))
    }
}
impl Entry {
    /// 0x582c0a0
    #[inline(never)]
    pub fn or_default<'a>(self) -> &'a mut Counter {
        if black_box(false) { panic!() }
        black_box(&self);
        black_box(Box::leak(Box::new(Counter { first: PeriodCounter { count: 0, last: Time([0; 3]) }, second: PeriodCounter { count: 0, last: Time([0; 3]) }, admitted: 0, moves: 0 })))
    }
}
/// A map kept as a sorted ring or as a tree.
pub enum Rows<K, V> { Ring(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }
pub type SpotRow = [u64; 23];
impl<V> Rows<User, V> {
    #[inline]
    pub fn has(&self, key: &User) -> bool {
        match self { Rows::Ring(ring) => find(ring, key).is_ok(), Rows::Tree(tree) => tree.contains_key(key) }
    }
}
/// 0x57f8ff0
#[inline(never)]
fn find<V>(ring: &VecDeque<(User, V)>, key: &User) -> Result<usize, usize> {
    if black_box(false) { panic!() }
    black_box((ring, key));
    black_box(Ok(0))
}
/// Where collateral lies: the spot balances or the clearinghouse of one perp DEX.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Place { Spot, Perp(usize) }
/// The signed step of `between`: 0 takes the amount from spot, 1 moves it to spot.
#[derive(Clone, Copy)]
pub enum Delta { Out(u64), In(u64) }

#[repr(C)]
pub struct State<const GAP: usize> {
    _p0: [u8; 0x7c0],
    _gap: [u8; GAP],
    pub dexs: Vec<Dex>,
    _p4: [u8; 0x9b0 - 0x7d8],
    pub counters: Counters,
    _p5: [u8; 0xa18 - 0x9b8],
    pub spot: Rows<User, SpotRow>,
    _p6: [u8; 0xab0 - 0xa38],
    pub moves: u64,
}
const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(State<0xb70>, dexs) == 0x1330 && at!(State<0xb70>, counters) == 0x1520 && at!(State<0xb70>, spot) == 0x1588 && at!(State<0xb70>, moves) == 0x1620);
};
impl<const GAP: usize> State<GAP> {
    /// 0x5588940: how much can leave `from`.
    #[inline(never)]
    pub fn movable(&self, user: User, token: u64, from: Place, to: Place) -> u64 {
        if black_box(false) { panic!() }
        black_box((self, &user, token, from, to));
        black_box(0)
    }
    /// 0x54e03e0
    #[inline(never)]
    pub fn between(&mut self, dex: usize, user: &User, to_spot: Delta) -> Result<(), L1Error> {
        if black_box(false) { panic!() }
        black_box((self, dex, user, to_spot));
        black_box(Ok(()))
    }
    /// 0x54e11c0
    #[inline(never)]
    pub fn undo(&mut self, from: Place, user: &User, amount: u64) {
        if black_box(false) { panic!() }
        black_box((self, from, user, amount));
    }
}

impl<const GAP: usize> State<GAP> {
    /// Counts the move for the exchange and for the account. It cannot fail, but its caller tests a result: only that test, which is gone after
    /// inlining, makes the closure of the first message a cold call before the link step, as the node's code requires.
    fn count_move(&mut self, user: User) -> Result<(), L1Error> {
        self.moves = self.moves.saturating_add(1);
        let counter = self.counters.entry(user).or_default();
        counter.moves = counter.moves.saturating_add(1);
        Ok(())
    }
    /// An account in the map at +0x1588 cannot move collateral.
    fn is_listed(&self, user: User) -> bool { self.spot.has(&user) }
    #[inline]
    fn check_token(&self, dex: usize, token: u64) -> Result<(), L1Error> {
        if token != lookup::get(&self.dexs, dex).a[11] { return Err(L1Error::Step("token mismatch".to_string())); }
        Ok(())
    }
    /// 0x55806e0: moves collateral of an account between spot and a DEX and returns the moved amount.
    #[inline(never)]
    fn transfer(&mut self, user: User, token: u64, from: Place, to: Place, limit: Option<u64>) -> Result<u64, L1Error> {
        self.count_move(user)?;
        if from == to { return Ok(0); }
        if self.is_listed(user) { return Ok(0); }
        let movable = self.movable(user, token, from, to);
        let amount = limit.map_or(movable, |limit| movable.min(limit));
        if amount == 0 { return Ok(0); }
        if let Place::Perp(dex) = from {
            self.check_token(dex, token)?;
            self.between(dex, &user, Delta::In(amount)).map_err(|e| L1Error::Step(format!("move_token to_spot: {e}")))?;
        }
        if let Place::Perp(dex) = to {
            self.check_token(dex, token)?;
            if let Err(e) = self.between(dex, &user, Delta::Out(amount)) {
                self.undo(from, &user, amount);
                return Err(L1Error::Step(format!("move_token from_spot: {e}")));
            }
        }
        Ok(amount)
    }
    /// Build device: two callers with different tokens, so that no argument becomes a constant.
    #[inline(never)]
    fn vary(&mut self, u: &User, a: Place, b: Place, c: Option<u64>) {
        black_box(self.transfer(*u, black_box(5), a, b, c)).ok();
        black_box(self.transfer(*u, black_box(6), b, a, None)).ok();
        self.movable(*u, 6, b, a);
        self.between(3, u, if c.is_some() { Delta::Out(9) } else { Delta::In(9) }).ok();
        self.undo(b, u, 8);
    }
}
pub fn keep<const GAP: usize>() { black_box(State::<GAP>::vary as fn(_, _, _, _, _)); }
