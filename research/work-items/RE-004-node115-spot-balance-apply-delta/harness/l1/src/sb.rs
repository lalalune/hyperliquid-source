use indexmap::IndexMap;
use std::hint::black_box;
use std::panic::Location;
use crate::quantity_alert;
use crate::sbm::scale;
use std::hash::{Hash, Hasher};
#[derive(Clone, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);
impl Hash for Address {
    #[inline]
    fn hash<H: Hasher>(&self, h: &mut H) { h.write(&self.0); }
}


#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Wei(pub u64);
impl std::ops::SubAssign for Wei {
    fn sub_assign(&mut self, rhs: Self) {
        match self.0.checked_sub(rhs.0) {
            Some(v) => self.0 = v,
            None => {
                quantity_alert(0, Location::caller());
                self.0 = self.0.saturating_sub(rhs.0);
            }
        }
    }
}
impl std::ops::AddAssign for Wei {
    fn add_assign(&mut self, rhs: Self) {
        match self.0.checked_add(rhs.0) {
            Some(v) => self.0 = v,
            None => {
                quantity_alert(0, Location::caller());
                self.0 = self.0.saturating_add(rhs.0);
            }
        }
    }
}

#[derive(Default)]
pub struct SpotBalance { pub total: Wei, pub hold: Wei, pub entry_ntl: u64 }

#[derive(Default)]
pub struct Balances { pub v: Vec<(u64, SpotBalance)>, pub n: u64, pub w: Vec<u64>, pub m: u64, pub x: [u64; 2] }
pub enum TEntry<'a> { Occ(&'a mut Balances, usize, u64, u64), Vac(&'a mut Balances, u64, u64, u64, u64) }
impl Balances {
    #[inline(never)]
    pub(crate) fn entry(&mut self, t: u64) -> TEntry<'_> {
        let n = black_box(self.n);
        if n == t { TEntry::Occ(self, 0, t, n) } else { TEntry::Vac(self, t, n, 3, 4) }
    }
}
impl<'a> TEntry<'a> {
    #[inline(never)]
    pub(crate) fn or_default(self) -> &'a mut SpotBalance {
        match self {
            TEntry::Occ(b, i, _, _) => &mut b.v[i].1,
            TEntry::Vac(b, t, _, _, _) => { b.v.push((t, SpotBalance::default())); &mut b.v.last_mut().unwrap().1 }
        }
    }
}

pub struct Meta { pub x: [u64; 4] }
impl SpotBalance {
    fn ntl_debit(&mut self, old: &Wei, amount: &Wei, token: u64, px: std::num::NonZeroU64, meta: &Meta) {
                let new_total = Wei(old.0.saturating_sub(amount.0));
                if self.entry_ntl == 0 {
                    self.entry_ntl = scale(new_total, token, px, meta).unwrap_or(0);
                } else if self.entry_ntl < u64::MAX / 100 {
                    let ratio = if old.0 == 0 { 0.0 } else { new_total.0 as f64 / old.0 as f64 };
                    let x = self.entry_ntl as f64 * ratio;
                    let y = if !x.is_finite() { 0.0 } else if x > i64::MAX as f64 { i64::MAX as f64 } else { x };
                    self.entry_ntl = (y as i64).max(0) as u64;
                }
    }
    fn ntl_credit(&mut self, old: &Wei, amount: &Wei, token: u64, px: std::num::NonZeroU64, meta: &Meta) {
                let new_total = Wei(amount.0.checked_add(old.0).unwrap_or(amount.0));
                let q = if self.entry_ntl == 0 { new_total } else { *amount };
                if let Some(v) = scale(q, token, px, meta) {
                    if let Some(s) = self.entry_ntl.checked_add(v) { self.entry_ntl = s; }
                }
    }
    fn update_ntl(&mut self, is_debit: bool, old: &Wei, amount: &Wei, token: u64, px: std::num::NonZeroU64, meta: &Meta) {
        if token != 0 {
            if is_debit { self.ntl_debit(old, amount, token, px, meta) } else { self.ntl_credit(old, amount, token, px, meta) }
        }
    }
}
pub struct Holders { pub v: Vec<(Address, u64)> }
#[inline(never)]
pub(crate) fn note_holder(h: &mut Holders, user: &Address, token: u64) { h.v.push((user.clone(), token)); }

#[repr(C)]
pub struct Sc {
    pub pad0: [u64; 2],
    pub meta: Meta,
    pub pad1: [u8; 0x370 - 0x10 - std::mem::size_of::<Meta>()],
    pub user_states: IndexMap<Address, Balances>,
    pub pad2: [u8; 0x590 - 0x370 - std::mem::size_of::<IndexMap<Address, Balances>>()],
    pub holders: Holders,
}

impl Sc {
    fn bal<'a>(m: &'a mut IndexMap<Address, Balances>, user: &Address, token: u64) -> &'a mut SpotBalance {
        m.entry(user.clone()).or_default().entry(token).or_default()
    }
    #[inline(never)]
    pub fn apply_delta(&mut self, user: &Address, token: u64, is_debit: bool, amount: Wei, px: Option<std::num::NonZeroU64>) {
        let bal = Self::bal(&mut self.user_states, user, token);
        let old = bal.total;
        if is_debit {
            bal.total = Wei(bal.total.0.checked_sub(amount.0).unwrap());
            bal.hold -= amount;
        } else {
            note_holder(&mut self.holders, user, token);
            bal.total += amount;
        }
        if let Some(px) = px {
            bal.update_ntl(is_debit, &old, &amount, token, px, &self.meta);
        }
    }
}

#[inline(never)]
fn exercise<V: Default>(m: &mut IndexMap<Address, V>, k: &Address) {
    black_box(m.get(black_box(k)));
    black_box(m.get_mut(black_box(k)));
    black_box(m.get_index_of(black_box(k)));
    black_box(m.get_full(k));
    black_box(m.insert(k.clone(), V::default()));
    black_box(m.contains_key(k));
    black_box(m.swap_remove(k));
    black_box(m.shift_remove(k));
}
#[inline(never)]
pub fn ob0(m: &mut IndexMap<Address, Balances>, k: &Address) { black_box(&mut m.entry(k.clone()).or_default().n); }
#[inline(never)]
pub fn ob1(m: &mut IndexMap<Address, Balances>, k: &Address) { black_box(&mut m.entry(k.clone()).or_default().m); }
#[inline(never)]
pub fn ob2(m: &mut IndexMap<Address, Balances>, k: &Address) { black_box(&mut m.entry(k.clone()).or_default().n); }
#[inline(never)]
pub fn ob3(m: &mut IndexMap<Address, Balances>, k: &Address) { black_box(&mut m.entry(k.clone()).or_default().m); }

#[inline(never)]
pub fn ob4(m: &mut IndexMap<Address, Balances>, k: &Address) { black_box(&mut m.entry(k.clone()).or_default().n); }
#[inline(never)]
pub fn ob5(m: &mut IndexMap<Address, Balances>, k: &Address) { black_box(&mut m.entry(k.clone()).or_default().m); }
#[inline(never)]
pub fn ob6(m: &mut IndexMap<Address, Balances>, k: &Address) { black_box(&mut m.entry(k.clone()).or_default().n); }
#[inline(never)]
pub fn ob7(m: &mut IndexMap<Address, Balances>, k: &Address) { black_box(&mut m.entry(k.clone()).or_default().m); }
#[inline(never)]
pub fn ob8(m: &mut IndexMap<Address, Balances>, k: &Address) { black_box(&mut m.entry(k.clone()).or_default().n); }
#[inline(never)]
pub fn ob9(m: &mut IndexMap<Address, Balances>, k: &Address) { black_box(&mut m.entry(k.clone()).or_default().m); }
#[inline(never)]
pub fn ob10(m: &mut IndexMap<Address, Balances>, k: &Address) { black_box(&mut m.entry(k.clone()).or_default().n); }
#[inline(never)]
pub fn ob11(m: &mut IndexMap<Address, Balances>, k: &Address) { black_box(&mut m.entry(k.clone()).or_default().m); }
#[inline(never)]
pub fn ob12(m: &mut IndexMap<Address, Balances>, k: &Address) { black_box(&mut m.entry(k.clone()).or_default().n); }
#[inline(never)]
pub fn ob13(m: &mut IndexMap<Address, Balances>, k: &Address) { black_box(&mut m.entry(k.clone()).or_default().m); }
#[inline(never)]
pub fn ob14(m: &mut IndexMap<Address, Balances>, k: &Address) { black_box(&mut m.entry(k.clone()).or_default().n); }
#[inline(never)]
pub fn ob15(m: &mut IndexMap<Address, Balances>, k: &Address) { black_box(&mut m.entry(k.clone()).or_default().m); }
pub fn anchor_sb(s: &mut Sc) {
    ob8(black_box(&mut IndexMap::new()), black_box(&Address([8; 20])));
    ob9(black_box(&mut IndexMap::new()), black_box(&Address([9; 20])));
    ob10(black_box(&mut IndexMap::new()), black_box(&Address([10; 20])));
    ob11(black_box(&mut IndexMap::new()), black_box(&Address([11; 20])));
    ob12(black_box(&mut IndexMap::new()), black_box(&Address([12; 20])));
    ob13(black_box(&mut IndexMap::new()), black_box(&Address([13; 20])));
    ob14(black_box(&mut IndexMap::new()), black_box(&Address([14; 20])));
    ob15(black_box(&mut IndexMap::new()), black_box(&Address([15; 20])));
    ob4(black_box(&mut IndexMap::new()), black_box(&Address([4; 20])));
    ob5(black_box(&mut IndexMap::new()), black_box(&Address([5; 20])));
    ob6(black_box(&mut IndexMap::new()), black_box(&Address([6; 20])));
    ob7(black_box(&mut IndexMap::new()), black_box(&Address([7; 20])));

    ob0(black_box(&mut IndexMap::new()), black_box(&Address([0; 20])));
    ob1(black_box(&mut IndexMap::new()), black_box(&Address([1; 20])));
    ob2(black_box(&mut IndexMap::new()), black_box(&Address([2; 20])));
    ob3(black_box(&mut IndexMap::new()), black_box(&Address([3; 20])));
    exercise(black_box(&mut IndexMap::<Address, Balances>::new()), black_box(&Address([1; 20])));
    s.apply_delta(black_box(&Address([1; 20])), black_box(1), black_box(true), black_box(Wei(5)), black_box(std::num::NonZeroU64::new(3)));
    s.apply_delta(black_box(&Address([2; 20])), black_box(2), black_box(false), black_box(Wei(6)), black_box(std::num::NonZeroU64::new(4)));
}
