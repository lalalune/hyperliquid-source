// SPDX-License-Identifier: MIT
// RE-004 node #115 fill-fee distributor identity attempt (independently authored).
// distribute_fee is the only compared body; its helpers and callees are not claimed.
// This is retained negative evidence: the rebuilt extent and conversion CFG differ.
// FeeState/Extra/Schedule field types are stand-ins chosen to reproduce the
// compiled copy shapes (generic parameters keep MIR from folding clones);
// they are not recovered names or types.
// SmallMap/BigMap and their entries are opaque out-of-line stand-ins for
// the three unrecovered inner map types (call-target gap, see README);
// the user_* getters exist only to give IndexMap::hash and RawTable::find
// more than one caller, as in the original crate.
use core::marker::PhantomData;
use indexmap::IndexMap;
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Address(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Token(pub [u8; 20]);
#[derive(Clone, Copy, Default)]
pub struct Wei(pub u64);
impl core::ops::AddAssign for Wei {
    fn add_assign(&mut self, rhs: Wei) {
        self.0 = match self.0.checked_add(rhs.0) {
            Some(v) => v,
            None => {
                report_115::report(0);
                self.0.saturating_add(rhs.0)
            }
        };
    }
}
#[derive(Clone, Copy, Default)]
pub struct Pair {
    pub a: Wei,
    pub b: Wei,
    pub c: Wei,
    pub d: Wei,
    pub e: Wei,
    pub f: Wei,
}
pub struct SmallMap<K, V> {
    a: [u64; 4],
    v: V,
    _p: PhantomData<K>,
}
impl<K, V: Default> Default for SmallMap<K, V> {
    fn default() -> Self {
        SmallMap { a: [0; 4], v: V::default(), _p: PhantomData }
    }
}
pub struct SmallEntry<'a, K, V> {
    m: &'a mut SmallMap<K, V>,
    k: K,
    x: [u64; 2],
}
impl<K: Copy, V: Default> SmallMap<K, V> {
    #[inline(never)]
    fn entry(&mut self, k: K) -> SmallEntry<'_, K, V> {
        let x = [self.a[0], self.a[1]];
        SmallEntry { m: self, k, x }
    }
}
impl<'a, K: Copy, V: Default> SmallEntry<'a, K, V> {
    #[inline(never)]
    fn or_default(self) -> &'a mut V {
        std::hint::black_box((&self.k, self.x));
        &mut self.m.v
    }
}
pub struct BigMap<K, V> {
    a: [u64; 4],
    v: V,
    _p: PhantomData<K>,
}
pub struct BigEntry<'a, K, V> {
    m: &'a mut BigMap<K, V>,
    k: K,
    x: [u64; 4],
}
impl<K: Copy, V: Default> BigMap<K, V> {
    #[inline(never)]
    fn entry(&mut self, k: K) -> BigEntry<'_, K, V> {
        let x = [self.a[0], self.a[1], self.a[2], self.a[3]];
        BigEntry { m: self, k, x }
    }
}
impl<'a, K: Copy, V: Default> BigEntry<'a, K, V> {
    #[inline(never)]
    fn or_default(self) -> &'a mut V {
        std::hint::black_box((&self.k, self.x));
        &mut self.m.v
    }
}
#[derive(Clone, Copy, Default)]
pub struct Schedule<Q = u64>(pub Q, pub Q, pub Q, pub Q);
#[derive(Clone)]
pub struct Extra<Q = f64> {
    pub d0: Q, pub d1: Q, pub d2: Q, pub d3: Q, pub d4: Q, pub d5: Q, pub d6: Q, pub d7: Q,
    pub k: core::num::NonZeroU32,
}
impl Default for FeeState {
    fn default() -> Self {
        FeeState { sched: Schedule::default(), x: P2(0, 0), extra: None, mult: 0.0 }
    }
}
#[derive(Clone)]
pub struct FeeState<E = Extra> {
    pub sched: Schedule,
    pub x: P2<u32>,
    pub extra: Option<E>,
    pub mult: f64,
}
#[derive(Clone, Copy, Default)]
pub struct P2<Q>(pub Q, pub Q);
impl Address {
    pub const MAX: Address = Address([0xff; 20]);
    pub const FE: Address = Address([0xfe; 20]);
}
#[derive(Default)]
#[repr(C)]
pub struct UserState {
    state: Option<FeeState>,
    pad: [u64; 4],
    inner: SmallMap<Token, Pair>,
}
#[repr(C)]
pub struct FeeTracker {
    pad0: [u64; 13],
    default_sched: Schedule,
    pad: [u64; 5],
    users: IndexMap<Address, UserState>,
    pad2: [u64; 8],
    totals: BigMap<Address, SmallMap<Token, Wei>>,
}
fn default_user(_key: &Address) -> UserState {
    UserState::default()
}
#[inline(never)]
fn user_or_default_plain(entry: indexmap::map::Entry<'_, Address, UserState>) -> &mut UserState {
    entry.or_default()
}
#[inline(never)]
fn user_or_default<'a>(
    entry: indexmap::map::Entry<'a, Address, UserState>,
    _key: &Address,
) -> &'a mut UserState {
    entry.or_insert_with_key(default_user)
}
impl FeeTracker {
    #[inline(never)]
    pub(crate) fn credit_fee_secondary(&mut self, user: Address, token: Token, amount: Wei) {
        if amount.0 == 0 {
            return;
        }
        self.users.entry(user).or_default().inner.entry(token).or_default().b += amount;
        *self.totals.entry(user).or_default().entry(token).or_default() += amount;
    }
    #[inline(never)]
    pub fn credit_fee_extra(&mut self, user: Address, token: Token, amount: Wei) {
        self.users.entry(user).or_default().inner.entry(token).or_default().a += amount;
    }
    #[inline(never)]
    pub fn user_fee_state(&self, user: &Address) -> FeeState {
        if *user == Address::MAX || *user == Address::FE {
            return FeeState::default();
        }
        match self.users.get(user) {
            Some(UserState { state: Some(s), .. }) => s.clone(),
            _ => FeeState { sched: self.default_sched.clone(), x: P2(0, 0), extra: None, mult: 1.0 },
        }
    }
    #[inline(never)]
    pub fn user_pad(&self, user: &Address) -> u64 {
        self.users.get(user).map_or(0, |s| s.pad[0])
    }
    #[inline(never)]
    pub fn user_pad1(&mut self, user: &Address) {
        if let Some(s) = self.users.get_mut(user) { s.pad[1] = 0; }
    }
    #[inline(never)]
    pub fn user_has(&self, user: &Address) -> bool {
        self.users.contains_key(user)
    }
}

fn float_to_u64(product: f64) -> u64 {
    let bounded = if !(product < f64::INFINITY) {
        0.0
    } else if product > 18_446_744_073_709_516_288.0 {
        18_446_744_073_709_516_288.0
    } else {
        product
    };
    if bounded < 0.0 {
        0
    } else {
        bounded as u64
    }
}
#[derive(Clone, Copy, Default)]
pub struct SplitRow {
    pub numerator: u64,
    pub recipient: Address,
}
#[derive(Clone, Copy, Default)]
pub struct Primary {
    pub amount: Wei,
    pub recipient: Address,
}
#[derive(Clone, Default)]
pub struct Distribution {
    pub primary: Option<Primary>,
    pub secondary: Option<(Vec<SplitRow>, Wei, Address)>,
    pub gross: Wei,
    pub rebate: Wei,
    pub protocol: Wei,
}
impl FeeTracker {
    #[inline(never)]
    pub fn distribute_fee(&mut self, user: Address, token: Token, rec: &Distribution) {
        let cell = user_or_default_plain(self.users.entry(user)).inner.entry(token).or_default();
        cell.f += rec.protocol;
        if let Some(primary) = rec.primary {
            let gross_less_rebate = match rec.gross.0.checked_sub(rec.rebate.0) {
                Some(v) => v,
                None => { report_115::report(0); 0 }
            };
            let net = match gross_less_rebate.checked_sub(rec.protocol.0) {
                Some(v) => v,
                None => { report_115::report(0); 0 }
            };
            cell.e += Wei(net);
            cell.d += primary.amount;
            user_or_default(self.users.entry(primary.recipient), &primary.recipient).inner.entry(token).or_default().b += primary.amount;
        }
        if let Some((rows, total, destination)) = &rec.secondary {
            if total.0 != 0 {
                let mut remaining = total.0;
                for row in rows.iter().copied() {
                    let fraction = row.numerator as f64 / 100_000.0;
                    if fraction <= 1.01 {
                        let product = fraction * total.0 as f64;
                        let payout = float_to_u64(product);
                        if let Some(new_remaining) = remaining.checked_sub(payout) {
                            self.credit_fee_secondary(row.recipient, token, Wei(payout));
                            remaining = new_remaining;
                        }
                    }
                }
                self.credit_fee_secondary(*destination, token, Wei(remaining));
            }
        }
    }
}
