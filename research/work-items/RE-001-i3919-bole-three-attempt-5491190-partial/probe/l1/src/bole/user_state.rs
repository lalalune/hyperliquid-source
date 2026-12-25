//! Probe for node 115 0x5491190 (BOLE three-attempt reserve change). Names are ours.
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
use std::panic::Location;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
#[derive(Clone, Copy)]
pub struct Time(pub [u32; 3]);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Error { E0, E1, E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E16 }

unsafe extern "Rust" {
    fn overflow_event(kind: u8, loc: &'static Location<'static>);
    fn user_bole(state: &State, address: Address) -> &'static UserBole;
    fn equity(pool: &Pool, loc: &'static Location<'static>) -> Result<u64, Error>;
    fn check_delta(after: &UserBole, before: &UserBole, previous: u64, token: u64, borrow: bool, reduce: bool, pool: &Pool) -> Result<(), Error>;
    fn accrue(pool: &mut Pool, time: &Time, rate: u64);
    fn hold_ok(ch: &Clearinghouse, address: Address, token: u64) -> bool;
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Wei(pub u64);
impl std::ops::Add for Wei {
    type Output = Wei;
    #[inline]
    fn add(self, rhs: Wei) -> Wei {
        match self.0.checked_add(rhs.0) {
            Some(v) => Wei(v),
            None => {
                unsafe { overflow_event(0, Location::caller()) };
                Wei(self.0.saturating_add(rhs.0))
            }
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Units(pub u64);
impl Units {
    #[inline]
    pub fn add_reported(&mut self, rhs: Self) {
        match self.0.checked_add(rhs.0) {
            Some(v) => self.0 = v,
            None => {
                unsafe { overflow_event(0, Location::caller()) };
                self.0 = self.0.saturating_add(rhs.0);
            }
        }
    }
    #[inline]
    pub fn sub_checked(&mut self, rhs: Self) -> Result<(), Error> {
        match self.0.checked_sub(rhs.0) {
            Some(v) => { self.0 = v; Ok(()) }
            None => Err(Error::E5),
        }
    }
}
pub const SCALE: u64 = 100_000_000_000_000;
#[inline(always)]
pub fn mul_div(input: Units, by: u64, divisor: u64, up: bool) -> Result<Units, Error> {
    let product = input.0 as u128 * by as u128;
    if divisor == 0 { return Err(Error::E6); }
    let divisor = divisor as u128;
    let quotient = if up { product.div_ceil(divisor) } else { product / divisor };
    let out = u64::try_from(quotient).map_err(|_| Error::E3)?;
    if input.0 == 0 && out != 0 { return Err(Error::E2); }
    Ok(Units(out))
}

#[derive(Clone)]
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            L1Map::Small(d) => {
                let i = d.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                d.get(i).map(|(_, v)| v)
            }
            L1Map::Large(m) => unsafe {
                let raw = &*(m as *const BTreeMap<K, V> as *const [usize; 3]);
                let root = raw[0] as *const u8;
                if root.is_null() {
                    return None;
                }
                let f = search_tree::<K, V>(root, raw[1], key);
                if f.tag == 1 {
                    return None;
                }
                Some(&*(f.node.as_ptr() as *const V).add(f.idx))
            },
        }
    }
    #[inline(never)]
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        match self {
            L1Map::Small(d) => match d.binary_search_by(|(k, _)| k.cmp(&key)) {
                Ok(idx) => Entry::Occupied(OccupiedEntry::Small { map: d, idx }),
                Err(idx) => Entry::Vacant(VacantEntry::Small { map: d, idx, key }),
            },
            L1Map::Large(m) => match m.entry(key) {
                btree_map::Entry::Occupied(o) => Entry::Occupied(OccupiedEntry::Large(o)),
                btree_map::Entry::Vacant(v) => Entry::Vacant(VacantEntry::Large(v)),
            },
        }
    }
}
#[repr(C)]
pub struct Found { pub tag: u32, pub node: std::ptr::NonNull<u8>, pub height: usize, pub idx: usize }
/// Build device: stands in for the out-of-line std search_tree that node 115 calls at 0x35bf460.
#[inline(never)]
pub fn search_tree<K, V>(node: *const u8, height: usize, key: &K) -> Found {
    black_box((node, height, key as *const K));
    black_box(Found { tag: 0, node: unsafe { std::ptr::NonNull::new_unchecked(node as *mut u8) }, height, idx: 0 })
}
pub enum Entry<'a, K, V> { Vacant(VacantEntry<'a, K, V>), Occupied(OccupiedEntry<'a, K, V>) }
pub enum VacantEntry<'a, K, V> { Small { map: &'a mut VecDeque<(K, V)>, idx: usize, key: K }, Large(btree_map::VacantEntry<'a, K, V>) }
pub enum OccupiedEntry<'a, K, V> { Small { map: &'a mut VecDeque<(K, V)>, idx: usize }, Large(btree_map::OccupiedEntry<'a, K, V>) }
impl<'a, K: Ord, V> Entry<'a, K, V> {
    #[inline(never)]
    pub fn or_default(self) -> &'a mut V where V: Default {
        match self {
            Entry::Occupied(OccupiedEntry::Small { map, idx }) => &mut map.get_mut(idx).expect("Out of bounds access").1,
            Entry::Occupied(OccupiedEntry::Large(e)) => e.into_mut(),
            Entry::Vacant(VacantEntry::Small { map, idx, key }) => {
                map.insert(idx, (key, V::default()));
                &mut map.get_mut(idx).expect("Out of bounds access").1
            }
            Entry::Vacant(VacantEntry::Large(e)) => e.insert(V::default()),
        }
    }
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Leg { pub amount: Units, pub shares: Units }
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Legs(pub [Leg; 2]);
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Extra(pub [u64; 3]);
#[derive(Clone)]
#[repr(C)]
pub struct UserBole { pub map: L1Map<u64, Legs>, pub extra: Extra }

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Side { pub total: Units, pub cap: Units, pub user_cap: Units, pub index: u64 }
#[derive(Clone)]
#[repr(C)]
pub struct Pool { first: Option<u64>, second: u64, pub cash: Wei, pub lent: Wei, rest: [u64; 3], sides: [Side; 2], other: [u64; 4], t1: u64, t2: u32 }
impl Pool {
    pub fn side(&mut self, borrow: bool) -> &mut Side { if borrow { &mut self.sides[0] } else { &mut self.sides[1] } }
}
#[repr(C)]
pub struct Flags { pub head: [u8; 10], pub skip_user_cap: bool, pub tail: [u8; 5] }

pub fn move_cash(cash: &mut Wei, add: bool, n: Units) -> Result<(), Error> {
    let mut c = Units(cash.0);
    let r = if add { c.add_reported(n); Ok(()) } else { c.sub_checked(n) };
    cash.0 = c.0;
    r
}
#[inline(never)]
pub fn change(mut pool: Pool, borrow: bool, reduce: bool, _flags: &Flags, amount: &mut Units, held: &mut Units) -> Result<Pool, Error> {
    let side = pool.side(borrow);
    let index = side.index;
    let mut shares = mul_div(*amount, SCALE, index, borrow != reduce)?;
    let add = if reduce {
        if shares >= *held {
            shares = *held;
            *amount = mul_div(shares, index, SCALE, borrow)?;
        }
        held.sub_checked(shares)?;
        side.total.sub_checked(shares)?;
        borrow
    } else {
        held.add_reported(shares);
        side.total.add_reported(shares);
        !borrow
    };
    move_cash(&mut pool.cash, add, *amount)?;
    Ok(pool)
}

#[repr(C)]
pub struct Reserves { pub map: L1Map<u64, Pool>, pub rate: u64 }
#[repr(C)]
pub struct Clearinghouse { head: [u64; 2], pub inner: Inner }
#[repr(C)]
pub struct Inner(pub [u64; 4]);
pub struct State(pub [u64; 4]);

#[derive(Clone, Copy)]
pub enum Op { Borrow, Supply(u64), Repay(u64), Withdraw }

#[derive(Default)]
#[repr(C)]
pub struct Opts { pub limit: Option<u64>, pub a: bool, pub b: bool }

#[inline(never)]
pub fn max_amount(user: &UserBole, token: u64, op: Op, opts: &Opts, inner: &Inner, reserves: &Reserves) -> Result<u64, Error> {
    black_box((user, token, op, opts, inner, reserves));
    black_box(Ok(token))
}

#[repr(C)]
pub struct Req<'a> {
    pub amount: Option<u64>,
    pub op: Op,
    pub ch: &'a Clearinghouse,
    pub reserves: &'a Reserves,
    pub token: u64,
    pub user: Option<&'a UserBole>,
    pub time: Time,
    pub address: Address,
}

#[repr(C)]
pub struct Payload { pub pool: Pool, pub user: UserBole, pub token: u64, pub address: Address }

pub type Outcome = Option<(Payload, u64, bool)>;

#[inline(always)]
fn scale(base: u64, f: f64) -> u64 {
    let x = base as f64 * f;
    let x = if x.is_finite() { if (0.0..=u64::MAX as f64).contains(&x) { x } else { x.clamp(0.0, u64::MAX as f64) } } else { 0.0 };
    x as u64
}

#[inline(always)]
fn attempt(user: &UserBole, amount: Option<u64>, op: Op, ch: &Clearinghouse, reserves: &Reserves, token: u64, time: Time, address: Address, factor: Option<f64>) -> Result<Outcome, Error> {
    let mut amount = match amount {
        Some(a) => a,
        None => max_amount(user, token, op, &Opts::default(), &ch.inner, reserves)?,
    };
    if let Some(f) = factor {
        if !(0.0..=1.01).contains(&f) {
            return Err(Error::E2);
        }
        amount = scale(amount, f);
    }
    let pool = reserves.map.get(&token).ok_or(Error::E9)?;
    let before = pool.cash + pool.lent;
    if amount == 0 {
        return Ok(None);
    }
    let previous = unsafe { equity(reserves.map.get(&token).ok_or(Error::E9)?, Location::caller()) }?;
    let mut after_user = user.clone();
    let legs = after_user.map.entry(token).or_default();
    let borrow = matches!(op, Op::Borrow | Op::Repay(_));
    let side = !borrow as u64;
    let reduce = matches!(op, Op::Repay(_) | Op::Withdraw);
    let held = legs.0[side as usize].shares;
    let flags = Flags { head: [0; 10], skip_user_cap: false, tail: [0; 5] };
    let mut moved = Units(amount);
    let pool = change(pool.clone(), borrow, reduce, &flags, &mut moved, &mut legs.0[side as usize].shares)?;
    let amount = moved.0;
    if amount == 0 {
        return Ok(None);
    }
    let leg = &mut legs.0[side as usize];
    if reduce {
        if held.0 == 0 {
            return Err(Error::E16);
        }
        if leg.shares > held {
            return Err(Error::E1);
        }
        let q = leg.amount.0 as u128 * leg.shares.0 as u128 / held.0 as u128;
        leg.amount = Units(u64::try_from(q).map_err(|_| Error::E3)?);
    } else {
        leg.amount.add_reported(Units(amount));
    }
    unsafe { check_delta(&after_user, user, previous, token, borrow, reduce, &pool) }?;
    let mut payload = Payload { pool, user: after_user, token: token, address: address };
    unsafe { accrue(&mut payload.pool, &time, reserves.rate) };
    let after = payload.pool.cash + payload.pool.lent;
    let delta = if after >= before { after.0 - before.0 } else { before.0 - after.0 };
    if delta != amount {
        return Err(Error::E16);
    }
    if after >= before {
        if let Op::Supply(asked) | Op::Repay(asked) = op {
            if asked < amount {
                return Err(Error::E5);
            }
        }
    }
    Ok(Some((payload, amount, after >= before)))
}

#[inline(never)]
pub fn simulate(state: &State, req: Req) -> Result<Outcome, Error> {
    let Req { amount, op, ch, reserves, token, user, address, .. } = req;
    let user = match user {
        Some(u) => u,
        None => unsafe { user_bole(state, address) },
    };
    let mut last = None;
    for factor in [None, Some(0.99), Some(0.9)] {
        last = Some(attempt(user, amount, op, ch, reserves, token, req.time, address, factor));
        if let Some(Ok(_)) = last {
            break;
        }
        if amount.is_some() {
            break;
        }
    }
    let out = last.unwrap_or(Err(Error::E5))?;
    if let Some((_, _, true)) = &out {
        if !unsafe { hold_ok(ch, address, token) } {
            return Err(Error::E5);
        }
    }
    Ok(out)
}


#[inline(never)]
pub fn company_get(r: &Reserves, a: u64, b: u64) -> u64 {
    let x = r.map.get(&a).map(|p| p.cash.0).unwrap_or(1);
    let y = r.map.get(&b).map(|p| p.lent.0).unwrap_or(2);
    x ^ y
}
#[inline(never)]
pub fn company_get2(r: &L1Map<u64, Pool>, a: u64) -> Option<u64> {
    r.get(&a).map(|p| p.other[1])
}
#[inline(never)]
pub fn company_collect(m: BTreeMap<u64, Legs>) -> Vec<(u64, Legs)> {
    m.into_iter().collect()
}
#[inline(never)]
pub fn company_user_get(u: &UserBole, k: u64) -> Option<u64> {
    u.map.get(&k).map(|l| l.0[0].amount.0)
}
#[inline(never)] pub fn d1(m: &mut BTreeMap<u64, Pool>, k: u64, v: Pool) -> bool { m.remove(&(k + 1)); m.insert(k, v).is_some() }
#[inline(never)] pub fn d2(m: &mut BTreeMap<u64, Legs>, k: u64, v: Legs) -> bool { m.remove(&(k + 1)); m.insert(k, v).is_some() }
#[inline(never)] pub fn d4(v: Vec<(u64, Legs)>) -> BTreeMap<u64, Legs> { v.into_iter().collect() }
#[inline(never)] pub fn d5(v: Vec<(u64, Pool)>) -> BTreeMap<u64, Pool> { v.into_iter().collect() }
#[no_mangle] pub extern "C" fn probe_company2() { black_box((d1 as fn(&mut BTreeMap<u64, Pool>, u64, Pool) -> bool, d2 as fn(&mut BTreeMap<u64, Legs>, u64, Legs) -> bool, d4 as fn(Vec<(u64, Legs)>) -> BTreeMap<u64, Legs>, d5 as fn(Vec<(u64, Pool)>) -> BTreeMap<u64, Pool>)); }
