//! Probe for node 115 0x548ebd0 (BOLE single reserve change with caps). Names are ours.
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
use std::panic::Location;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Error { E0, E1, E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12 }
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum DeltaError { D0, D1, D2, D3, D4, D5, D6, D7, D8, D9, D10, D11, D12, D13, D14, D15, D16 }

unsafe extern "Rust" {
    fn overflow_event(kind: u8, loc: &'static Location<'static>);
    fn equity(pool: &Pool, loc: &'static Location<'static>) -> Result<u64, DeltaError>;
    fn utilization(pool: &Pool) -> Result<u64, DeltaError>;
    fn check_side(after: &UserBole, token: u64, borrow: bool, pool: &Pool, limit: u64) -> Result<(), Error>;
    fn check_delta(after: &UserBole, before: &UserBole, previous: u64, token: u64, borrow: bool, reduce: bool, pool: &Pool) -> Result<(), DeltaError>;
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
    black_box(Found { tag: 0, node: std::ptr::NonNull::new(node as *mut u8).unwrap(), height, idx: 0 })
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
impl Legs {
    #[inline]
    pub fn side(&mut self, borrow: bool) -> &mut Leg { &mut self.0[!borrow as usize] }
}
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
pub struct Pool { pub first: Option<(u8, u64)>, pub cash: Units, pub lent: Units, rest: [u64; 3], sides: [Side; 2], other: [u64; 4], t1: u64, t2: u32 }
impl Pool {
    pub fn side(&mut self, borrow: bool) -> &mut Side { if borrow { &mut self.sides[0] } else { &mut self.sides[1] } }
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Opts { pub limit: u64, pub min_health: u8, pub util_cap: u8, pub skip_user_cap: bool, tail: [u8; 5] }

fn move_cash(cash: &mut Units, add: bool, n: Units) -> Result<(), Error> {
    if add { cash.add_reported(n); Ok(()) } else { cash.sub_checked(n) }
}
fn caps(side: &Side, held: Units, index: u64, skip: bool) -> Result<(), Error> {
    let (cap, user_cap) = (side.cap, side.user_cap);
    let total = mul_div(side.total, index, SCALE, true).map_err(|_| Error::E12)?;
    if total > cap { return Err(Error::E3); }
    if !skip {
        let own = mul_div(held, index, SCALE, true).map_err(|_| Error::E12)?;
        if own > user_cap { return Err(Error::E3); }
    }
    Ok(())
}
#[inline(never)]
pub fn change(mut pool: Pool, borrow: bool, reduce: bool, opts: &Opts, amount: &mut Units, held: &mut Units) -> Result<Pool, Error> {
    let side = pool.side(borrow);
    let index = side.index;
    let mut shares = mul_div(*amount, SCALE, index, borrow != reduce).map_err(|_| Error::E12)?;
    let add = if reduce {
        if shares >= *held {
            shares = *held;
            *amount = mul_div(shares, index, SCALE, borrow).map_err(|_| Error::E12)?;
        }
        held.sub_checked(shares).map_err(|_| Error::E12)?;
        side.total.sub_checked(shares).map_err(|_| Error::E12)?;
        borrow
    } else {
        held.add_reported(shares);
        side.total.add_reported(shares);
        caps(side, *held, index, opts.skip_user_cap)?;
        !borrow
    };
    move_cash(&mut pool.cash, add, *amount).map_err(|_| Error::E2)?;
    Ok(pool)
}

#[repr(C)]
pub struct Reserves { pub map: L1Map<u64, Pool>, pub rate: u64, pub capped: bool }

#[repr(C)]
pub struct Health { pub value: u64, x: u64, pub t1: u64, pub t2: u64, pub t3: u64 }
#[inline(never)]
pub fn health(user: &UserBole, reserves: &Reserves, limit: u64, strict: bool) -> Result<Health, DeltaError> {
    black_box((user, reserves, limit, strict));
    black_box(Ok(Health { value: limit, x: 0, t1: 1, t2: 2, t3: 3 }))
}

#[repr(C)]
pub struct Req<'a> {
    pub token: u64,
    pub amount: u64,
    pub reserves: &'a Reserves,
    pub opts: Opts,
    pub address: Address,
    pub borrow: bool,
    pub reduce: bool,
}

#[repr(C)]
pub struct Payload { pub pool: Pool, pub user: UserBole, pub token: u64, pub address: Address }

const _: () = {
    assert!(std::mem::size_of::<Req>() == 64);
    assert!(std::mem::offset_of!(Req, borrow) == 0x3c);
    assert!(std::mem::size_of::<Result<(Option<Payload>, u64), Error>>() == 0x110);
};

#[inline(never)]
pub fn apply(user: &UserBole, req: &Req) -> Result<(Option<Payload>, u64), Error> {
    let (token, amount, reserves, opts, address, borrow, reduce) = (req.token, req.amount, req.reserves, req.opts, req.address, req.borrow, req.reduce);
    if amount == 0 {
        return Ok((None, 0));
    }
    let pool = reserves.map.get(&token).ok_or(Error::E12)?;
    let previous = unsafe { equity(pool, Location::caller()) }.map_err(|_| Error::E12)?;
    let mut after = user.clone();
    let legs = after.map.entry(token).or_default();
    let leg = legs.side(borrow);
    let held = leg.shares;
    let mut moved = Units(amount);
    let pool = change(pool.clone(), borrow, reduce, &opts, &mut moved, &mut leg.shares)?;
    let amount = moved.0;
    if amount == 0 {
        return Ok((None, 0));
    }
    if reduce {
        if held.0 == 0 || leg.shares > held {
            return Err(Error::E12);
        }
        let q = leg.shares.0 as u128 * leg.amount.0 as u128 / held.0 as u128;
        leg.amount = Units(u64::try_from(q).map_err(|_| Error::E12)?);
    } else {
        leg.amount.add_reported(Units(amount));
    }
    if borrow != reduce && reserves.capped {
        let cap = match opts.util_cap {
            0 => Some(95_000_000_000_000),
            2 => Some(90_000_000_000_000),
            _ => None,
        };
        if let Some(cap) = cap {
            let u = unsafe { utilization(&pool) }.map_err(|_| Error::E12)?;
            if u > cap {
                return Err(Error::E4);
            }
        }
    }
    let check = if borrow { !reduce } else { reduce && pool.first.is_some() };
    if check {
        let h = health(&after, reserves, opts.limit, false).map_err(|_| Error::E12)?;
        let class = if h.value > h.t3 { 0 } else if h.value > h.t2 { 1 } else if h.value > h.t1 { 2 } else { 3 };
        if class < opts.min_health {
            return Err(Error::E1);
        }
    }
    unsafe { check_side(&after, token, borrow, &pool, opts.limit) }?;
    unsafe { check_delta(&after, user, previous, token, borrow, reduce, &pool) }.map_err(|_| Error::E12)?;
    Ok((Some(Payload { pool, user: after, token, address }), amount))
}

#[inline(never)]
pub fn company_get(r: &Reserves, a: u64, b: u64) -> u64 {
    let x = r.map.get(&a).map(|p| p.cash.0).unwrap_or(1);
    let y = r.map.get(&b).map(|p| p.lent.0).unwrap_or(2);
    x ^ y
}
#[inline(never)]
pub fn company_collect(m: BTreeMap<u64, Legs>) -> Vec<(u64, Legs)> {
    m.into_iter().collect()
}
#[inline(never)]
pub fn company_user_get(u: &UserBole, k: u64) -> Option<u64> {
    u.map.get(&k).map(|l| l.0[0].amount.0)
}
#[inline(never)] pub fn d2(m: &mut BTreeMap<u64, Legs>, k: u64, v: Legs) -> bool { m.remove(&(k + 1)); m.insert(k, v).is_some() }
#[inline(never)] pub fn d4(v: Vec<(u64, Legs)>) -> BTreeMap<u64, Legs> { v.into_iter().collect() }

#[no_mangle]
pub extern "C" fn probe_change() {
    black_box(change as fn(Pool, bool, bool, &Opts, &mut Units, &mut Units) -> Result<Pool, Error>);
}
