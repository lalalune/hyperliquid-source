//! Stand-in model of the node #115 client order id tracker (orderbook) for a rustc 1.95.0 comparison.
use indexmap::IndexMap;
use std::hash::RandomState;

fixed_hash::construct_fixed_hash! { pub struct H128(16); }
fixed_hash::construct_fixed_hash! { pub struct H160(20); }
fixed_hash::construct_fixed_hash! { pub struct H256(32); }

pub type User = H160;
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Oid(pub u64);
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Cloid(pub H128);

pub struct SeqMap<K, V, S = RandomState>(pub IndexMap<K, V, S>);
impl<K, V, S: Default> Default for SeqMap<K, V, S> {
    fn default() -> Self { SeqMap(IndexMap::with_hasher(S::default())) }
}
pub type FastSeqMap<K, V> = SeqMap<K, V, rustc_hash::FxBuildHasher>;

#[derive(Default)]
pub struct UserCloidTracker {
    pub oid_to_cloid: FastSeqMap<Oid, Cloid>,
    pub cloid_to_oid: SeqMap<Cloid, Oid>,
}

#[derive(Default)]
pub struct CloidTracker {
    pub user_trackers: SeqMap<User, UserCloidTracker>,
}

impl CloidTracker {
    #[inline(never)]
    pub fn insert(&mut self, user: User, oid: Oid, cloid: &Cloid) {
        let t = self.user_trackers.0.entry(user).or_default();
        if let Some(old) = t.oid_to_cloid.0.insert(oid, *cloid) {
            if old == *cloid {
                return;
            }
            t.cloid_to_oid.0.swap_remove(&old);
        }
        if let Some(old) = t.cloid_to_oid.0.insert(*cloid, oid) {
            t.oid_to_cloid.0.swap_remove(&old);
        }
    }

    #[inline(never)]
    pub fn remove(&mut self, user: &User, oid: Oid) {
        if let Some(t) = self.user_trackers.0.get_mut(user) {
            if let Some(cloid) = t.oid_to_cloid.0.swap_remove(&oid) {
                t.cloid_to_oid.0.swap_remove(&cloid);
            }
        }
    }

    #[inline(never)]
    pub fn oid(&self, user: &User, cloid: &Cloid, f: u64) -> Option<Oid> {
        if f == 3 {
            std::hint::cold_path();
            return self.user_trackers.0.get(user)?.cloid_to_oid.0.get(cloid).copied();
        }
        None
    }

    #[inline(never)]
    pub fn oid2(&self, user: &User, cloid: &Cloid, f: u64) -> u64 {
        if f == 5 {
            std::hint::cold_path();
            return self.user_trackers.0.get(user).and_then(|t| t.cloid_to_oid.0.get(cloid)).map_or(9, |o| o.0 * 3);
        }
        f * 7
    }

    #[inline(never)]
    pub fn clear_user(&mut self, user: &User) {
        if let Some(t) = self.user_trackers.0.get_mut(user) {
            t.oid_to_cloid.0.clear();
            t.cloid_to_oid.0.clear();
        }
    }

    #[inline(never)]
    pub fn has(&self, user: &User, cloid: &Cloid) -> bool {
        self.user_trackers.0.get(user).is_some_and(|t| t.cloid_to_oid.0.get(cloid).is_some())
    }
}

#[inline(never)]
pub fn o2(m: &IndexMap<H256, u64>, k: &H256) -> u64 { m.get(k).copied().unwrap_or(1) }
#[inline(never)]
pub fn o3(m: &IndexMap<String, u64>, k: &str) -> u64 { m.get(k).copied().unwrap_or(1) }
#[inline(never)]
pub fn o4(m: &IndexMap<Vec<u8>, u64>, k: &[u8]) -> u64 { m.get(k).copied().unwrap_or(1) }

pub enum Store<T, K> {
    Deque(std::collections::VecDeque<T>),
    Tree(std::collections::BTreeMap<K, ()>),
}

pub struct SpotUser {
    pub a: Store<[u64; 4], u64>,
    pub b: Store<[u64; 3], u32>,
    pub x: u64,
    pub y: u64,
}

#[inline(never)]
pub fn spot_remove(m: &mut SeqMap<User, SpotUser>, u: &User) -> Option<SpotUser> {
    m.0.swap_remove(u)
}

fn main() {
    let n = std::env::args().count() as u64;
    let mut sm: SeqMap<User, SpotUser> = SeqMap::default();
    sm.0.insert(User::repeat_byte(n as u8), SpotUser { a: Store::Deque(Default::default()), b: Store::Tree(Default::default()), x: n, y: 0 });
    println!("{}", spot_remove(&mut sm, &User::zero()).map_or(0, |v| v.x + v.y));
    let mut t = CloidTracker::default();
    let u = User::repeat_byte(n as u8);
    let c = Cloid(H128::repeat_byte(n as u8 + 1));
    t.insert(u, Oid(n), &c);
    t.insert(u, Oid(n + 1), &c);
    t.remove(&u, Oid(n));
    t.clear_user(&User::repeat_byte(n as u8 + 7));
    println!("{:?} {} {}", t.oid(&u, &c, n), t.oid2(&u, &c, n + 2), t.has(&u, &c));
    println!("{} {} {}", o2(&Default::default(), &H256::zero()), o3(&Default::default(), "a"), o4(&Default::default(), b"a"));
}
