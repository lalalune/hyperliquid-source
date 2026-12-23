//! RE-006 #3915. Node #115. Order-book client id registration.
use indexmap::IndexMap;
use std::hash::RandomState;

fixed_hash::construct_fixed_hash! { pub struct H128(16); }
fixed_hash::construct_fixed_hash! { pub struct H160(20); }

pub type User = H160;
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Oid(pub u64);
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Cloid(pub H128);

pub type SeqMap<K, V, S = RandomState> = IndexMap<K, V, S>;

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
    #[export_name = "register_client"]
    pub fn insert(&mut self, user: User, oid: Oid, cloid: &Cloid) {
        let t = self.user_trackers.entry(user).or_default();
        if let Some(old) = t.oid_to_cloid.insert(oid, *cloid) {
            if old == *cloid {
                return;
            }
            t.cloid_to_oid.swap_remove(&old);
        }

        if let Some(old) = bind(&mut t.cloid_to_oid, *cloid, oid) {
            t.oid_to_cloid.swap_remove(&old);
        }
    }
}

// The normal implementation uses the unmodified published crate.
#[cfg(not(target_boundary))]
#[inline(always)]
fn bind(map: &mut IndexMap<Cloid, Oid>, cloid: Cloid, oid: Oid) -> Option<Oid> {
    map.insert(cloid, oid)
}

// ABI comparison only. Keep the absent payload uninitialized. The only
// observed caller read of the old id follows a 32-bit tag == 1 check.
#[cfg(target_boundary)]
#[repr(C)]
struct Inserted {
    index: usize,
    present: u32,
    value: std::mem::MaybeUninit<Oid>,
}
#[cfg(target_boundary)]
extern "Rust" {
    fn cloid_insert(map: &mut IndexMap<Cloid, Oid>, hash: u64, key: Cloid, oid: Oid) -> Inserted;
}
#[cfg(target_boundary)]
#[inline(always)]
fn bind(map: &mut IndexMap<Cloid, Oid>, cloid: Cloid, oid: Oid) -> Option<Oid> {
    let hash = map.hash(&cloid).0 as u64;
    // SAFETY: check.py resolves only in offline memory to the prehashed
    // insert helper 0x3ecb840. The hash uses this same map and key.
    let prev = unsafe { cloid_insert(map, hash, cloid, oid) };
    // SAFETY: only tag 1 carries the initialized 64-bit old id.
    if prev.present == 1 {
        Some(unsafe { prev.value.assume_init() })
    } else {
        None
    }
}

#[no_mangle]
pub fn lookup(map: &CloidTracker, u: &User, c: &Cloid) -> Option<Oid> {
    map.user_trackers.get(u)?.cloid_to_oid.get(c).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(id: u128) -> Cloid {
        Cloid(H128(id.to_be_bytes()))
    }

    #[test]
    fn replacing_both_directions_and_retaining_order() {
        let owner = User::zero();
        let mut map = CloidTracker::default();
        for (oid, c) in [(1, 11), (2, 22), (3, 33), (4, 44), (1, 11), (1, 33)] {
            map.insert(owner, Oid(oid), &client(c));
        }
        let t = &map.user_trackers[&owner];
        assert_eq!(lookup(&map, &owner, &client(11)), None);
        assert_eq!(lookup(&map, &owner, &client(33)), Some(Oid(1)));
        assert_eq!(
            t.oid_to_cloid.keys().map(|o| o.0).collect::<Vec<_>>(),
            [1, 2, 4]
        );
        assert_eq!(
            t.cloid_to_oid.values().map(|o| o.0).collect::<Vec<_>>(),
            [4, 2, 1]
        );
    }

    #[test]
    fn stale_reverse_early_return_and_collision() {
        let u = User::repeat_byte(0xab);
        let mut map = CloidTracker::default();
        map.insert(u, Oid(1), &client(11));
        map.user_trackers.get_mut(&u).unwrap().cloid_to_oid.clear();
        map.insert(u, Oid(1), &client(11));
        assert_eq!(lookup(&map, &u, &client(11)), None);
        map.user_trackers
            .get_mut(&u)
            .unwrap()
            .cloid_to_oid
            .insert(client(12), Oid(1));
        map.insert(u, Oid(1), &client(12));
        assert!(map.user_trackers[&u].oid_to_cloid.is_empty());
        assert_eq!(lookup(&map, &u, &client(12)), Some(Oid(1)));
    }

    #[test]
    fn growth_identity_and_saturation() {
        let mut map = CloidTracker::default();
        for u in [User::zero(), User::repeat_byte(255)] {
            for n in 0..256u64 {
                map.insert(u, Oid(n), &client(n as u128));
            }
        }
        for i in 0..128u64 {
            map.insert(User::zero(), Oid(i), &client((255 - i) as u128));
        }
        map.insert(User::zero(), Oid(u64::MAX), &client(u128::MAX));
        assert_eq!(
            lookup(&map, &User::zero(), &client(u128::MAX)),
            Some(Oid(u64::MAX))
        );
        assert_eq!(map.user_trackers[&User::zero()].oid_to_cloid.len(), 129);
        assert_eq!(
            map.user_trackers[&User::repeat_byte(255)]
                .cloid_to_oid
                .len(),
            256
        );
        for tracker in map.user_trackers.values() {
            for (id, c) in &tracker.oid_to_cloid {
                assert_eq!(tracker.cloid_to_oid.get(c), Some(id));
            }
            assert_eq!(tracker.oid_to_cloid.len(), tracker.cloid_to_oid.len());
        }
    }

    // The binary-backed verifier supplies an operation file. Emit the order
    // in each dense vector separately so shift_remove cannot pass unnoticed.
    #[test]
    #[ignore = "requires the #115 trace generated by check.py"]
    fn against_interpreted_target() {
        let input = std::fs::read_to_string(std::env::var_os("TRACKER_TRACE").unwrap()).unwrap();
        let mut map = CloidTracker::default();
        let mut seen = 0;
        for line in input.lines() {
            let mut fields = line.split_whitespace();
            let user = User::from_slice(&std::array::from_fn::<u8, 20, _>(|_| {
                u8::from_str_radix(fields.next().unwrap(), 16).unwrap()
            }));
            let oid = fields.next().unwrap().parse().unwrap();
            let c = fields.next().unwrap().parse().unwrap();
            map.insert(user, Oid(oid), &client(c));
            let tracker = &map.user_trackers[&user];
            let mut row = String::new();
            use std::fmt::Write;
            for (oid, c) in &tracker.oid_to_cloid {
                write!(&mut row, "{}-{},", oid.0, u128::from_be_bytes(c.0 .0)).unwrap();
            }
            row.push('|');
            for (c, oid) in &tracker.cloid_to_oid {
                write!(&mut row, "{}-{},", oid.0, u128::from_be_bytes(c.0 .0)).unwrap();
            }
            assert_eq!(row, fields.next().unwrap());
            assert!(fields.next().is_none());
            seen += 1;
        }
        assert_eq!(seen, 204);
    }
}
