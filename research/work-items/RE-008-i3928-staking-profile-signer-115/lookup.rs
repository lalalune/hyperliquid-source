use std::collections::{BTreeMap, VecDeque};
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl L1Map<Address, Profile> {
    #[inline]
    pub fn get(&self, key: &Address) -> Option<&Profile> {
        match self {
            Self::Small(rows) => match rows.binary_search_by(|(k, _)| k.cmp(key)) {
                Ok(i) => rows.get(i).map(|(_, v)| v),
                Err(_) => None,
            },
            Self::Large(tree) => tree.get(key),
        }
    }
}
type Address = [u8; 20];
#[repr(C, align(8))]
pub struct Profile {
    prefix: [u8; 60],
    signer: Address,
    suffix: [u8; 8],
}
#[repr(C)]
pub struct State {
    prefix: [u8; 208],
    profiles: L1Map<Address, Profile>,
}
// Only NoProfile is constructed. Wide and Last model the size and niche.
#[repr(u16)]
pub enum Error {
    Wide([u128; 6]),
    NoProfile = 0x95,
    Last = 0x1a1,
}
#[unsafe(no_mangle)]
pub fn signer_of(state: &State, key: &Address) -> Result<Address, Error> {
    Ok(state.find(key)?.signer)
}
// Model the out-of-line cleanup boundary on a successful lookup.
impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(self);
    }
}
impl State {
    pub fn find(&self, key: &Address) -> Result<&Profile, Error> {
        self.profiles.get(key).ok_or(Error::NoProfile)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    fn key(i: u8) -> Address {
        let mut k = [0x37; 20];
        k[19] = i;
        k
    }
    fn row(i: u8) -> (Address, Profile) {
        let mut signer = [i; 20];
        signer[19] = !i;
        (
            key(i),
            Profile {
                prefix: [0x11; 60],
                signer,
                suffix: [0x22; 8],
            },
        )
    }
    fn check(profiles: L1Map<Address, Profile>, hits: &[u8]) {
        let state = State {
            prefix: [0; 208],
            profiles,
        };
        for i in 0..=u8::MAX {
            let result = signer_of(&state, &key(i));
            if hits.contains(&i) {
                assert!(matches!(result, Ok(address) if address==row(i).1.signer));
            } else {
                assert!(matches!(result, Err(Error::NoProfile)));
            }
        }
    }
    #[test]
    fn ring_and_layout() {
        assert_eq!(offset_of!(State, profiles), 0xd0);
        assert_eq!(offset_of!(Profile, signer), 0x3c);
        assert_eq!(size_of::<Profile>(), 88);
        assert_eq!(size_of::<(Address, Profile)>(), 112);
        assert_eq!(size_of::<Result<Address, Error>>(), 112);
        assert_eq!(align_of::<Result<Address, Error>>(), 16);
        check(L1Map::Small(VecDeque::new()), &[]);
        let mut ring = VecDeque::with_capacity(3);
        ring.extend([row(0), row(1), row(3)]);
        ring.pop_front();
        ring.push_back(row(255));
        assert_eq!(ring.as_slices().1.len(), 1);
        check(L1Map::Small(ring), &[1, 3, 255]);
    }
    #[test]
    fn deep_tree() {
        check(L1Map::Large(BTreeMap::new()), &[]);
        let keys: Vec<_> = (0..=255).step_by(2).collect();
        check(L1Map::Large(keys.iter().copied().map(row).collect()), &keys);
    }
}
