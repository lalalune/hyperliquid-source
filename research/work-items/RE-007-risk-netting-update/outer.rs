#[derive(Copy, Clone, Eq, PartialEq)]
#[repr(transparent)]
pub struct Address([u8; 20]);

impl std::hash::Hash for Address {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

#[inline(never)]
pub fn outer_entry(users: &mut IndexMap<Address, Agg>, key: Address) -> usize {
    users.entry(key).index()
}

#[inline(never)]
pub fn outer_raw(users: &IndexMap<Address, Agg>, hash: u64, key: &Address) -> Option<u64> {
    users
        .raw_entry_v1()
        .from_key_hashed_nocheck(hash, key)
        .map(|e| e.1.total.0)
}

#[cfg(test)]
mod address_tests {
    use super::*;
    use std::hash::{DefaultHasher, Hash, Hasher};

    #[test]
    fn direct_address_write_and_last_word() {
        let a = Address([0x2a; 20]);
        let mut b = a;
        b.0[19] ^= 1;
        let mut expected = DefaultHasher::new();
        expected.write(&a.0);
        let mut actual = DefaultHasher::new();
        a.hash(&mut actual);
        assert_eq!(expected.finish(), actual.finish());
        let mut array = DefaultHasher::new();
        a.0.hash(&mut array);
        assert_ne!(array.finish(), actual.finish());

        let mut users = IndexMap::new();
        for (key, total) in [(a, 1), (b, 2)] {
            users.insert(
                key,
                Agg {
                    positions: IndexMap::new(),
                    total: Ntl(total),
                },
            );
            assert_eq!(users.get_mut(&key).unwrap().total.0, total);
        }
        assert_eq!(users.get_mut(&a).unwrap().total.0, 1);
        assert_eq!(users.get_mut(&b).unwrap().total.0, 2);
    }
}
