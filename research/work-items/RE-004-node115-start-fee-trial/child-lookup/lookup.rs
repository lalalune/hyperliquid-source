#![forbid(unsafe_code)]
use indexmap::IndexMap;
use std::hash::{Hash, Hasher};

#[derive(Eq, PartialEq)]
pub struct Account([u8; 20]);

impl Hash for Account {
    #[inline]
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}

pub type Children = Vec<[u64; 8]>;

#[inline(never)]
pub fn children<'a>(map: &'a IndexMap<Account, Children>, key: &Account) -> Option<&'a Children> {
    map.get(key)
}

#[inline(never)]
fn main() {
    std::hint::black_box(children as *const ());
    type M = IndexMap<Account, Children>;
    std::hint::black_box(M::insert as *const ());
    std::hint::black_box(M::swap_remove::<Account> as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_paths() {
        let mut map = IndexMap::new();
        let key = || Account([7; 20]);
        assert!(children(&map, &key()).is_none());
        map.insert(key(), vec![]);
        assert_eq!(children(&map, &key()), Some(&vec![]));
        for i in 0..20 {
            let mut other = key();
            other.0[i] ^= 1;
            assert!(children(&map, &other).is_none());
        }
        for i in 0..64 {
            let mut other = key();
            other.0[19] = i + 8;
            map.insert(other, vec![[u64::from(i); 8]]);
        }
        assert!(children(&map, &Account([0; 20])).is_none());
        assert_eq!(children(&map, &key()), Some(&vec![]));
        let mut last = key();
        last.0[19] = 71;
        assert_eq!(children(&map, &last), Some(&vec![[63; 8]]));
    }
}
