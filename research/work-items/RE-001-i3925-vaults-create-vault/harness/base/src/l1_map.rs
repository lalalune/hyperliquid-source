use std::collections::{BTreeMap, VecDeque};

/// Length gate. In this module because the 0x158 exit's leftover payload words (+8, +0x10, +0x18) only
/// appear when it is inlined at the ThinLTO stage, i.e. when it lives in another codegen unit.
pub fn check_len<T: AsRef<[u8]>, E, F: FnOnce() -> E>(
    value: T,
    max: usize,
    err: F,
) -> Result<T, E> {
    if value.as_ref().len() > max {
        return Err(err());
    }
    Ok(value)
}

/// Hybrid sorted map: ring when small, B-tree when large.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(d) => d
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| d.get(i).map(|(_, v)| v)),
            Self::Large(m) => m.get(key),
        }
    }
}
