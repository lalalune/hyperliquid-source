//! Lookup in an insertion-ordered hash map, after `IndexMap::get_index_of`: a map of one entry compares directly.
use base::Address;
use std::hint::black_box;

#[repr(C)]
pub struct Table {
    control: *const u8,
    mask: usize,
    growth: usize,
    items: usize,
}
#[repr(C)]
pub struct Bucket<V> {
    pub value: V,
    pub key: Address,
    pub hash: u64,
}
#[repr(C)]
pub struct Core<V> {
    pub entries: Vec<Bucket<V>>,
    pub table: Table,
}
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Keys {
    pub k0: u64,
    pub k1: u64,
}
#[repr(C)]
pub struct Map<V> {
    pub core: Core<V>,
    pub keys: Keys,
}
struct Equivalent<'a, V> {
    key: &'a Address,
    entries: &'a [Bucket<V>],
}

/// Boundary for 0x3ee6740 and 0x3ee69c0. The node probes the table and returns a pointer to the
/// index stored there; this scans the entries and points into a list of indices.
#[inline(never)]
fn find<'t, V>(table: &'t Table, hash: u64, eq: Equivalent<V>) -> Option<&'t usize> {
    static INDICES: [usize; 8] = [0, 1, 2, 3, 4, 5, 6, 7];
    black_box((table, &eq));
    eq.entries.iter().position(|b| b.hash == hash && b.key == *eq.key).map(|i| &INDICES[i])
}

impl<V> Map<V> {
    #[inline]
    pub fn contains(&self, key: Address) -> bool {
        self.get_index_of(&key).is_some()
    }
    /// Not `#[inline]`: compiled in the unit of the generic code and inlined at link time.
    pub fn get_index_of(&self, key: &Address) -> Option<usize> {
        match self.core.entries.len() {
            0 => None,
            1 => (*key == self.core.entries[0].key).then_some(0),
            _ => {
                let hash = crate::hash(self.keys, key);
                self.core.get_index_of(hash, key)
            }
        }
    }
}
impl<V> Core<V> {
    #[inline]
    fn get_index_of(&self, hash: u64, key: &Address) -> Option<usize> {
        let eq = Equivalent { key, entries: &self.entries };
        find(&self.table, hash, eq).copied()
    }
}
#[cfg(test)]
impl<V> Map<V> {
    pub fn build(rows: Vec<(Address, V)>) -> Self {
        let keys = Keys { k0: 1, k1: 2 };
        let entries = rows.into_iter().map(|(key, value)| Bucket { hash: crate::hash(keys, &key), key, value }).collect();
        Map { core: Core { entries, table: Table { control: std::ptr::null(), mask: 0, growth: 0, items: 0 } }, keys }
    }
}
