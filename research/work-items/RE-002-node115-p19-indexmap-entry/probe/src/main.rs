//! Node #115 0x4ef4860 and 0x4ef46d0: indexmap 2.7.1 IndexMap<K, V, RandomState>::entry for a 20-byte key whose
//! Hash writes the raw bytes, with 64-byte and 232-byte buckets (32-byte and 200-byte values). Same function as the
//! registered 0x4ef4a80 (112-byte buckets, RE-010-node115-address-row-entry), whose probe this one follows.
//! The value types are stand-ins of the right size and alignment; their names and fields are invented. The c_*
//! functions are company users that keep IndexMap::hash and Entry::or_default out of line and IndexMap::entry
//! shared, as in the target (which has 4 and more than 30 direct callers). They are a build device. Each build holds
//! one value type (feature "large" selects the 200-byte one): with both in one crate, ThinLTO inlines IndexMap::entry
//! into the users and keeps only IndexMapCore::entry out of line.
use indexmap::IndexMap;
use std::hash::{Hash, Hasher};
use std::hint::black_box;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);
impl Hash for Address {
    fn hash<H: Hasher>(&self, s: &mut H) {
        s.write(&self.0)
    }
}

#[derive(Default)]
pub struct Small {
    pub a: Vec<u64>,
    pub z: u64,
}

#[derive(Default)]
pub struct Large {
    pub a: Vec<u64>,
    pub b: Vec<u64>,
    pub c: Vec<u64>,
    pub w: [u64; 15],
    pub z: u64,
}

#[derive(Default)]
pub struct Mid {
    pub a: Vec<u64>,
}

/// Users of IndexMap::get_index_of (0x4ef4150, 56-byte buckets): lookups through it keep it out of line.
#[allow(unused_macros)]
macro_rules! lookups {
    ($m:ident, $v:ty) => {
        #[inline(never)]
        pub fn m_has(m: &IndexMap<Address, $v>, k: &Address) -> bool {
            m.contains_key(k)
        }
        #[inline(never)]
        pub fn m_index(m: &IndexMap<Address, $v>, k: &Address) -> Option<usize> {
            m.get_index_of(k)
        }
        #[inline(never)]
        pub fn m_get(m: &IndexMap<Address, $v>, k: &Address) -> usize {
            m.get(k).map_or(0, |v| v.a.len())
        }
        #[inline(never)]
        pub fn m_get_mut(m: &mut IndexMap<Address, $v>, k: &Address) {
            if let Some(v) = m.get_mut(k) {
                v.a.push(1);
            }
        }
        #[inline(never)]
        pub fn m_ins(m: &mut IndexMap<Address, $v>, k: Address) {
            m.insert(k, <$v>::default());
        }
        pub fn $m() {
            let mut m: IndexMap<Address, $v> = IndexMap::new();
            black_box(m_ins as fn(&mut IndexMap<Address, $v>, Address))(&mut m, Address([1; 20]));
            black_box(m_get_mut as fn(&mut IndexMap<Address, $v>, &Address))(&mut m, &Address([1; 20]));
            black_box(black_box(m_has as fn(&IndexMap<Address, $v>, &Address) -> bool)(&m, &Address([2; 20])));
            black_box(black_box(m_index as fn(&IndexMap<Address, $v>, &Address) -> Option<usize>)(&m, &Address([2; 20])));
            black_box(black_box(m_get as fn(&IndexMap<Address, $v>, &Address) -> usize)(&m, &Address([1; 20])));
        }
    };
}

#[cfg(feature = "mid")]
lookups!(mid, Mid);

#[allow(unused_macros)]
macro_rules! company {
    ($m:ident, $v:ty, $row:ident, $other:ident, $ins:ident, $e2:ident, $e3:ident, $e4:ident) => {
        #[inline(never)]
        pub fn $row(m: &mut IndexMap<Address, $v>, k: Address) -> &mut $v {
            m.entry(k).or_default()
        }
        #[inline(never)]
        pub fn $other(m: &mut IndexMap<Address, $v>, k: Address) -> usize {
            m.entry(k).index()
        }
        #[inline(never)]
        pub fn $ins(m: &mut IndexMap<Address, $v>, k: Address) {
            m.insert(k, <$v>::default());
        }
        #[inline(never)]
        pub fn $e2(m: &mut IndexMap<Address, $v>, k: Address) {
            m.entry(k).or_default().z += 1;
        }
        #[inline(never)]
        pub fn $e3(m: &mut IndexMap<Address, $v>, k: Address) -> bool {
            matches!(m.entry(k), indexmap::map::Entry::Occupied(_))
        }
        #[inline(never)]
        pub fn $e4(m: &mut IndexMap<Address, $v>, k: Address) {
            m.entry(k).and_modify(|r| r.z += 1);
        }
        pub fn $m() {
            black_box($e3 as fn(&mut IndexMap<Address, $v>, Address) -> bool);
            black_box($e4 as fn(&mut IndexMap<Address, $v>, Address));
            black_box($ins as fn(&mut IndexMap<Address, $v>, Address));
            black_box($e2 as fn(&mut IndexMap<Address, $v>, Address));
            let mut m: IndexMap<Address, $v> = IndexMap::new();
            let f: fn(&mut IndexMap<Address, $v>, Address) -> &mut $v = black_box($row);
            f(&mut m, Address([1; 20])).z += 1;
            let g: fn(&mut IndexMap<Address, $v>, Address) -> usize = black_box($other);
            black_box(g(&mut m, Address([2; 20])));
            black_box(m.len());
        }
    };
}

#[cfg(not(any(feature = "large", feature = "mid")))]
company!(small, Small, s_row, s_other, s_ins, s_ent2, s_ent3, s_ent4);
#[cfg(feature = "large")]
company!(large, Large, l_row, l_other, l_ins, l_ent2, l_ent3, l_ent4);

fn main() {
    #[cfg(not(any(feature = "large", feature = "mid")))]
    small();
    #[cfg(feature = "mid")]
    mid();
    #[cfg(feature = "large")]
    large();
}
