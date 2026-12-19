//! Node #115 0x4e37220: a non-inlined helper, map.entry(key).or_default(), on an IndexMap with 20-byte keys and
//! 80-byte values (indexmap 2.7.1, hashbrown 0.15.2, std RandomState), and the IndexMap::entry it calls (0x4ef4a80).
//! Names and value field types are inferred stand-ins; only the key hash (20 raw bytes, no length prefix) and the
//! 112-byte bucket size are fixed by the target. The c_* functions are company users: they keep IndexMap::hash and
//! Entry::or_default out of line and IndexMap::entry shared, as in the target. They are a build device.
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
pub struct Row {
    pub a: Vec<u64>,
    pub x: u64,
    pub b: Vec<u64>,
    pub y: u64,
    pub z: u64,
    pub w: u64,
}

#[inline(never)]
pub fn row(m: &mut IndexMap<Address, Row>, k: Address) -> &mut Row {
    m.entry(k).or_default()
}

#[inline(never)]
pub fn other(m: &mut IndexMap<Address, Row>, k: Address) -> usize {
    m.entry(k).index()
}

#[inline(never)]
pub fn c_ins(m: &mut IndexMap<Address, Row>, k: Address) { m.insert(k, Row::default()); }
#[inline(never)]
pub fn c_ent2(m: &mut IndexMap<Address, Row>, k: Address) { m.entry(k).or_default().y += 1; }

#[inline(never)]
pub fn c_ent3(m: &mut IndexMap<Address, Row>, k: Address) -> bool {
    matches!(m.entry(k), indexmap::map::Entry::Occupied(_))
}
#[inline(never)]
pub fn c_ent4(m: &mut IndexMap<Address, Row>, k: Address) { m.entry(k).and_modify(|r| r.z += 1); }

fn main() {
    black_box(c_ent3 as fn(&mut IndexMap<Address, Row>, Address) -> bool);
    black_box(c_ent4 as fn(&mut IndexMap<Address, Row>, Address));
    black_box(c_ins as fn(&mut IndexMap<Address, Row>, Address));
    black_box(c_ent2 as fn(&mut IndexMap<Address, Row>, Address));
    let mut m: IndexMap<Address, Row> = IndexMap::new();
    let f: fn(&mut IndexMap<Address, Row>, Address) -> &mut Row = black_box(row);
    f(&mut m, Address([1; 20])).x += 1;
    let g: fn(&mut IndexMap<Address, Row>, Address) -> usize = black_box(other);
    black_box(g(&mut m, Address([2; 20])));
    black_box(m.len());
}
