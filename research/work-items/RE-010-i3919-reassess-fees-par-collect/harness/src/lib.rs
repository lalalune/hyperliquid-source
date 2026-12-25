//! rayon 1.10.0 `collect_extended` instantiated for the row types of the #115 collectors. This copy of the
//! RE-009-i3910-storage-dec24-par-collect harness changes only the inner element of `Pairs` to 152 bytes,
//! for the ReassessFees collector 0x231f240. Names are chosen here; sizes, offsets and drop shapes come from
//! the #115 code (see README.md). MIT.
extern crate jem_shim;
use indexmap::IndexMap;
use rayon::prelude::*;
use std::collections::BTreeSet;
use std::hint::black_box as b;
#[global_allocator]
static G: jem_shim::JemShim = jem_shim::JemShim;

pub type User = [u8; 20];
/// Map value of the 96-byte bucket (value at 0, hash at 0x40, key at 0x48).
pub struct Entry(pub [u64; 8]);
/// 88 bytes: a vector of 32-byte words, or a set at 8 selected by the capacity niche.
pub enum Item { Keys(Vec<[u8; 32]>, [u64; 8]), Set(BTreeSet<[u8; 32]>) }
/// 80 bytes: two empty states in the capacity niche of `data` at 0x18, items at 0x30.
pub enum Row { Skip, Empty, Full { head: [u64; 3], data: Vec<u8>, items: Vec<Item>, tail: u64 } }
/// 48 bytes: a 20-byte key and a vector of 152-byte records (the inner element stride 0x98 of 0x231f240 and its drop 0x22feab0).
pub type Pairs = (User, Vec<[u64; 19]>);
const _: () = assert!(size_of::<Row>() == 80 && size_of::<Item>() == 88 && size_of::<Pairs>() == 48);

pub struct State {
    pub rows: IndexMap<User, Entry>,
    pub row: fn(&State, &User, &Entry) -> Option<Row>,
    pub pairs: fn(&State, &User, &Entry) -> Option<Pairs>,
}

#[inline(never)]
#[unsafe(no_mangle)]
pub fn collect_rows(st: &State) -> Vec<Row> { st.rows.par_iter().filter_map(|(k, v)| (st.row)(st, k, v)).collect() }
#[inline(never)]
#[unsafe(no_mangle)]
pub fn collect_pairs(st: &State) -> Vec<Pairs> { st.rows.par_iter().filter_map(|(k, v)| (st.pairs)(st, k, v)).collect() }

// Build devices, not recovered code. The node's crate has many linked lists of row vectors; here other
// list and collect users make LinkedList::pop_front fall into another codegen unit than the append loop,
// so that it is imported by ThinLTO after the first scalar replacement (see README.md).
#[cfg(not(neg_nolists))]
pub mod lists {
    use super::b;
    use std::collections::LinkedList;
    macro_rules! lists { ($($f:ident $n:literal)*) => { $(
        #[inline(never)]
        #[unsafe(no_mangle)]
        pub fn $f() {
            let mut l: LinkedList<Vec<[u64; $n]>> = b(LinkedList::new());
            let mut m = l.split_off(b(1));
            m.push_back(b(Vec::new()));
            m.push_front(b(Vec::new()));
            b(m.pop_front());
            b(l.pop_back());
            b(l.pop_front());
            l.append(&mut m);
            b(l.contains(&b(Vec::new())));
            l.clear();
        }
    )* } }
    lists! { f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12 f10 13 f11 14 f12 15 f13 16 f14 17 f15 18
             f16 19 f17 20 f18 21 f19 22 f20 23 f21 24 f22 25 f23 26 }
}
pub mod collects {
    use super::b;
    use rayon::prelude::*;
    macro_rules! collects { ($($f:ident $n:literal)*) => { $(
        #[inline(never)]
        #[unsafe(no_mangle)]
        pub fn $f() {
            let f: fn(&u64) -> Option<[u32; $n]> = b(None).unwrap();
            let v: Vec<u64> = b(Vec::new());
            let r: Vec<[u32; $n]> = v.par_iter().filter_map(f).collect();
            b(r);
        }
    )* } }
    collects! { e0 3 e1 4 }
}
