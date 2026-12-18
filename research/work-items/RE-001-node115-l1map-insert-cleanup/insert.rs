// MIT. Layout witnesses for two node #115 L1Map insertions.
#![allow(dead_code)]
#[path = "../RE-001-node115-foundation-l1map-insert-calls/src/l1_map/mod.rs"]
mod base;
#[cfg(not(any(test, system_alloc)))]
#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
use base::L1Map;
type Address = [u8; 20];
#[repr(C)]
pub struct Item([u64; 2], Details);
pub struct Details(Vec<String>, Option<String>, [u64; 36]);
#[repr(C)]
pub struct Row(L1Map<u64, u64>, [u64; 3]);
#[unsafe(no_mangle)]
pub fn insert(m: &mut L1Map<Address, Vec<Item>>, k: Address, v: Vec<Item>) -> Option<Vec<Item>> {
    m.insert(k, v)
}
#[unsafe(no_mangle)]
pub fn insert_row(m: &mut L1Map<Address, Row>, k: Address, v: Row) -> Option<Row> {
    m.insert(k, v)
}
#[unsafe(no_mangle)]
pub fn item_entry(
    m: &mut L1Map<Address, Vec<Item>>,
    k: Address,
) -> base::entry::Entry<'_, Address, Vec<Item>> {
    m.entry(k)
}
#[unsafe(no_mangle)]
pub fn row_entry(m: &mut L1Map<Address, Row>, k: Address) -> base::entry::Entry<'_, Address, Row> {
    m.entry(k)
}
#[unsafe(no_mangle)]
pub fn vacant_item(e: base::entry::VacantEntry<'_, Address, Vec<Item>>, v: Vec<Item>) {
    std::hint::black_box(e.insert(v));
}
#[unsafe(no_mangle)]
pub fn vacant_row(e: base::entry::VacantEntry<'_, Address, Row>, v: Row) {
    std::hint::black_box(e.insert(v));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    fn row(n: u64) -> Row {
        Row(L1Map::Small(VecDeque::new()), [n; 3])
    }
    #[test]
    fn replace_and_promote() {
        assert_eq!(size_of::<Row>(), 56);
        assert_eq!(size_of::<Option<Row>>(), 56);
        let mut map = L1Map::Small(VecDeque::new());
        for k in (0..64).rev() {
            assert!(insert_row(&mut map, [k; 20], row(k.into())).is_none())
        }
        assert_eq!(insert_row(&mut map, [63; 20], row(77)).unwrap().1, [63; 3]);
        assert!(matches!(map, L1Map::Small(_)));
        assert!(insert_row(&mut map, [64; 20], row(64)).is_none());
        assert!(matches!(map, L1Map::Large(_)));
        assert_eq!(insert_row(&mut map, [63; 20], row(78)).unwrap().1, [77; 3]);
    }
    #[test]
    fn replace_vec_at_tree_threshold() {
        assert_eq!(size_of::<Item>(), 352);
        assert_eq!(std::mem::offset_of!(Item, 1), 16);
        assert_eq!(size_of::<Option<Vec<Item>>>(), 24);
        let mut tree = BTreeMap::new();
        for i in 0..32 {
            tree.insert([i; 20], vec![]);
        }
        let mut map = L1Map::Large(tree);
        let item = Item([8; 2], Details(vec!["row".into()], None, [0; 36]));
        assert!(insert(&mut map, [32; 20], vec![item]).is_none());
        let old = insert(&mut map, [32; 20], vec![]).unwrap();
        assert_eq!(old[0].1.0, ["row"]);
        assert!(matches!(map, L1Map::Large(_)));
    }
    #[test]
    #[should_panic(expected = "Out of bounds access")]
    fn invalid_ring_index() {
        let mut rows = VecDeque::<(Address, Row)>::new();
        let mut slot = base::entry::OccupiedEntry::Small {
            map: &mut rows,
            idx: 0,
        };
        slot.insert(row(1));
    }
}
