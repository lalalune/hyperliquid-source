//! RE-006 #3915, node 115. A projection through the end of the slab vector.
//! Unobserved parts of a book and slot are deliberately opaque.
use indexmap::IndexMap;
use std::hash::{BuildHasherDefault, Hasher};

#[derive(Default)]
struct IdHash(u64);
impl Hasher for IdHash {
    fn write(&mut self, data: &[u8]) {
        self.write_u64(u64::from_ne_bytes(data.try_into().unwrap()));
    }
    fn write_u64(&mut self, key: u64) {
        self.0 = key.wrapping_mul(0xf1357aea2e62a9c5);
    }
    fn finish(&self) -> u64 {
        self.0.rotate_left(20)
    }
}

#[repr(C)]
pub struct Slot {
    state: u32,
    links_and_core: [u8; 0xdc],
    resting_size: u64,
    original_size: u64,
    oid: u64,
    owner_and_flags: [u8; 24],
}

#[repr(C)]
pub struct Book {
    by_id: IndexMap<u64, usize, BuildHasherDefault<IdHash>>,
    other_indices: [u64; 9],
    slots: Vec<Slot>,
}

#[no_mangle]
pub fn set_original_size(book: &mut Book, oid: u64, size: u64) {
    if let Some(&index) = book.by_id.get(&oid) {
        if let Some(slot) = book.slots.get_mut(index) {
            if slot.state != 2 {
                slot.original_size = size;
            }
        }
    }
}

// Build context only. A second map has the same IndexMapCore with a
// different hash builder. Both use the shared out-of-line probe.
pub fn contains_order_id(map: &IndexMap<u64, usize>, oid: u64) -> bool {
    map.contains_key(&oid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn book() -> Book {
        Book {
            by_id: IndexMap::default(),
            other_indices: [0; 9],
            slots: [0, 1, 2]
                .map(|state| Slot {
                    state,
                    links_and_core: [0; 0xdc],
                    resting_size: 17,
                    original_size: 23,
                    oid: 100 + u64::from(state),
                    owner_and_flags: [0; 24],
                })
                .into(),
        }
    }

    fn sizes(b: &Book) -> Vec<u64> {
        b.slots.iter().map(|s| s.original_size).collect()
    }

    #[test]
    fn native_offsets() {
        assert_eq!(offset_of!(Book, slots), 0x80);
        assert_eq!(size_of::<Slot>(), 0x110);
        assert_eq!(offset_of!(Slot, original_size), 0xe8);
        assert_eq!(offset_of!(Slot, oid), 0xf0);
    }

    #[test]
    fn empty_singleton_and_miss() {
        let mut b = book();
        set_original_size(&mut b, 100, 1);
        assert_eq!(sizes(&b), [23; 3]);
        b.by_id.insert(100, 0);
        set_original_size(&mut b, 101, 2);
        assert_eq!(sizes(&b), [23; 3]);
        set_original_size(&mut b, 100, 0);
        assert_eq!(sizes(&b), [0, 23, 23]);
        assert_eq!(b.slots[0].resting_size, 17);
        assert_eq!(b.slots[0].oid, 100);
    }

    #[test]
    fn multi_entry_uses_mapped_index_without_owner_or_id_recheck() {
        let mut b = book();
        b.by_id.extend([
            (u64::MAX, 1),
            (100, 0),
            (102, 2),
            (103, 3),
            (104, usize::MAX),
        ]);
        for key in [101, 102, 103, 104] {
            set_original_size(&mut b, key, 5);
            assert_eq!(sizes(&b), [23; 3]);
        }
        set_original_size(&mut b, u64::MAX, u64::MAX);
        assert_eq!(sizes(&b), [23, u64::MAX, 23]);
        assert_eq!(b.slots[1].resting_size, 17);
        assert_eq!(b.slots[1].oid, 101);
    }
}
