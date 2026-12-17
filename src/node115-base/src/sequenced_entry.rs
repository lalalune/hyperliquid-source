//! Layout witness for the lazy constructor in #115 0x3f15740.
//! Field names are descriptive. The enclosing application type is unknown.

use crate::l1_map::Entry;

pub type Key = [u8; 20];

#[repr(C, packed(4))]
struct Sequence {
    index: u64,
    first: u64,
    second: u64,
}

#[repr(C)]
struct Payload {
    pair: (u64, u64),
    rows: Vec<[u64; 3]>,
}

/// Two 20-byte inputs and a pair are copied on a miss. Both collection
/// insertion unwind paths free 24 bytes per unit of vector capacity.
pub struct Value {
    sequence: Sequence,
    payload: Payload,
    pub left: Key,
    pub right: Key,
}

impl Value {
    pub fn index(&self) -> u64 {
        self.sequence.index
    }

    pub fn pair(&self) -> (u64, u64) {
        self.payload.pair
    }

    pub fn rows_mut(&mut self) -> &mut Vec<[u64; 3]> {
        &mut self.payload.rows
    }
}

/// The only observed access to the captured state is a counter at byte 64.
#[repr(C)]
#[derive(Default)]
pub struct Counter {
    opaque: [u64; 8],
    pub next: u64,
}

impl Counter {
    fn allocate(&mut self) -> u64 {
        let index = self.next;
        self.next = index.saturating_add(1);
        index
    }
}

/// Return an existing value unchanged or allocate a sequence number and
/// initialize the vacant entry. At saturation the maximum index is reused.
pub fn get_or_create<'a>(
    entry: Entry<'a, Key, Value>,
    counter: &mut Counter,
    left: &Key,
    right: &Key,
    pair: &(u64, u64),
) -> &'a mut Value {
    entry.or_insert_with(move || {
        let index = counter.allocate();
        let left = *left;
        let right = *right;
        Value {
            left,
            right,
            sequence: Sequence {
                index,
                first: 0,
                second: 0,
            },
            payload: Payload {
                pair: *pair,
                rows: Vec::new(),
            },
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l1_map::L1Map;

    #[test]
    fn vacant_only_across_promotion_and_saturation() {
        let mut map = L1Map::new();
        let mut counter = Counter {
            next: u64::MAX - 64,
            ..Counter::default()
        };
        for key in 0..=65 {
            let old = counter.next;
            let value = get_or_create(
                map.entry([key; 20]),
                &mut counter,
                &[1; 20],
                &[2; 20],
                &(3, 4),
            );
            assert_eq!(value.index(), old);
            assert_eq!((value.sequence.first, value.sequence.second), (0, 0));
            assert!(value.rows_mut().is_empty());
            value.rows_mut().push([5, 6, 7]);
            assert_eq!(counter.next, old.saturating_add(1));
            let hit = get_or_create(
                map.entry([key; 20]),
                &mut counter,
                &[8; 20],
                &[9; 20],
                &(10, 11),
            );
            assert_eq!(
                (hit.left, hit.right, hit.pair(), hit.index()),
                ([1; 20], [2; 20], (3, 4), old)
            );
            assert_eq!(hit.rows_mut(), &[[5, 6, 7]]);
            assert_eq!(counter.next, old.saturating_add(1));
        }
        assert!(map.is_large());
        assert_eq!(counter.next, u64::MAX);
    }
}
