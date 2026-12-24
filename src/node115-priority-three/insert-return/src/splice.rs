//! Shared insertion with spare storage and a successful journal append.
use crate::journal::{Prepared, Slot, prepare, word};
use crate::{HeadSlot, SlabHeader, plan_insert};

pub type Level = [u8; 128];

fn store(row: &mut [u8], at: usize, value: u64) {
    row[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn link(row: &mut [u8], at: usize, index: u64) {
    store(row, at, 1);
    store(row, at + 8, index);
}

fn vacant(row: &Slot) -> bool {
    row[..4] == 2u32.to_le_bytes()
}

/// Return the inserted index and journal projection. Storage includes spare
/// rows. None rejects growth or invalid local neighbors before changing state.
/// This assumes a consistent list and free chain, not a global integrity check.
/// For an absent next link its inactive payload is left as supplied.
pub fn insert(
    storage: &mut [Slot],
    header: &mut SlabHeader,
    level: &mut Level,
    mut order: Slot,
    carry: (u64, u64),
    context: u64,
    total: &mut u64,
) -> Option<(u64, Prepared)> {
    if header.capacity > storage.len() as u64 || header.length > header.capacity {
        return None;
    }
    let live = &storage[..header.length as usize];
    let slot = match live.get(header.head as usize) {
        Some(row) if vacant(row) => HeadSlot::Vacant {
            next_head: word(row, 8),
        },
        _ => HeadSlot::Occupied,
    };
    let plan = plan_insert(*header, slot).ok()?;
    if plan.grew_collection {
        return None;
    }
    let tail = (word(level, 16), word(level, 24));
    let prepared = prepare(live, tail, carry, &order, context, *total);
    let (tag, prev) = prepared.previous;
    let before = (tag as u32 == 1).then_some(prev);
    for idx in [before, prepared.next].into_iter().flatten() {
        if vacant(live.get(idx as usize)?) {
            return None;
        }
    }

    let index = plan.returned_index;
    store(&mut order, 0, tag);
    store(&mut order, 8, prev);
    if let Some(next) = prepared.next {
        link(&mut order, 16, next);
        link(&mut storage[next as usize], 0, index);
    } else {
        store(&mut order, 16, 0);
        link(level, 16, index);
    }
    if let Some(previous) = before {
        link(&mut storage[previous as usize], 16, index);
    } else {
        link(level, 0, index);
    }
    let size = word(level, 112).saturating_add(word(&order, 224));
    let count = word(level, 120).saturating_add(1);
    store(level, 112, size);
    store(level, 120, count);
    storage[index as usize] = order;
    *header = plan.next;
    *total = prepared.total;
    Some((index, prepared))
}

#[test]
fn bad_neighbor_and_growth_leave_state_intact() {
    let mut rows = [[0; 272]; 2];
    let mut level = [0; 128];
    link(&mut level, 16, 9);
    let mut total = 3;
    for capacity in [1, 2] {
        let mut header = SlabHeader {
            capacity,
            length: 1,
            counter: 1,
            head: 1,
        };
        let original = (rows, header, level, total);
        assert!(
            insert(
                &mut rows,
                &mut header,
                &mut level,
                [1; 272],
                (0, 0),
                8,
                &mut total
            )
            .is_none()
        );
        assert_eq!((rows, header, level, total), original);
    }
}
