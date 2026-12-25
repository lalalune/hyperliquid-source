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

/// Full append through the 272-byte growth helper. The caller supplies
/// replacement storage for a successful move. On rejection the old slab,
/// header, level and total stay intact, but scratch may have been written.
pub fn insert_relocated(
    old: &[Slot],
    replacement: &mut [Slot],
    header: &mut SlabHeader,
    level: &mut Level,
    order: Slot,
    carry: (u64, u64),
    context: u64,
    total: &mut u64,
) -> Option<(u64, Prepared)> {
    let n = old.len();
    if header.capacity != n as u64
        || header.length != header.capacity
        || header.head != header.length
    {
        return None;
    }
    let capacity = n.checked_mul(2)?.max(4);
    let storage = replacement.get_mut(..capacity)?;
    storage[..n].copy_from_slice(old);
    let mut grown = SlabHeader {
        capacity: capacity as u64,
        ..*header
    };
    let result = insert(storage, &mut grown, level, order, carry, context, total)?;
    *header = grown;
    Some(result)
}

#[test]
fn relocation_requires_full_append_and_sufficient_space() {
    let mut level = [0; 128];
    let mut total = 5;
    let mut scratch = [[0; 272]; 4];
    for (head, capacity, space) in [(0, 1, 4), (1, 2, 4), (1, 1, 3)] {
        let mut h = SlabHeader {
            capacity,
            length: 1,
            counter: 1,
            head,
        };
        let before = (h, level, total);
        assert!(
            insert_relocated(
                &[[0; 272]],
                &mut scratch[..space],
                &mut h,
                &mut level,
                [0; 272],
                (0, 0),
                0,
                &mut total
            )
            .is_none()
        );
        assert_eq!((h, level, total), before);
    }
}

/// Full journal and full append-only slab, with both allocations supplied.
/// The journal observes the pre-splice neighbors. A rejected input can
/// modify slab scratch but leaves the live state and journal unchanged.
pub fn insert_both_relocated(
    book: crate::journal::Book,
    journal: &[u8],
    new_journal: &mut [u8],
    old: &[Slot],
    replacement: &mut [Slot],
    header: &mut SlabHeader,
    level: &mut Level,
    order: Slot,
    carry: (u64, u64),
    context: u64,
    total: &mut u64,
) -> Option<(u64, crate::journal::JournalAppend)> {
    let (mut h, mut l, mut t) = (*header, *level, *total);
    let (index, event) = insert_relocated(
        old,
        replacement,
        &mut h,
        &mut l,
        order,
        carry,
        context,
        &mut t,
    )?;
    let appended = event.relocate_journal(book, journal, new_journal)?;
    (*header, *level, *total) = (h, l, t);
    Some((index, appended))
}

#[test]
fn short_journal_does_not_commit_slab() {
    let mut h = SlabHeader {
        capacity: 0,
        length: 0,
        counter: 0,
        head: 0,
    };
    let mut l = [0; 128];
    let mut t = 1;
    let before = (h, l, t);
    let mut journal = [9; 4 * 696 - 1];
    assert_eq!(
        insert_both_relocated(
            crate::journal::Book::A,
            &[],
            &mut journal,
            &[],
            &mut [[0; 272]; 4],
            &mut h,
            &mut l,
            [1; 272],
            (0, 0),
            7,
            &mut t
        ),
        None
    );
    assert_eq!((h, l, t), before);
    assert!(journal.iter().all(|&b| b == 9));
}

/// Synthetic frame state retained across calls at the same stack depth.
/// No intervening writes, growth, or non-returning diagnostics are modeled.
pub struct InsertFrame<'a> {
    pub scratch_next: u64,
    pub record: &'a mut [u8],
}

impl InsertFrame<'_> {
    /// Emit one whole journal record and retain the post-insert frame.
    /// All buffers must be disjoint. Invalid input leaves them unchanged.
    pub fn push(
        &mut self,
        book: crate::journal::Book,
        storage: &mut [Slot],
        header: &mut SlabHeader,
        level: &mut Level,
        mut order: Slot,
        carry: (u64, u64),
        context: u64,
        total: &mut u64,
        output: &mut [u8],
    ) -> Option<u64> {
        if output.len() != book.stride() || self.record.len() != output.len() {
            return None;
        }
        let old_len = header.length;
        // Stage the copy in private memory until the splice is known to succeed.
        let mut staged = [0; crate::journal::Book::B.stride()];
        let record = &mut staged[..output.len()];
        record.copy_from_slice(self.record);
        let event = crate::journal::prepare_copy_image(
            book,
            storage.get(..old_len as usize)?,
            (word(level, 16), word(level, 24)),
            carry,
            &mut order,
            context,
            *total,
            self.scratch_next,
            record,
        )?;
        let (index, _) = insert(storage, header, level, order, carry, context, total)?;
        output.copy_from_slice(record);
        self.scratch_next = event.next.unwrap_or(self.scratch_next);
        self.record.copy_from_slice(record);
        if index == old_len {
            // Append stages the linked order over the just-copied record.
            self.record[..order.len()].copy_from_slice(&order);
        }
        Some(index)
    }
}

#[test]
fn frame_rejects_bad_neighbor_without_emitting() {
    use crate::journal::Book;
    let mut frame = InsertFrame {
        scratch_next: 9,
        record: &mut [7; 696],
    };
    let mut out = [8; 696];
    let mut header = SlabHeader {
        capacity: 1,
        length: 0,
        counter: 0,
        head: 0,
    };
    let mut level = [0; 128];
    link(&mut level, 16, 3);
    assert_eq!(
        frame.push(
            Book::A,
            &mut [[0; 272]],
            &mut header,
            &mut level,
            [0; 272],
            (0, 0),
            0,
            &mut 0,
            &mut out
        ),
        None
    );
    assert_eq!(frame.record, &[7; 696]);
    assert_eq!(out, [8; 696]);
    assert_eq!(header.length, 0);
}
