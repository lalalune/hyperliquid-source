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

/// Post-maintenance projection of the two insert owners. The caller supplies
/// the lookup result and a tracking helper that leaves this state unchanged
/// is assumed. The ring and the journal must have spare capacity when used.
pub struct OwnerState<'a> {
    pub header: SlabHeader,
    pub slots: &'a mut [Slot],
    pub level: Level,
    pub total: u64,
    pub ring: &'a mut [[u8; 32]],
}

impl OwnerState<'_> {
    /// Owner VAs 0x5911890 and 0x5911b30. The ring pointer in level is
    /// opaque. The supplied slice represents the pointed-to allocation.
    pub fn place(
        &mut self,
        book: crate::journal::Book,
        frame: &mut InsertFrame<'_>,
        order: Slot,
        context: u64,
        argument: [u8; 12],
        found: Option<u64>,
        output: &mut [u8],
    ) -> Option<u64> {
        if word(&order, 176) > i64::MAX as u64 {
            return None;
        }
        let keyed = order[216..220] == 1u32.to_le_bytes();
        let mut carry = (0, 0);
        let pending = if keyed {
            carry = match found {
                Some(i) => (1, i),
                None => (word(&self.level, 32), word(&self.level, 40)),
            };
            let cap = word(&self.level, 48);
            let head = word(&self.level, 64);
            let len = word(&self.level, 72);
            if cap > self.ring.len() as u64 || head >= cap || len >= cap {
                return None;
            }
            Some((((head + len) % cap) as usize, len + 1))
        } else {
            None
        };
        let index = frame.push(
            book,
            self.slots,
            &mut self.header,
            &mut self.level,
            order,
            carry,
            context,
            &mut self.total,
            output,
        )?;
        if let Some((at, length)) = pending {
            let entry = &mut self.ring[at];
            entry[..8].copy_from_slice(&order[240..248]);
            entry[8..12].copy_from_slice(&order[220..224]);
            // Insert rewrote the owner's temporary order before the ring copy.
            entry[12..16].copy_from_slice(&self.slots[index as usize][..4]);
            entry[16..28].copy_from_slice(&argument);
            store(&mut self.level, 72, length);
        } else if self.level[32] == 0 {
            link(&mut self.level, 32, index);
        }
        Some(index)
    }
}

#[test]
fn keyed_ring_full_rejects_before_splice() {
    let mut state = OwnerState {
        header: SlabHeader {
            capacity: 1,
            length: 0,
            counter: 0,
            head: 0,
        },
        slots: &mut [[0; 272]],
        level: [0; 128],
        total: 0,
        ring: &mut [[0; 32]],
    };
    store(&mut state.level, 48, 1);
    store(&mut state.level, 72, 1);
    let mut frame = InsertFrame {
        scratch_next: 0,
        record: &mut [0; 696],
    };
    let mut order = [0; 272];
    order[216] = 1;
    assert_eq!(
        state.place(
            crate::journal::Book::A,
            &mut frame,
            order,
            7,
            [1; 12],
            None,
            &mut [0; 696]
        ),
        None
    );
    assert_eq!(state.header.length, 0);
    assert_eq!(state.level[32], 0);
}

impl OwnerState<'_> {
    /// Keyed owner path after level maintenance, before tracking. The supplied
    /// allocation is the sorted 24-byte deque at level +80, distinct from
    /// the 32-byte tracking ring. Its address is represented by the slice.
    pub fn place_deque(
        &mut self,
        book: crate::journal::Book,
        frame: &mut InsertFrame<'_>,
        order: Slot,
        context: u64,
        argument: [u8; 12],
        entries: &[[u8; 24]],
        output: &mut [u8],
    ) -> Option<u64> {
        if order[216..220] != 1u32.to_le_bytes() {
            return None;
        }
        let cap = word(&self.level, 80) as usize;
        let head = word(&self.level, 96) as usize;
        let len = word(&self.level, 104) as usize;
        if cap > entries.len() || len > cap || (cap != 0 && head >= cap) {
            return None;
        }
        let query = (
            core::cmp::Reverse(word(&order, 220) as u32),
            word(&order, 240),
        );
        // 0x57f2e20 partitions at the first strictly greater composite key.
        let at = |i: usize| &entries[(head + i) % cap];
        let mut lo = 0;
        let mut hi = len;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let row = at(mid);
            if (core::cmp::Reverse(word(row, 8) as u32), word(row, 0)) <= query {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let found = (lo < len).then(|| word(at(lo), 16));
        self.place(book, frame, order, context, argument, found, output)
    }
}

impl OwnerState<'_> {
    /// Keyed tree representation at level +80. Resolve a node address to
    /// its storage. Assumes a consistent sorted tree after level maintenance.
    /// Only the first item is consumed, so retain an ancestor candidate
    /// instead of materializing both ends of the temporary range.
    pub fn place_tree<'n>(
        &mut self,
        book: crate::journal::Book,
        frame: &mut InsertFrame<'_>,
        order: Slot,
        context: u64,
        argument: [u8; 12],
        resolve: impl Fn(u64) -> Option<&'n [u8]>,
        output: &mut [u8],
    ) -> Option<u64> {
        if order[216..220] != 1u32.to_le_bytes() || word(&self.level, 80) != 1 << 63 {
            return None;
        }
        let query = (
            core::cmp::Reverse(word(&order, 220) as u32),
            word(&order, 240),
        );
        let mut addr = word(&self.level, 88);
        let mut found = None;
        if addr != 0 {
            let height = word(&self.level, 96);
            // Even a binary tree with nonempty nodes needs more than
            // u64::MAX keys at height 64.
            if height >= 64 {
                return None;
            }
            for depth in 0..=height {
                let node = resolve(addr)?;
                let count = u16::from_le_bytes(node.get(274..276)?.try_into().ok()?) as usize;
                if count > 11 {
                    return None;
                }
                let mut edge = count;
                for i in 0..count {
                    let key = (
                        core::cmp::Reverse(word(node, 16 * i + 8) as u32),
                        word(node, 16 * i),
                    );
                    if key > query {
                        edge = i;
                        found = Some(word(node, 184 + 8 * i));
                        break;
                    }
                }
                if depth != height {
                    let at = 280 + 8 * edge;
                    addr = u64::from_le_bytes(node.get(at..at + 8)?.try_into().ok()?);
                    if addr == 0 {
                        return None;
                    }
                }
            }
        }
        self.place(book, frame, order, context, argument, found, output)
    }
}
