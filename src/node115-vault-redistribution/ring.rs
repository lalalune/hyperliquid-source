//! Spare-capacity insertion for the temporary 32-byte rows in #115 0x4546c80.
//! This safe slice API is not the native pointer ABI. Growth, search and tree
//! insertion are deliberately left to callers; see the ring-insert packet.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertStop {
    InvalidLayout,
    IndexOutOfBounds,
    NeedsGrowth,
}

/// Insert one complete opaque row, returning its physical slot.
///
/// `slots` includes unused capacity; `head` and `len` describe the live ring.
/// On success the shorter side moves, with prefix movement on ties, as in the
/// target. All 32 row bytes (including padding) are preserved. Errors leave all
/// inputs unchanged. Invalid-layout checks are a safe API extension; the native
/// function assumes a valid allocation. NeedsGrowth stops before the unresolved
/// native growth helper rather than inventing an allocation policy.
pub fn insert_spare(
    slots: &mut [[u8; 32]],
    head: &mut usize,
    len: &mut usize,
    index: usize,
    row: [u8; 32],
) -> Result<usize, InsertStop> {
    let cap = slots.len();
    if *len > cap || (cap == 0 && *head != 0) || (cap != 0 && *head >= cap) {
        return Err(InsertStop::InvalidLayout);
    }
    if index > *len {
        return Err(InsertStop::IndexOutOfBounds);
    }
    if *len == cap {
        return Err(InsertStop::NeedsGrowth);
    }
    // Avoid overflow in head + logical; each argument is below capacity.
    let at = |h: usize, logical: usize| {
        let until_end = cap - h;
        if logical >= until_end {
            logical - until_end
        } else {
            h + logical
        }
    };
    if *len - index < index {
        // Move suffix backwards so overlapping sources are read before writes.
        for logical in (index..*len).rev() {
            slots[at(*head, logical + 1)] = slots[at(*head, logical)];
        }
    } else {
        let old_head = *head;
        *head = if old_head == 0 { cap - 1 } else { old_head - 1 };
        for logical in 0..index {
            slots[at(*head, logical)] = slots[at(old_head, logical)];
        }
    }
    let inserted = at(*head, index);
    *len += 1;
    slots[inserted] = row;
    Ok(inserted)
}
