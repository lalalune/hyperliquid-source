//! Normal-return ownership effects at 0x5b2b500, for isolated snapshots.
//! Counters are observed values with no intervening concurrent changes.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerSnapshot {
    pub address: u64,
    pub strong: u64,
    pub weak: u64,
}

/// Contents events stand for the complete field cleanup, before the weak
/// decrement. Storage events report the size argument passed to 0x635de30.
#[derive(Debug, PartialEq, Eq)]
pub enum OwnerEvent {
    BlockContents,
    AttachmentContents,
    Storage { address: u64, size: usize },
}

impl OwnerSnapshot {
    fn release(&mut self, contents: OwnerEvent, size: usize, emit: &mut impl FnMut(OwnerEvent)) {
        self.strong = self.strong.wrapping_sub(1);
        if self.strong != 0 {
            return;
        }
        emit(contents);
        self.release_weak(size, emit);
    }

    fn release_weak(&mut self, size: usize, emit: &mut impl FnMut(OwnerEvent)) {
        if self.address != u64::MAX {
            self.weak = self.weak.wrapping_sub(1);
            if self.weak == 0 {
                emit(OwnerEvent::Storage {
                    address: self.address,
                    size,
                });
            }
        }
    }
}

/// Supply the scratch record left by RetainedRow::replay, including
/// caller-provided filler for unspecified bytes. The adapter destination
/// is distinct. Owners are the block and attachment allocations in order.
/// This models native stores and release order without freeing memory.
pub fn adapt_retained(
    out: &mut [u8; 72],
    record: &[u8; 72],
    owners: &mut [OwnerSnapshot; 2],
    mut emit: impl FnMut(OwnerEvent),
) {
    let [block, attachments] = owners;
    if record[0] == 46 {
        out[8..16].copy_from_slice(&block.address.to_le_bytes());
        out[16..24].copy_from_slice(&attachments.address.to_le_bytes());
        out[0] = 46;
    } else {
        *out = *record;
        block.release(OwnerEvent::BlockContents, 0x368, &mut emit);
        attachments.release(OwnerEvent::AttachmentContents, 0x28, &mut emit);
    }
}

/// One shared byte allocation. Capacity is in bytes, independent of length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachmentBytes {
    pub owner: OwnerSnapshot,
    pub data: u64,
    pub capacity: usize,
}

/// Logical snapshot of the 40-byte entries. Each index selects a unique
/// allocation in the caller's pool. Repeated indices share the counters.
pub struct AttachmentList<'a> {
    pub data: u64,
    pub capacity: usize,
    pub entries: &'a [usize],
    pub pool: &'a mut [AttachmentBytes],
}

impl AttachmentList<'_> {
    /// Expand the adapter's AttachmentContents event into ordered storage
    /// releases. BlockContents stays opaque. Assumes live, valid snapshots,
    /// including in-bounds indices and one counted reference per entry.
    pub fn adapt(
        &mut self,
        out: &mut [u8; 72],
        record: &[u8; 72],
        owners: &mut [OwnerSnapshot; 2],
        mut emit: impl FnMut(OwnerEvent),
    ) {
        adapt_retained(out, record, owners, |event| {
            if event != OwnerEvent::AttachmentContents {
                emit(event);
                return;
            }
            for &index in self.entries {
                let child = &mut self.pool[index];
                child.owner.strong = child.owner.strong.wrapping_sub(1);
                if child.owner.strong == 0 {
                    if child.capacity != 0 {
                        emit(OwnerEvent::Storage {
                            address: child.data,
                            size: child.capacity,
                        });
                    }
                    child.owner.release_weak(40, &mut emit);
                }
            }
            if self.capacity != 0 {
                emit(OwnerEvent::Storage {
                    address: self.data,
                    size: self.capacity.wrapping_mul(40),
                });
            }
        });
    }
}
