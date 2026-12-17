//! Ownership effects at 0x5b2b500, for isolated snapshots.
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
        release_then(
            emit,
            |sink| sink(contents),
            |sink| self.release_weak(size, sink),
        );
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
/// On BlockContents unwind, finish weak and attachment release before
/// resuming. Storage observers and cleanup must return normally.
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
        release_then(
            &mut emit,
            |sink| block.release(OwnerEvent::BlockContents, 0x368, sink),
            |sink| attachments.release(OwnerEvent::AttachmentContents, 0x28, sink),
        );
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
        adapt_retained(out, record, owners, |event| self.expand(event, &mut emit));
    }

    /// Run retained validation with separate scratch and destination buffers.
    /// A validator unwind releases both owners without publishing a record.
    /// Err indicates an invalid harness snapshot and leaves ownership intact.
    /// On ordinary rejection the block destructor may unwind as in adapt.
    /// During validator unwind all cleanup must return normally.
    pub fn validate<E>(
        &mut self,
        out: &mut [u8; 72],
        mut scratch: [u8; 72],
        owners: &mut [OwnerSnapshot; 2],
        validate: impl FnOnce(&mut [u8; 72]) -> Result<(), E>,
        mut emit: impl FnMut(OwnerEvent),
    ) -> Result<(), E> {
        struct Cleanup<F: FnOnce()>(Option<F>);
        impl<F: FnOnce()> Drop for Cleanup<F> {
            fn drop(&mut self) {
                if let Some(release) = self.0.take() {
                    release();
                }
            }
        }
        let mut cleanup = Cleanup(Some(|| {
            let mut events = |event| self.expand(event, &mut emit);
            owners[0].release(OwnerEvent::BlockContents, 0x368, &mut events);
            owners[1].release(OwnerEvent::AttachmentContents, 40, &mut events);
        }));
        let result = validate(&mut scratch);
        cleanup.0 = None;
        drop(cleanup);
        result?;
        self.adapt(out, &scratch, owners, emit);
        Ok(())
    }

    fn expand(&mut self, event: OwnerEvent, emit: &mut impl FnMut(OwnerEvent)) {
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
                child.owner.release_weak(40, emit);
            }
        }
        if self.capacity != 0 {
            emit(OwnerEvent::Storage {
                address: self.data,
                size: self.capacity.wrapping_mul(40),
            });
        }
    }
}

// Rust field drop order applies to both normal and exceptional exits.
// The guard owns the remaining action, never the interrupted one.
pub(super) fn release_then<S>(sink: &mut S, first: impl FnOnce(&mut S), rest: impl FnOnce(&mut S)) {
    struct Remaining<'a, S, F: FnOnce(&mut S)>(&'a mut S, Option<F>);
    impl<S, F: FnOnce(&mut S)> Drop for Remaining<'_, S, F> {
        fn drop(&mut self) {
            if let Some(rest) = self.1.take() {
                rest(self.0);
            }
        }
    }
    let remaining = Remaining(sink, Some(rest));
    first(remaining.0);
}
