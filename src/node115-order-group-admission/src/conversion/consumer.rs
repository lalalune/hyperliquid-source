//! #115 0x55650b0 through rejection or the next preparation handoff.
use super::{
    batch::{Book, Error, Snapshot},
    storage::{Buffers, Heap, Storage},
    Batch, Image, InputRow, PreparedRow, ProjectionError,
};

#[derive(Debug, PartialEq, Eq)]
pub enum Handoff {
    /// Original descriptors are still live at the call to 0x5932490.
    Spot,
    /// Successful 0x59316a0 result before downstream book updates.
    Perp {
        rows: Vec<PreparedRow>,
        result: Image,
    },
    /// Native vector words and the single owned item at its pointer.
    Rejected { descriptor: [u64; 3], item: Image },
}

pub struct Caller {
    /// State +0x4e1c, outside the shorter activation snapshot.
    pub spot_disabled: u8,
    /// Initialized bytes at the consumer's rsp+0x80.
    pub result: Image,
    /// Separate slot at the preparation helper's rsp+0x40.
    pub scratch: Image,
}

fn reject(heap: &mut impl Heap, item: Image) -> Result<Handoff, Error> {
    let pointer = heap.malloc(112);
    if pointer == 0 {
        return Err(ProjectionError::AllocationFailed { bytes: 112 }.into());
    }
    Ok(Handoff::Rejected {
        descriptor: [1, pointer, 1],
        item,
    })
}

impl<'a> Book<'a> {
    /// The original descriptors must be valid for the supplied slice and
    /// heap trace. Cold exits stop before any unwind cleanup.
    pub fn route(
        &self,
        input: &[u8; 88],
        rows: &[InputRow],
        mut caller: Caller,
        snapshot: &mut impl Snapshot<'a>,
        heap: &mut impl Heap,
    ) -> Result<Handoff, Error> {
        let status: u16 = if let Some(first) = rows.first() {
            let id = u32::from_le_bytes(first[32..36].try_into().unwrap());
            if id < 10_000 || (110_000..100_000_000).contains(&id) {
                return match self.prepare_checked(
                    input,
                    rows,
                    Storage::Track(heap),
                    snapshot,
                    &mut caller.result,
                    caller.scratch,
                )? {
                    Batch::Prepared(rows) => Ok(Handoff::Perp {
                        rows,
                        result: caller.result,
                    }),
                    // Preparation already released the input descriptors.
                    Batch::Rejected([item]) => reject(heap, item),
                };
            }
            if caller.spot_disabled == 0 {
                return Ok(Handoff::Spot);
            }
            0x108
        } else {
            0x6e
        };
        caller.result[..2].copy_from_slice(&status.to_le_bytes());
        let rejected = reject(heap, caller.result)?;
        let mut buffers = Buffers::new(Storage::Track(heap));
        buffers.release_input(input);
        buffers.reject(input);
        Ok(rejected)
    }
}
