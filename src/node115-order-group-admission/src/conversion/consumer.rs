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

/// Progress through 0x5932490 with the original input still live at
/// either spot continuation. The prepared vector starts at [0, 8, 0].
#[derive(Debug, PartialEq, Eq)]
pub enum Stage {
    Outer(Handoff),
    /// At 0x59327ae before releasing the input.
    End,
    /// Arguments and initialized destination at the first 0x517c040.
    Convert {
        row: InputRow,
        identity: [u8; 20],
        destination: Image,
    },
}

impl<'a> Book<'a> {
    /// Continue enabled spot groups through priority and the first row
    /// discriminator. The priority scan sees even rows after a side sentinel.
    pub fn start_group(
        &self,
        input: &[u8; 88],
        rows: &[InputRow],
        caller: Caller,
        snapshot: &mut impl Snapshot<'a>,
        heap: &mut impl Heap,
    ) -> Result<Stage, Error> {
        let mut destination = caller.scratch;
        match self.route(input, rows, caller, snapshot, heap)? {
            Handoff::Spot => (),
            other => return Ok(Stage::Outer(other)),
        }
        let config = self.registry.state[0x43c8..0x4408].try_into().unwrap();
        let bid = if input[80..84] == 3u32.to_le_bytes() {
            u32::from_le_bytes(input[84..88].try_into().unwrap())
        } else {
            0
        };
        super::priority::check(&mut destination, config, bid, rows);
        if destination[..2] != 0x1a2u16.to_le_bytes() {
            let mut buffers = Buffers::new(Storage::Track(heap));
            buffers.release_input(input);
            buffers.reject(input);
            return reject(heap, destination).map(Stage::Outer);
        }
        let row = rows[0]; // route rejects empty slices
        if row[54] == 2 {
            return Ok(Stage::End);
        }
        Ok(Stage::Convert {
            row,
            identity: self.identity,
            destination,
        })
    }
}

/// Spot price scaling at 0x517c112 consumes the resolver slot, while
/// local errors still target the preparation frame's priority result.
#[derive(Debug, PartialEq, Eq)]
pub enum FirstAsset {
    Outer(Handoff),
    End,
    Scale {
        row: InputRow,
        identity: [u8; 20],
        market: u64,
        slot: Image,
        destination: Image,
    },
}

impl<'a> Book<'a> {
    /// Continue only the first spot row. A subsequent row can be in a
    /// different namespace and must be classified again.
    pub fn first_asset(
        &self,
        input: &[u8; 88],
        rows: &[InputRow],
        caller: Caller,
        snapshot: &mut impl Snapshot<'a>,
        heap: &mut impl Heap,
    ) -> Result<FirstAsset, Error> {
        use super::spot::Lookup;
        let (row, identity, mut destination) =
            match self.start_group(input, rows, caller, snapshot, heap)? {
                Stage::Outer(other) => return Ok(FirstAsset::Outer(other)),
                Stage::End => return Ok(FirstAsset::End),
                Stage::Convert {
                    row,
                    identity,
                    destination,
                } => (row, identity, destination),
            };
        let external = u32::from_le_bytes(row[32..36].try_into().unwrap());
        let key = if external < 110_000 {
            external - 10_000
        } else {
            external
        };
        let (mut slot, _) = snapshot.scratch(0);
        let market = self.spot.resolve(key.into()).map_err(|bounds| Error::Row {
            index: 0,
            cause: super::AdmissionError::Spot(bounds),
        })?;
        let item = if let Some(market) = market {
            if row[54] & 1 != 0 || !self.registry.restricted.contains(&identity) {
                slot[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
                slot[8..16].copy_from_slice(&1u64.to_le_bytes());
                slot[16..24].copy_from_slice(&market.to_le_bytes());
                return Ok(FirstAsset::Scale {
                    row,
                    identity,
                    market,
                    slot,
                    destination,
                });
            }
            destination[..2].copy_from_slice(&0x19cu16.to_le_bytes());
            destination
        } else {
            slot[..2].copy_from_slice(&0x195u16.to_le_bytes());
            slot
        };
        // No prepared rows have been allocated on first-row failure.
        let mut buffers = Buffers::new(Storage::Track(heap));
        buffers.release_input(input);
        buffers.reject(input);
        reject(heap, item).map(FirstAsset::Outer)
    }
}
