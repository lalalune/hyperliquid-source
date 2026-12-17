// SPDX-License-Identifier: MIT
// Standalone completeness boundary; native reduction and hashing are reused.
use node115_abci::abci_hash::{CaptureSlot, ReductionRow, EncodeError,
    ROOT_CAPTURE_SLOT_COUNT, reduce_top_level_capture, compute_reduction_tree_root};
use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};

#[derive(Debug, PartialEq, Eq)]
pub struct MissingSlot { pub index: usize, pub field: &'static str }
#[derive(Debug, PartialEq, Eq)]
pub enum Error { Missing(Vec<MissingSlot>), Encode(EncodeError) }
pub struct CompleteRoot { pub rows: Vec<ReductionRow>, pub digest: [u8; 32] }

/// Names come from the reconstructed writer order; slot 0 is the whole Locus.
/// Locus's sixteen fields are NOT sixteen top-level root slots; aux is not one.
pub fn names() -> [&'static str; ROOT_CAPTURE_SLOT_COUNT] {
    let mut names = ["locus"; ROOT_CAPTURE_SLOT_COUNT];
    encode_named_checkpoint::<()>(|field, out| {
        if let CheckpointField::Exchange { slot, key } = field { names[slot] = key; }
        out.push(0xc0);
        Ok(())
    }).unwrap();
    names
}

/// None means reconstruction unavailable, not native vacant/tag-2. This error
/// is reference API policy, not a claimed #115 error variant or wire format.
pub fn compose(slots: [Option<CaptureSlot>; ROOT_CAPTURE_SLOT_COUNT]) -> Result<CompleteRoot, Error> {
    let fields = names();
    let missing: Vec<_> = slots.iter().enumerate().filter_map(|(index, value)|
        value.is_none().then_some(MissingSlot { index, field: fields[index] })).collect();
    if !missing.is_empty() { return Err(Error::Missing(missing)); }
    let rows = reduce_top_level_capture(slots.map(Option::unwrap));
    let digest = compute_reduction_tree_root(&rows).map_err(Error::Encode)?;
    Ok(CompleteRoot { rows, digest })
}
