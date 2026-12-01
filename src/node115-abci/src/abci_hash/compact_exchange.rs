//! Ten independently mapped Exchange slots from a materialized compact state.
use super::{ReductionNode, ReductionRow, blake3_hash};
use node115_abci_checkpoint_replay_fixture::{CompactLocalRestoreError, CompactLocalRestoreInput};

#[derive(Debug, PartialEq, Eq)]
pub enum FragmentError {
    Restore(CompactLocalRestoreError),
    InvalidFlag { slot: u64, value: u8 },
    NonFiniteLimit { slot: u64 },
}

fn leaf(index: u64, bytes: &[u8]) -> ReductionRow {
    ReductionRow {
        index,
        value: ReductionNode::Leaf(blake3_hash(bytes)),
    }
}

/// Returns only the ten recovered rows. Other slots have unknown values.
/// The image is the 0x42c8-byte materialized object before local startup rewriting.
pub fn compact_exchange_rows(
    image: &[u8],
    height: u64,
) -> Result<Vec<ReductionRow>, FragmentError> {
    let ctx =
        CompactLocalRestoreInput::from_checkpoint(image, height).map_err(FragmentError::Restore)?;
    let flag = |slot, offset| {
        let value = image[offset];
        if value > 1 {
            Err(FragmentError::InvalidFlag { slot, value })
        } else {
            Ok(leaf(slot, &[value]))
        }
    };
    let scalar = |slot, offset| leaf(slot, &image[offset..offset + 8]);
    let limit = |slot, offset| {
        let bits = image[offset..offset + 8].try_into().unwrap();
        if !f64::from_le_bytes(bits).is_finite() {
            Err(FragmentError::NonFiniteLimit { slot })
        } else {
            Ok(leaf(slot, &bits))
        }
    };
    let mut freeze = Vec::with_capacity(2);
    if let Some(value) = ctx.scheduled_freeze {
        freeze.push(leaf(0, &value.to_le_bytes()));
    }
    freeze.push(leaf(
        1,
        &u64::from(ctx.scheduled_freeze.is_some()).to_le_bytes(),
    ));
    Ok(vec![
        limit(12, 0x4220)?,
        ReductionRow {
            index: 13,
            value: ReductionNode::Nested(freeze),
        },
        scalar(17, 0x4228),
        flag(23, 0x42ac)?,
        scalar(24, 0x4230),
        limit(25, 0x4238)?,
        flag(38, 0x42ad)?,
        flag(46, 0x42ae)?,
        flag(50, 0x42af)?,
        scalar(55, 0x4270),
    ])
}
