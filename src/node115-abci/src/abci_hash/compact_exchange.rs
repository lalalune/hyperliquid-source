//! Thirteen independently mapped Exchange slots from a materialized compact state.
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

// #115 0x141b1e0 consumes packed words without calendar validation.
// Its adjustment for years <= 0 adds whole 400-year cycles before division
// and subtracts 146097 days per cycle, equivalent to floor division here.
fn last_hlp_cancel_time(image: &[u8]) -> ReductionRow {
    let date = i32::from_le_bytes(image[0x4288..0x428c].try_into().unwrap());
    let seconds = u32::from_le_bytes(image[0x428c..0x4290].try_into().unwrap());
    let y = i64::from(date >> 13) - 1;
    let ordinal = i64::from((date >> 4) & 511);
    let days =
        365 * y + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400) + ordinal - 719_163;
    let epoch = days * 86_400 + i64::from(seconds);
    let mut bytes = [0; 12];
    bytes[..8].copy_from_slice(&epoch.to_le_bytes());
    bytes[8..].copy_from_slice(&image[0x4290..0x4294]);
    leaf(15, &bytes)
}

/// Returns only the thirteen recovered rows. Other slots have unknown values.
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
    // #115 0x35c31a0 and 0x46f5490: each fresh pair gets a raw word
    // and a leaf whose visitor (0x41d6980) appends nothing.
    let quantity = |index, offset| ReductionRow {
        index,
        value: ReductionNode::Nested(vec![scalar(0, offset), leaf(1, &[])]),
    };
    // #115 0x4d3f3b3 tests only the low dword of the materialized tag.
    // 0x5106a90 uses the same quantity shape. Its second visitor at
    // 0x4d3f7f0 consumes no bytes, even when the following word is nonzero.
    let present = image[0x10f8..0x10fc] == 1u32.to_le_bytes();
    let mut account_value = Vec::with_capacity(2);
    if present {
        account_value.push(quantity(0, 0x1100));
    }
    account_value.push(leaf(1, &u64::from(present).to_le_bytes()));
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
        last_hlp_cancel_time(image),
        scalar(17, 0x4228),
        flag(23, 0x42ac)?,
        scalar(24, 0x4230),
        limit(25, 0x4238)?,
        ReductionRow {
            index: 26,
            value: ReductionNode::Nested(account_value),
        },
        ReductionRow {
            index: 27,
            value: ReductionNode::Nested(vec![quantity(0, 0x4240), quantity(1, 0x4248)]),
        },
        flag(38, 0x42ad)?,
        flag(46, 0x42ae)?,
        flag(50, 0x42af)?,
        scalar(55, 0x4270),
    ])
}
