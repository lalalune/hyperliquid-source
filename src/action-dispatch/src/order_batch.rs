//! Node #115 arm 14. See RE-010-node115-order-batch-handler for the
//! branches entering 0x2d417c0 and 0x2d40ae0 after shared admission.

use crate::{
    checks::Market,
    selection::{load, ActionView, Admission, DispatchError, HandlerContext},
};
use action_wire::{
    delay::OrderWire,
    user::orders::{Builder, BuilderShare, Grouping},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    /// The first row selects the preparation path for the entire batch.
    pub first_market: Market,
    /// Each row is still in the 56-byte input layout. The last byte is padding.
    pub rows: Vec<[u8; 56]>,
    pub grouping: Grouping,
    pub builder: Option<Builder>,
}

fn builder(view: &ActionView<'_>) -> Result<Option<Builder>, DispatchError> {
    // The absence sentinel is tested before reading the other fields.
    if load(view.bytes, 0x20, 8)? == 1 << 63 {
        return Ok(None);
    }
    let count = load(view.bytes, 0x30, 8)?;
    let length = count.checked_mul(32).ok_or(DispatchError::InvalidRows)?;
    let bytes = view.detached_string(0x20, length, u64::MAX)?;
    let shares = bytes
        .chunks_exact(32)
        .map(|row| BuilderShare {
            share: u64::from_le_bytes(row[..8].try_into().unwrap()),
            builder: row[8..28].try_into().unwrap(),
        })
        .collect();
    Ok(Some(Builder {
        fee: load(view.bytes, 0x38, 8)?,
        builder: view
            .bytes
            .get(0x40..0x54)
            .ok_or(DispatchError::Truncated)?
            .try_into()
            .unwrap(),
        shares,
    }))
}

impl Admission<'_> {
    /// Adapter errors leave through the outer result. Native guard errors
    /// become one failed item in the tag-0 response.
    pub(crate) fn order_batch(
        &self,
        view: &ActionView<'_>,
        context: &HandlerContext,
    ) -> Result<Result<Batch, u16>, DispatchError> {
        let builder = builder(view)?;
        let grouping = match load(view.bytes, 0x58, 4)? as u32 {
            0 => Grouping::Na,
            1 => Grouping::NormalTpsl,
            2 => Grouping::PositionTpsl,
            3 => Grouping::P(load(view.bytes, 0x5c, 4)? as u32),
            other => return Err(DispatchError::InvalidGrouping(other)),
        };
        // 0x2e418f5..0x2e41930 copies bytes 0 through 54. Selection
        // has already checked the stride and visited every asset.
        let rows: Vec<_> = view
            .rows
            .chunks_exact(56)
            .map(|row| {
                let mut owned = [0; 56];
                owned[..55].copy_from_slice(&row[..55]);
                owned
            })
            .collect();
        let Some(first) = rows.first() else {
            return Ok(Err(0x6e));
        };
        let asset = u32::from_le_bytes(first[32..36].try_into().unwrap());
        let first_market = self.selector.market(self.state, asset)?;
        if matches!(first_market, Market::Spot(_)) && self.selector.sends_disabled {
            return Ok(Err(0x108));
        }

        // Both preparation helpers inspect only the status of 0x3bf0630.
        // Zero priority always succeeds, independent of the delay value.
        if let Grouping::P(priority @ 1..) = grouping {
            let config = context
                .order_delay
                .ok_or(DispatchError::MissingOrderDelay)?;
            let inputs: Vec<_> = rows.iter().copied().map(OrderWire).collect();
            if let Err(error) = config.order_seconds(&inputs, priority) {
                return Ok(Err(error as u16));
            }
        }
        Ok(Ok(Batch {
            first_market,
            rows,
            grouping,
            builder,
        }))
    }
}
