//! Exact conversion after perpetual asset resolution in #115 0x28946b0,
//! 0x517a670 and 0x517b760. Inputs are unsigned eight-decimal wire units.
use crate::{MetaError, PerpAsset, PerpMeta, Px, Sz};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GridError {
    /// The native lookup or precision subtraction would panic.
    Metadata(MetaError),
    InvalidPrice,
    InvalidSize,
}

impl GridError {
    pub const fn rejection_tag(self) -> Option<u16> {
        match self {
            Self::Metadata(_) => None,
            Self::InvalidPrice => Some(0x69),
            Self::InvalidSize => Some(0x6a),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GridQuantities {
    pub limit: Px,
    pub lots: Sz,
    pub trigger: Option<Px>,
}

fn exact_price(raw: u64, step: u64) -> Result<Px, GridError> {
    if raw < step || raw % step != 0 {
        return Err(GridError::InvalidPrice);
    }
    Ok(Px(raw / step))
}

impl PerpMeta {
    /// Scalar price conversion at 0x593d920.
    pub fn price_from_wire(&self, asset: PerpAsset, raw: u64) -> Result<Px, GridError> {
        let decimals = self.px_decimals(asset).map_err(GridError::Metadata)?;
        exact_price(raw, 10u64.pow(u32::from(8 - decimals)))
    }

    /// Validate limit, size and optional trigger in native rejection order.
    /// Kind 2 has no trigger. Zero lots survive until the reduce-only check.
    pub fn grid_quantities(
        &self,
        asset: PerpAsset,
        limit: u64,
        size: u64,
        trigger: Option<u64>,
    ) -> Result<GridQuantities, GridError> {
        let decimals = self.sz_decimals(asset).map_err(GridError::Metadata)?;
        let price_step = 10u64.pow(u32::from(2 + decimals));
        let limit = exact_price(limit, price_step)?;
        let size_step = 10u64.pow(u32::from(8 - decimals));
        if size % size_step != 0 {
            return Err(GridError::InvalidSize);
        }
        Ok(GridQuantities {
            limit,
            lots: Sz(size / size_step),
            trigger: trigger.map(|raw| exact_price(raw, price_step)).transpose()?,
        })
    }
}
