//! #3912. Vote iii and ppp share the input conversion at 0x46c73f0.
//! Only the destination of 0x38b7c70 differs.
use super::{reject, DispatchError, GlobalActionError};
use crate::hard_policy::MAX_TEXT_LEN;
use action_dispatch::selection::HandlerContext;
use l1_shared::decimal_scaler::scale_nonzero_w2;
use node115_assets::{PerpAsset, PerpMeta, PerpNameLookupError, Px};
use std::collections::BTreeMap;

pub(super) fn apply(
    meta: &PerpMeta,
    prices: &mut BTreeMap<PerpAsset, Px>,
    rows: &[(&str, Option<&str>)],
) -> Result<(), GlobalActionError> {
    if rows.len() > 10_000 {
        return Err(reject(0x158));
    }
    let mut changes = BTreeMap::new();
    for &(name, text) in rows {
        if name.len() > MAX_TEXT_LEN {
            return Err(reject(0x158));
        }
        let asset = meta.asset_by_name(name).map_err(|e| match e {
            PerpNameLookupError::UnknownName(_) => reject(0x68),
            PerpNameLookupError::IndexOverflow => GlobalActionError::Unsupported,
        })?;
        let price = if let Some(value) = text {
            if value.len() > MAX_TEXT_LEN {
                return Err(reject(0x158));
            }
            let decimal = HandlerContext::decimal(value).map_err(|error| match error {
                DispatchError::Rejected(status) => reject(status),
                _ => GlobalActionError::Unsupported,
            })?;
            let digits = meta
                .px_decimals(asset)
                .map_err(|_| GlobalActionError::Unsupported)?;
            Some(Px(scale_nonzero_w2(decimal, digits).map_err(reject)?))
        } else {
            None
        };
        changes.insert(asset, price);
    }
    // Every input must validate before the first edit, even for removal.
    for (asset, price) in changes {
        if let Some(value) = price {
            prices.insert(asset, value);
        } else {
            prices.remove(&asset);
        }
    }
    Ok(())
}
