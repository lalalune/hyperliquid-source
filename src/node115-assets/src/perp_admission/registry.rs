//! Native row dispatch at #115 0x2894703 through 0x46aac00.
use super::{GridQuantities, MarginTables, PerpAsset, PerpMeta, WirePriceError, WirePriceState};

pub struct DexPrices<'a> {
    pub meta: &'a PerpMeta,
    pub tables: MarginTables<'a>,
}

#[derive(Debug, PartialEq)]
pub enum RowPriceError<E> {
    UnknownPerp(PerpAsset), // 0x64 with the internal ID
    UnknownSpot,            // 0x195
    SpotOnPerpRoute,        // 0x67
    SpotLookup(E),
    Wire(WirePriceError),
}

/// Select the same DEX for precision and tier lookup. The spot callback
/// performs the forward and reverse check, including outcome aliases.
/// State is a projection for the selected internal asset. As in
/// admit_wire_prices, account, halt and capacity checks assume success.
pub fn admit_row_prices<E>(
    dexes: &[DexPrices<'_>],
    row: &[u8; 56],
    spot: impl FnOnce(u64) -> Result<Option<u64>, E>,
    state: impl FnOnce(PerpAsset) -> WirePriceState,
) -> Result<(PerpAsset, GridQuantities), RowPriceError<E>> {
    use RowPriceError::*;
    let id = u32::from_le_bytes(row[32..36].try_into().unwrap());
    let internal = match id {
        0..10_000 => id,
        110_000..100_000_000 => id - 100_000,
        _ => {
            let key = if id < 110_000 { id - 10_000 } else { id };
            return Err(match spot(u64::from(key)).map_err(SpotLookup)? {
                None => UnknownSpot,
                Some(_) => SpotOnPerpRoute,
            });
        }
    };
    let asset = PerpAsset(u64::from(internal));
    let (dex, local) = asset.split();
    // This length check precedes the owner restriction. The stored PDI
    // check belongs to grid conversion, after that restriction.
    let selected = dexes
        .get(dex.raw() as usize)
        .filter(|d| (local as usize) < d.meta.universe.len())
        .ok_or(UnknownPerp(asset))?;
    let order = selected
        .meta
        .admit_wire_prices(asset, row, state(asset), &selected.tables)
        .map_err(Wire)?;
    Ok((asset, order))
}
