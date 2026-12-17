//! Position producer for the direct view. The candidate is always absent.
//! Requires a stable snapshot and normally returning overflow diagnostics.
use asset::{Asset, Assets};
use node115_position_integer::{project, Observation};
use numeric::Numeric;
use selection::{select, Exit, MarkRow, View};
use tier_binding::Snapshot;

#[derive(Debug, PartialEq)]
pub struct Response {
    pub numbers: Numeric,
    pub asset: Asset,
    pub range: u8,
}

#[derive(Debug, PartialEq)]
pub enum Stop {
    Selection(Exit),
    Numeric(numeric::Stop),
    Asset(asset::Stop),
    Tier(tier_binding::Stop),
}

/// None denotes the single tag-2 store. Other outputs are logical values,
/// excluding padding, absent payload bits and native pointers.
pub fn direct(
    position: &[u8; 60],
    key: u64,
    marks: &[MarkRow],
    assets: &Assets<'_>,
    tiers: &Snapshot<'_>,
) -> Result<Option<Response>, Stop> {
    let signed = |i: usize| i64::from_le_bytes(position[i..i + 8].try_into().unwrap());
    let size = signed(16);
    if size == 0 {
        return Ok(None);
    }
    let tag = u32::from_le_bytes(position[..4].try_into().unwrap());
    let p = select(View::Direct(marks), key, size, tag).map_err(Stop::Selection)?;
    let entry = signed(48) as u64;
    match project(p.size, p.mark, entry) {
        Observation::Normal {
            division: Some(_), ..
        } => {
            assets.entry_decimals(&p).map_err(Stop::Asset)?;
        }
        Observation::Normal { division: None, .. } => {}
        other => return Err(Stop::Numeric(numeric::Stop::Prefix(other))),
    }
    let divisor = u32::from_le_bytes(position[4..8].try_into().unwrap());
    if divisor == 0 {
        return Err(Stop::Numeric(numeric::Stop::ZeroDivisor));
    }
    let range = tiers.range_byte(&p, position).map_err(Stop::Tier)?;
    let asset = assets.finish(&p).map_err(Stop::Asset)?;
    let numbers = numeric::numeric(
        &p,
        entry,
        divisor,
        signed(8),
        [signed(24), signed(32), signed(40)],
        asset.decimals,
    )
    .map_err(Stop::Numeric)?;
    Ok(Some(Response {
        numbers,
        asset,
        range,
    }))
}
