//! Grouped producer with stable snapshots, flat or tree tiers and resolved
//! tag-zero and account lookups. Diagnostics must return normally.
use asset::Assets;
use direct::Response;
use node115_position_integer::{project, Observation};
use selection::{select, Exit, MarkRow, View};
use tier_binding::Snapshot;

#[derive(Debug, PartialEq)]
pub enum Stop {
    Selection(Exit),
    Numeric(numeric::Stop),
    Asset(asset::Stop),
    Tier(tier_binding::Stop),
    Scan(grouped_scan::Stop),
}

#[derive(Debug, PartialEq)]
pub struct Grouped {
    pub response: Response,
    /// Presence and defined payload at output +16/+24.
    pub candidate: Option<f64>,
}

// Reuse the validated predecessor search to enumerate the same logical
// order as the collector, including separators. A valid tree has unique
// keys. Its descriptor count must cover exactly the reachable entries.
fn tree_slots(
    tiers: &Snapshot<'_>,
    root: u64,
    height: u64,
    count: u64,
) -> Result<Vec<[u8; 40]>, Stop> {
    let invalid = || Stop::Tier(tier_binding::Stop::InvalidSnapshot);
    let mut slots = Vec::new();
    if root != 0 {
        let tree = tiers.trees.get(&(root, height)).ok_or_else(invalid)?;
        let mut end = u64::MAX;
        while let Some(row) = tree.last_inclusive(end) {
            if slots.len() as u64 == count {
                return Err(invalid());
            }
            let mut slot = [0; 40];
            slot[..8].copy_from_slice(&row.key.to_le_bytes());
            slot[8..].copy_from_slice(row.value);
            slots.push(slot);
            let Some(previous) = row.key.checked_sub(1) else {
                break;
            };
            end = previous;
        }
    }
    if slots.len() as u64 != count {
        return Err(invalid());
    }
    slots.reverse();
    Ok(slots)
}

pub fn grouped(
    position: &[u8; 60],
    key: u64,
    groups: &[&[MarkRow]],
    tag_zero_word: i64,
    helper: i64,
    assets: &Assets<'_>,
    tiers: &Snapshot<'_>,
) -> Result<Option<Grouped>, Stop> {
    let signed = |i: usize| i64::from_le_bytes(position[i..i + 8].try_into().unwrap());
    let size = signed(16);
    if size == 0 {
        return Ok(None);
    }
    let tag = u32::from_le_bytes(position[..4].try_into().unwrap());
    let selected = select(
        View::Grouped {
            groups,
            tag_zero_word,
        },
        key,
        size,
        tag,
    )
    .map_err(Stop::Selection)?;
    let entry = signed(48) as u64;
    match project(selected.size, selected.mark, entry) {
        Observation::Normal {
            division: Some(_), ..
        } => {
            assets.entry_decimals(&selected).map_err(Stop::Asset)?;
        }
        Observation::Normal { division: None, .. } => {}
        other => return Err(Stop::Numeric(numeric::Stop::Prefix(other))),
    }
    let divisor = u32::from_le_bytes(position[4..8].try_into().unwrap());
    if divisor == 0 {
        return Err(Stop::Numeric(numeric::Stop::ZeroDivisor));
    }
    let tier_key = u32::from_le_bytes(position[56..60].try_into().unwrap());
    let [capacity, token, head, len] = tiers.descriptor(tier_key).map_err(Stop::Tier)?;
    let ordered;
    let slots = match capacity {
        0 => &[][..],
        0x8000_0000_0000_0000 => {
            ordered = tree_slots(tiers, token, head, len)?;
            ordered.as_slice()
        }
        _ => tiers
            .allocations
            .get(&token)
            .filter(|v| v.len() as u64 == capacity)
            .ok_or(Stop::Tier(tier_binding::Stop::InvalidSnapshot))?
            .as_slice(),
    };
    let head = if capacity == 1 << 63 { 0 } else { head };
    let candidate = grouped_scan::flat(
        &selected,
        slots,
        head as usize,
        len as usize,
        assets,
        helper,
    )
    .map_err(Stop::Scan)?;
    // The repeated selector uses a different upper bound near signed MAX.
    let range = tiers.range_byte(&selected, position).map_err(Stop::Tier)?;
    let asset = assets.finish(&selected).map_err(Stop::Asset)?;
    let numbers = numeric::numeric(
        &selected,
        entry,
        divisor,
        signed(8),
        [signed(24), signed(32), signed(40)],
        asset.decimals,
    )
    .map_err(Stop::Numeric)?;
    Ok(Some(Grouped {
        response: Response {
            numbers,
            asset,
            range,
        },
        candidate,
    }))
}
