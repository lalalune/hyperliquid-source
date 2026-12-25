// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Distribution of a genesis amount over the holders of a token (node #115, risk). Compiled for comparison only, never executed.
use qtys::Wei;

pub type Address = [u8; 20];
/// Row of 0x20 bytes: holder, then the amount at +0x18.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Row { pub user: Address, pub wei: Wei }

/// Refusal with a two-byte tag, 0x70 bytes. Only the two variants that this function builds have a meaning here.
#[allow(dead_code)]
#[repr(u16)]
pub enum RiskError { Wide(u128, [u64; 10]) = 0, Boxed(Box<RiskError>) = 0x89, AddOverflow = 0xc3, Genesis(String) = 0x109, Last = 0x1a1 }

/// 0x3bfd3c0: gives every holder its share of `target`, without shares below `min`, then moves the rounding difference.
#[inline(never)]
fn distribute(mut rows: Vec<Row>, target: Wei, min: Wei, max_cut: f64) -> Result<Vec<Row>, RiskError> {
    rows.sort_by(|a, b| b.wei.cmp(&a.wei));
    let total = qtys::sum(rows.iter().map(|r| r.wei)).unwrap_or_default();
    if total == Wei(0) { return Err(RiskError::Genesis("total balance of token is zero".to_string())) }
    let mut distributed = Wei(0);
    let mut rows = rows.into_iter().filter_map(|Row { user, wei }| {
        let part = target.scaled(wei.ratio(total)).unwrap();
        if part < min { return None }
        match distributed.checked_add(part) {
            Some(sum) => { distributed = sum; Some(Ok(Row { user, wei: part })) }
            None => Some(Err(RiskError::Genesis(format!("error while computing existing token balances total_wei={distributed} marginal_wei={part}")))),
        }
    }).collect::<Result<Vec<Row>, RiskError>>()?;
    if rows.is_empty() { return Err(RiskError::Genesis("no user has wei after distributing".to_string())) }
    if target >= distributed {
        let Some(sum) = rows[0].wei.checked_add(target - distributed) else { return Err(RiskError::AddOverflow) };
        rows[0].wei = sum;
    } else {
        let mut remainder = distributed - target;
        for row in rows.iter_mut() {
            let Some(cut) = row.wei.scaled(max_cut) else { continue };
            let cut = remainder.min(cut);
            row.wei -= cut;
            remainder -= cut;
            if remainder == Wei(0) { break }
        }
        if remainder != Wei(0) {
            let text = format!("could not distribute remainder={remainder} to match exactly");
            base::build_mode();
            return Err(RiskError::Genesis(text))
        }
    }
    let final_allocation_check = qtys::sum(rows.iter().map(|r| r.wei));
    if final_allocation_check != Some(target) {
        let text = format!("BUG: distributing to existing token final_allocation_check={final_allocation_check:?} target_wei_to_distribute={target}");
        return Err(RiskError::Genesis(text))
    }
    Ok(rows)
}

/// Build device: a direct caller in the same crate. The node has two (0x3bfaec0, 0x3bfb650), which are not rebuilt.
#[inline(never)]
pub fn caller(rows: Vec<Row>, target: Wei, min: Wei, max_cut: f64) -> usize { distribute(rows, target, min, max_cut).map_or(0, |rows| rows.len()) }
