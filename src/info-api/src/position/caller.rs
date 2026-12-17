//! Normal path from #115 0x2c7fd80 through the optional call at 0x2c80135.
use super::{
    descriptor::selected_rows, position_margin, project_position_integers, scan_position,
    MarginAdjustment, MarginStop, PositionIntegerObservation, ScanInputs, TierScanStop,
};
use std::num::NonZeroI64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallerStop {
    ContextSnapshot,
    CrossMode,
    GroupCacheMiss,
    UserInitialization,
    GroupAggregate,
    GroupModeTwo,
    TokenLimit,
    GroupCacheConversion,
    CrossTree,
    RequirementOverflow,
    AccountIndex,
    AccountInitialization,
    ExpectedIsolated,
    GroupIndex,
    Selection(super::SelectionStop),
    MarkIndex,
    MarkOrProduct,
    EntrySign,
    Subtraction,
    EntryAsset,
    ZeroDivisor,
    BalanceOverflow,
    Tier(TierScanStop),
    Margin(MarginStop),
}

/// Values before display scaling. The price option feeds output +16/+24.
/// A missing margin means the caller skipped the scan entirely.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PositionScan {
    pub product: i64,
    pub balance: u64,
    pub margin: Option<MarginAdjustment>,
    pub price: Option<f64>,
}

/// Position bytes through the tier key at +56. Marks and assets belong to the
/// resolved context. Some(helper) models the enabled context with a normally
/// returning 0x3beb700. Its R8 input to the scan is nonzero only for mode 0.
/// Returns None for the caller's tag 2 (flat position).
#[allow(clippy::too_many_arguments)] // Retain the caller's independent inputs.
pub fn project_position_scan<'a>(
    position: &[u8; 60],
    asset: u64,
    group: u64,
    marks: &[[u8; 96]],
    assets: &[[u8; 32]],
    helper: Option<(i64, i64)>,
    select: impl FnOnce(u32) -> [u64; 4],
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<Option<PositionScan>, CallerStop> {
    project_with_rows(
        position,
        asset,
        group,
        marks,
        assets,
        helper.map(|pair| move || Ok(pair)),
        |key| selected_rows(select(key), resolve).map_err(CallerStop::Tier),
    )
}

pub(super) fn project_with_rows(
    position: &[u8; 60],
    asset: u64,
    group: u64,
    marks: &[[u8; 96]],
    assets: &[[u8; 32]],
    helper: Option<impl FnOnce() -> Result<(i64, i64), CallerStop>>,
    rows_for: impl FnOnce(u32) -> Result<Vec<super::RiskCandidateRow>, CallerStop>,
) -> Result<Option<PositionScan>, CallerStop> {
    let word = |i| u64::from_le_bytes(position[i..i + 8].try_into().unwrap());
    let dword = |i| u32::from_le_bytes(position[i..i + 4].try_into().unwrap());
    let Some(size) = NonZeroI64::new(word(16) as i64) else {
        return Ok(None);
    };
    let index = (asset % 10_000) as usize;
    let record = marks.get(index).ok_or(CallerStop::MarkIndex)?;
    let mark = u64::from_le_bytes(record[32..40].try_into().unwrap());
    let product = match project_position_integers(size, mark, word(48)) {
        PositionIntegerObservation::Normal {
            product_word,
            division,
            ..
        } => {
            if division.is_some()
                && (asset / 10_000 != group || assets.get(index).is_none_or(|a| a[29] > 6))
            {
                return Err(CallerStop::EntryAsset);
            }
            product_word as i64
        }
        PositionIntegerObservation::MarkOrProductBoundary => return Err(CallerStop::MarkOrProduct),
        PositionIntegerObservation::EntrySignBoundary => return Err(CallerStop::EntrySign),
        PositionIntegerObservation::SubtractionBoundary => return Err(CallerStop::Subtraction),
    };
    let divisor = u64::from(dword(4));
    let quotient = product
        .unsigned_abs()
        .checked_div(divisor)
        .ok_or(CallerStop::ZeroDivisor)?;
    let mode = dword(0);
    let balance = if mode == 1 {
        product
            .checked_add(word(8) as i64)
            .ok_or(CallerStop::BalanceOverflow)?
            .max(0) as u64
    } else {
        quotient
    };
    let mut result = PositionScan {
        product,
        balance,
        margin: None,
        price: None,
    };
    if let Some(helper) = helper {
        let rows = rows_for(dword(56))?;
        let margin = position_margin(&rows, product).map_err(CallerStop::Margin)?;
        let (helper_result, mode_zero_r8) = helper()?;
        let inputs = ScanInputs {
            helper_result,
            incoming_r8: if mode == 0 { mode_zero_r8 } else { 0 },
            adjustment: margin.amount,
            held: product,
            quantity: size.get(),
        };
        result.price = scan_position(&rows, inputs, asset, group, assets)
            .map_err(|e| CallerStop::Tier(TierScanStop::Scan(e)))?;
        result.margin = Some(margin);
    }
    Ok(Some(result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bypass_and_early_boundaries() {
        let mut p = [0; 60];
        let run = |p: &[u8; 60]| {
            project_position_scan(p, 0, 0, &[[0; 96]], &[], None, |_| panic!(), |_| panic!())
        };
        assert_eq!(run(&p), Ok(None));
        p[16] = 1;
        p[0] = 1;
        assert_eq!(run(&p), Err(CallerStop::ZeroDivisor));
        p[4] = 1;
        p[8] = 42;
        let row = run(&p).unwrap().unwrap();
        assert_eq!((row.balance, row.price, row.margin), (42, None, None));
        p[48] = 1;
        assert_eq!(run(&p), Err(CallerStop::EntryAsset));
    }
}
