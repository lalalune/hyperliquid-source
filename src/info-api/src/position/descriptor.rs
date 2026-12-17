//! The third word returned by #115 0x3c43150 points to a tier descriptor.
use super::{scan_position, PositionScanStop, ScanInputs};
use node115_risk_candidate_scan::{ring_rows, tree_rows};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TierScanStop {
    Snapshot,
    Scan(PositionScanStop),
}

/// Consume the four words returned by tier selection and resolved helper results.
/// The resolver maps an opaque address to bytes starting there. Missing or
/// inconsistent storage stops the offline projection before numeric scanning.
pub fn scan_selected_tiers<'a>(
    selected: [u64; 4],
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
    inputs: ScanInputs,
    asset: u64,
    group: u64,
    assets: &[[u8; 32]],
) -> Result<Option<f64>, TierScanStop> {
    let rows = selected_rows(selected, resolve)?;
    scan_position(&rows, inputs, asset, group, assets).map_err(TierScanStop::Scan)
}

pub(super) fn selected_rows<'a>(
    selected: [u64; 4],
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<Vec<node115_risk_candidate_scan::Row>, TierScanStop> {
    let raw = resolve(selected[2])
        .and_then(|b| b.get(..32))
        .ok_or(TierScanStop::Snapshot)?;
    let [kind, address, offset, count] =
        std::array::from_fn(|i| u64::from_le_bytes(raw[8 * i..8 * i + 8].try_into().unwrap()));
    if kind == 1 << 63 {
        tree_rows(address, offset as usize, count as usize, resolve)
    } else if count == 0 {
        Some(Vec::new())
    } else {
        let slots = resolve(address)
            .and_then(|b| b.as_chunks::<40>().0.get(..kind as usize))
            .ok_or(TierScanStop::Snapshot)?;
        ring_rows(slots, offset as usize, count as usize)
    }
    .ok_or(TierScanStop::Snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_ring_skips_storage_and_asset_resolution() {
        let inputs = ScanInputs {
            helper_result: 0,
            incoming_r8: 0,
            adjustment: 0,
            held: 0,
            quantity: 1,
        };
        let descriptor = [0; 32];
        let result = scan_selected_tiers(
            [1, 0, 42, 99],
            |addr| {
                assert_eq!(addr, 42);
                Some(&descriptor)
            },
            inputs,
            1,
            0,
            &[],
        );
        assert_eq!(result, Ok(None));
        assert_eq!(
            scan_selected_tiers([0; 4], |_| Some(&descriptor[..31]), inputs, 0, 0, &[]),
            Err(TierScanStop::Snapshot)
        );
    }
}
