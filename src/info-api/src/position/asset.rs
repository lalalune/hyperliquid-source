//! Asset selection at 0x2f066ae for the position candidate scan.
use node115_risk_candidate_scan::{scan, scan_base, Row, Stop};

/// Inputs already resolved by the caller and the two upstream helpers.
#[derive(Clone, Copy, Debug)]
pub struct ScanInputs {
    pub helper_result: i64,
    pub incoming_r8: i64,
    pub adjustment: i64,
    pub held: i64,
    pub quantity: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PositionScanStop {
    NegativeAdjustment,
    Asset,
    Row(Stop),
}

/// Select the exponent from the 32-byte asset records at context +8.
/// The group word is context +0x50. Asset failure is deferred until
/// the first nonterminal candidate needs a nonzero quantity scaled.
pub fn scan_position(
    rows: &[Row],
    inputs: ScanInputs,
    asset: u64,
    group: u64,
    assets: &[[u8; 32]],
) -> Result<Option<f64>, PositionScanStop> {
    let base = scan_base(inputs.helper_result, inputs.incoming_r8, inputs.adjustment)
        .map_err(|_| PositionScanStop::NegativeAdjustment)?;
    let decimals = if inputs.quantity != 0 && rows.first().is_some_and(|r| r.tag != 2) {
        if asset / 10_000 != group {
            return Err(PositionScanStop::Asset);
        }
        assets
            .get((asset % 10_000) as usize)
            .ok_or(PositionScanStop::Asset)?[0x1d]
    } else {
        0
    };
    scan(rows, base, inputs.held, inputs.quantity, decimals).map_err(PositionScanStop::Row)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn position_scan_order() {
        let inputs = ScanInputs {
            helper_result: -1_000_000,
            incoming_r8: 0,
            adjustment: 0,
            held: 0,
            quantity: 1,
        };
        let row = Row {
            tag: 0,
            upper: 0,
            word_10: 0,
            byte_18: 1,
            lower: 0,
        };
        let mut assets = [[0; 32]; 2];
        assets[1][0x1d] = 2;
        assert_eq!(
            scan_position(&[row], inputs, 10001, 1, &assets),
            Ok(Some(200.0))
        );
        assert_eq!(
            scan_position(&[row], inputs, 10002, 1, &assets),
            Err(PositionScanStop::Asset)
        );
        assert_eq!(
            scan_position(&[row], inputs, 10001, 0, &assets),
            Err(PositionScanStop::Asset)
        );
        assert_eq!(
            scan_position(&[Row { tag: 2, ..row }], inputs, 1, 0, &[]),
            Ok(None)
        );
        assert_eq!(
            scan_position(
                &[],
                ScanInputs {
                    adjustment: -1,
                    ..inputs
                },
                1,
                0,
                &[]
            ),
            Err(PositionScanStop::NegativeAdjustment)
        );
        let bad = Row { word_10: -1, ..row };
        assert_eq!(
            scan_position(
                &[bad],
                ScanInputs {
                    quantity: 0,
                    ..inputs
                },
                1,
                0,
                &[]
            ),
            Err(PositionScanStop::Row(Stop::NegativeWord))
        );
    }
}
