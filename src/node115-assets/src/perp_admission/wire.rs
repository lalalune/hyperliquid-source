//! #115 0x28946b0 after asset resolution, assuming account authorization.
use super::{Activation, AdmissionError, MarginTables, PriceChecks, PriceRoute};
use crate::{
    PerpAsset, PerpMeta, Px, Side,
    perp_grid::{GridError, GridQuantities, OrderKind},
};

// 0x421a3c0. These owners differ from the later band exemptions.
const REDUCE_ONLY: [[u8; 20]; 8] = [
    [
        46, 61, 148, 240, 86, 39, 3, 178, 92, 131, 48, 138, 5, 4, 109, 218, 249, 168, 221, 20,
    ],
    [
        176, 165, 95, 19, 210, 47, 102, 230, 212, 149, 172, 152, 17, 56, 65, 178, 50, 110, 149, 64,
    ],
    [
        94, 23, 126, 94, 57, 192, 244, 228, 33, 245, 134, 90, 109, 139, 238, 216, 217, 33, 203, 112,
    ],
    [
        46, 213, 196, 72, 78, 163, 255, 139, 87, 213, 242, 251, 21, 42, 64, 217, 242, 182, 131, 8,
    ],
    [
        106, 135, 80, 164, 204, 207, 253, 179, 148, 167, 187, 233, 212, 208, 220, 239, 35, 251, 20,
        23,
    ],
    [
        208, 118, 28, 40, 25, 69, 236, 8, 77, 50, 68, 21, 187, 6, 6, 190, 44, 141, 243, 130,
    ],
    [
        203, 244, 223, 186, 140, 223, 149, 88, 232, 21, 83, 176, 143, 13, 124, 145, 11, 140, 78,
        144,
    ],
    [
        79, 190, 99, 77, 51, 40, 177, 213, 111, 16, 91, 136, 126, 210, 93, 203, 44, 113, 184, 141,
    ],
];

#[derive(Clone, Copy, Debug)]
pub struct WirePriceState {
    pub owner: [u8; 20],
    pub oracle: Px,
    pub activation: Activation,
    pub distance: f64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum WirePriceError {
    ReduceOnlyRequired, // 0x19c
    Grid(GridError),
    ZeroLots,     // 0x62
    ZeroClientId, // 0x84
    Admission(AdmissionError),
}

impl PerpMeta {
    /// Price projection for one decoded native row with valid boolean fields.
    /// The caller resolves the external asset at +32 and supplies its state.
    /// Halt, account and capacity checks are assumed to have passed.
    pub fn admit_wire_prices(
        &self,
        asset: PerpAsset,
        row: &[u8; 56],
        state: WirePriceState,
        tables: &MarginTables<'_>,
    ) -> Result<GridQuantities, WirePriceError> {
        use WirePriceError::*;
        let reducing = row[54] != 0;
        if !reducing && REDUCE_ONLY.contains(&state.owner) {
            return Err(ReduceOnlyRequired);
        }
        let limit = u64::from_le_bytes(row[16..24].try_into().unwrap());
        let size = u64::from_le_bytes(row[24..32].try_into().unwrap());
        let mut order = self
            .grid_quantities(asset, limit, size, None)
            .map_err(Grid)?;
        let kind = self
            .convert_order_kind(asset, row[..10].try_into().unwrap())
            .map_err(Grid)?;
        if order.lots.is_zero() && !reducing {
            return Err(ZeroLots);
        }
        if row[36] == 1 && row[37..53] == [0; 16] {
            return Err(ZeroClientId);
        }

        let (plain_selector, market_trigger) = match kind {
            OrderKind::Plain(selector) => (selector, None),
            OrderKind::Trigger { price, market, .. } => {
                order.trigger = Some(price);
                // 0x2894ad6 inverts the buy flag before 0x2894ca3.
                (0, (market == 1).then(|| Side::from_raw_byte(row[53] ^ 1)))
            }
        };
        let checks = PriceChecks {
            oracle: state.oracle,
            activation: state.activation,
            distance: state.distance,
            route: PriceRoute {
                owner: state.owner,
                plain_selector,
                market_trigger,
            },
        };
        self.admit_order_prices(asset, order, checks, tables)
            .map_err(Admission)?;
        Ok(order)
    }
}
