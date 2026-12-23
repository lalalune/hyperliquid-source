#![forbid(unsafe_code)]
// RE-009 #3923. The writer called by the r field of BolePool in node #115.
pub use base_l1map::L1Map;
use serde::{Serialize, Serializer};
use std::num::NonZeroU64;

#[derive(Serialize, Ord, PartialOrd, Eq, PartialEq)]
pub struct BoleToken(pub usize);

#[derive(Default, Clone, Copy)]
pub struct Flag(u8);
impl From<bool> for Flag {
    fn from(b: bool) -> Self {
        Self(u8::from(b))
    }
}
impl Flag {
    fn off(&self) -> bool {
        self.0 == 0
    }
}
impl Serialize for Flag {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bool(!self.off())
    }
}

#[derive(Serialize)]
pub struct Reserves {
    #[serde(skip_serializing_if = "Flag::off")]
    pub u: Flag,
    pub p: FpDecimal,
    pub t: L1Map<BoleToken, Reserve>,
}

#[derive(Serialize, Default, PartialEq)]
pub struct FpDecimal(pub u64);

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

// The row model follows RE-002-node115-trading-state-encoders and the
// serializer choices in RE-002-node115-part-vendored-crates-14-reserve-rmp.
#[derive(Serialize, Default, PartialEq)]
pub struct WeiPriv(pub u64);
#[derive(Serialize, Default, PartialEq)]
pub struct Wei(pub WeiPriv);
#[derive(Serialize, Default, PartialEq)]
pub struct Share(pub Wei);
#[derive(Serialize, Default, PartialEq)]
pub struct ReserveIndex(pub u64);
#[derive(Serialize, Default, PartialEq)]
#[serde(rename = "Time")]
pub struct InnerTime(pub chrono::NaiveDateTime);
#[derive(Serialize, Default, PartialEq)]
pub struct Time(pub InnerTime);
#[derive(Serialize)]
#[serde(transparent)]
pub struct UsdcPxPriv(pub NonZeroU64);
#[derive(Serialize)]
pub struct UsdcPx(pub UsdcPxPriv);
#[derive(Serialize, Default)]
#[serde(rename = "SideMap")]
pub struct LegMap<T>(pub [T; 2]);
#[derive(Serialize, Default)]
pub struct ReserveLegState {
    #[serde(rename = "t", skip_serializing_if = "is_default")]
    pub total_share: Share,
    #[serde(rename = "m", skip_serializing_if = "is_default")]
    pub mint_cap: Wei,
    #[serde(skip_serializing_if = "is_default")]
    pub u: Wei,
    #[serde(rename = "i")]
    pub index: ReserveIndex,
}
#[derive(Serialize, Default)]
pub struct RateCurve {
    #[serde(rename = "i", skip_serializing_if = "is_default")]
    pub min_rate: FpDecimal,
    #[serde(rename = "a", skip_serializing_if = "is_default")]
    pub max_rate: FpDecimal,
    #[serde(rename = "k", skip_serializing_if = "is_default")]
    pub kink_rate: FpDecimal,
    #[serde(rename = "u", skip_serializing_if = "is_default")]
    pub kink_utilization: FpDecimal,
}
#[derive(Serialize)]
pub struct Reserve {
    #[serde(rename = "T", skip_serializing_if = "is_default")]
    pub last_index_update_time: Time,
    #[serde(skip_serializing_if = "is_default")]
    pub t: Wei,
    #[serde(rename = "P", skip_serializing_if = "is_default")]
    pub capital_p: Wei,
    #[serde(skip_serializing_if = "is_default")]
    pub pc: Wei,
    #[serde(rename = "M", skip_serializing_if = "is_default")]
    pub capital_m: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "is_default")]
    pub m: Option<NonZeroU64>,
    #[serde(rename = "l")]
    pub leg_to_state: LegMap<ReserveLegState>,
    #[serde(rename = "y")]
    pub yearly_rate_curve: RateCurve,
    #[serde(rename = "o")]
    pub oracle_px: UsdcPx,
    #[serde(rename = "v")]
    pub ltv: Option<u64>,
}
