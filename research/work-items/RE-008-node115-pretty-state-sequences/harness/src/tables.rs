//! Records of a small module: its codegen unit is merged with the one of the serde_json writers.
use super::records::{Description, Leverage, N64};
use serde::{Serialize, Serializer};
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MarginTier { pub lower_bound: u64, pub max_leverage: Leverage }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RawMarginTable { pub description: Description, pub margin_tiers: Vec<MarginTier> }
/// A float written as the pair `[value, 0]`.
pub struct Half(pub f64);
impl Serialize for Half {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { (self.0, N64(0)).serialize(s) }
}
