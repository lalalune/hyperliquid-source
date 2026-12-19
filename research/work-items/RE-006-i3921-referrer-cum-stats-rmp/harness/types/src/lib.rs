// MIT. Referral cumulative stats as they are encoded in node 115 (stand-in struct name).
// Each f64 field goes through the quoted-amount formatter (precision ten) via serialize_with.
use serde::{Serialize, Serializer};
pub fn amount<S: Serializer>(x: &f64, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&referral_amount::format_amount(*x))
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferrerCumStats {
    #[serde(serialize_with = "amount")]
    pub cum_vlm: f64,
    #[serde(serialize_with = "amount")]
    pub cum_rewarded_fees_since_referred: f64,
    #[serde(serialize_with = "amount")]
    pub cum_fees_rewarded_to_referrer: f64,
}
