use node115_alt_trading_action_deserialize::vote_global::AssetWire;
#[derive(Deserialize)]
pub struct TwapWireSerde {
    #[serde(alias = "asset")]
    pub a: AssetWire,
    #[serde(alias = "isBuy")]
    pub b: bool,
    #[serde(alias = "sz")]
    pub s: String,
    #[serde(alias = "reduceOnly", default)]
    pub r: bool,
    #[serde(alias = "minutes")]
    pub m: u64,
    #[serde(alias = "randomize", default)]
    pub t: bool,
}
use serde::{__private229::de::ContentDeserializer, Deserialize};

pub struct Twap {
    pub asset: u32,
    pub is_buy: bool,
    pub sz: u64,
    pub reduce_only: bool,
    pub minutes: u64,
    pub randomize: bool,
}
use decimal::scaled;
pub static JSON: fn(
    ContentDeserializer<'static, serde_json::Error>,
) -> Result<Twap, serde_json::Error> = Twap::deserialize;
pub static RMP: fn(
    ContentDeserializer<'static, rmp_serde::decode::Error>,
) -> Result<Twap, rmp_serde::decode::Error> = Twap::deserialize;
pub mod sibling {
    use super::*;
    pub fn json_wire<'a>(
        d: ContentDeserializer<'a, serde_json::Error>,
    ) -> Result<TwapWireSerde, serde_json::Error> {
        TwapWireSerde::deserialize(d)
    }
    pub fn rmp_wire<'a>(
        d: ContentDeserializer<'a, rmp_serde::decode::Error>,
    ) -> Result<TwapWireSerde, rmp_serde::decode::Error> {
        TwapWireSerde::deserialize(d)
    }
}
impl<'de> Deserialize<'de> for Twap {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // Preserve the decoded slot until scaled takes its only owned field.
        // On failure recover the entire Result to move its error out.
        let mut res = std::mem::ManuallyDrop::new(TwapWireSerde::deserialize(d));
        let wire = match &mut *res {
            Ok(w) => w,
            Err(_) => return std::mem::ManuallyDrop::into_inner(res).map(|_| unreachable!()),
        };
        let (m, a, b, r, t) = (wire.m, wire.a.0, wire.b, wire.r, wire.t);
        scaled(&mut wire.s)
            .map(|sz| Self {
                asset: a,
                is_buy: b,
                sz,
                reduce_only: r,
                minutes: m,
                randomize: t,
            })
            .map_err(serde::de::Error::custom)
    }
}
