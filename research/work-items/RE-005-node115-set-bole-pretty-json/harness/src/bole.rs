//! Settings of the borrow and lending pool, as one arm of the vote.
use crate::vote_action::Value;
use node115_alt_trading_action_serialize::hex::to_hex_raw;
use node115_alt_trading_action_serialize::types::{DecimalString, Index, Text, Units};
use serde::Serialize;

/// Other users of the number, text and field writers. A build device, not a type of the node.
#[derive(Serialize)]
pub enum Additional {
    Word(Value),
    Number(Index),
    Other { t: Index, z: Units, j: Units, bbb: bool, d: bool },
    Title(Text),
    Amount(Option<DecimalString>),
}

/// A small caller of the text writer that link-time optimization copies into the unit of `main`. The text writer, which is
/// local to this unit, must then be exported, and LLVM no longer passes the text as pointer and length. A build device.
pub fn title(text: &Text, key: u8, s: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter<'_>>) -> serde_json::Result<()> {
    use serde::Serializer;
    match key {
        0 => s.serialize_newtype_variant("Additional", 0, "a", text),
        1 => s.serialize_newtype_variant("Additional", 1, "b", text),
        2 => s.serialize_newtype_variant("Additional", 2, "c", text),
        _ => s.serialize_newtype_variant("Additional", 3, "d", text),
    }
}

pub struct UserId(pub [u8; 20]);
impl Serialize for UserId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = [0; 42];
        write_hex(&mut text, &self.0, s)
    }
}
#[inline(never)]
pub fn write_hex<S: serde::Serializer>(text: &mut [u8], bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    if bytes.is_empty() { s.serialize_str("0x") } else { s.serialize_str(to_hex_raw(text, bytes, false)) }
}

/// A number of its own type: the node writes the four optional limits through another copy of the field writer than the
/// optional numbers of the reserve.
#[derive(Serialize)]
pub struct Limit(pub u64);

#[derive(Serialize)]
pub struct RateCurve {
    pub min_rate: Text,
    pub max_rate: Text,
    pub kink_rate: Text,
    pub kink_utilization: Text,
}

#[allow(non_snake_case)]
#[derive(Serialize)]
pub enum SetBole {
    #[serde(rename = "e")]
    E(bool),
    #[serde(rename = "r")]
    Reserve {
        t: Index,
        l: Option<DecimalString>,
        y: Option<RateCurve>,
        b: Option<u64>,
        s: Option<u64>,
        ub: Option<u64>,
        us: Option<u64>,
        Mp: Option<DecimalString>,
        mp: Option<DecimalString>,
    },
    #[serde(rename = "b")]
    B(Option<DecimalString>),
    #[serde(rename = "btp")]
    Btp {
        t: Index,
        p: Option<DecimalString>,
        P: Option<DecimalString>,
        c: Option<u64>,
    },
    P(bool),
    Ps(bool),
    #[serde(rename = "mu")]
    Mu(bool),
    #[serde(rename = "f")]
    F(Text),
    #[serde(rename = "t")]
    User {
        u: UserId,
        a: BoleAmount,
    },
    #[serde(rename = "dp")]
    Dp(bool),
    #[serde(rename = "du")]
    Du(bool),
    #[serde(rename = "pmv")]
    Pmv(Index),
    #[serde(rename = "pma")]
    Pma(Index),
    #[serde(rename = "pmu")]
    Pmu(Value),
    #[serde(rename = "rl")]
    Limits {
        pmdl: Option<Limit>,
        pmln: Option<Limit>,
        pmbm: Option<std::num::NonZeroU64>,
        ubgln: Option<Limit>,
        ubglm: Option<std::num::NonZeroU64>,
        ubuln: Option<Limit>,
        ubulm: Option<std::num::NonZeroU64>,
    },
    #[serde(rename = "mbs")]
    Mbs(Index),
    #[serde(rename = "adl")]
    Adl {
        t: Index,
        w: Units,
    },
    #[serde(rename = "ri")]
    Ri {
        t: Index,
        s: bool,
    },
}

#[derive(Serialize)]
pub struct BoleAmount {
    pub operation: node115_alt_trading_action_serialize::types::BoleOperation,
    pub token: Index,
    pub amount: Option<DecimalString>,
}
