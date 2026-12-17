// Independently authored MIT reconstruction of the count-by-number ParamsObject.
// JSON mechanics are licensed Serde; selector text reuses the #115-bound parser.
use serde::{Deserialize, Deserializer, de::Error};
use node115_block_number_text::parse_number_text;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Number {
    Latest, Finalized, Safe, Earliest, Pending, Height(u64),
}
impl<'de> Deserialize<'de> for Number {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(de)?;
        let value = parse_number_text(&text).map_err(|e| D::Error::custom(format!("{e:?}")))?;
        Ok(match value.raw_mode {
            0 => Self::Latest, 1 => Self::Finalized, 2 => Self::Safe,
            3 => Self::Earliest, 4 => Self::Pending,
            5 => Self::Height(value.number.unwrap()),
            _ => unreachable!(),
        })
    }
}

// Field order, name, requiredness, and permissive unknown-value handling follow
// 0x1f92200. No endpoint dispatch or response behavior is invented here.
#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct ParamsObject { pub number: Number }

#[inline(never)]
pub fn decode(input: &str) -> Result<ParamsObject, serde_json::Error> {
    serde_json::from_str(input)
}

// Separate consumers retain shared JSON helpers during optimization. This is a
// compiler control type, not another recovered RPC request.
#[derive(Deserialize)]
pub struct Control { pub unrelated: u64, pub second: Option<u64> }
#[inline(never)]
pub fn control(input: &str) -> Result<Control, serde_json::Error> { serde_json::from_str(input) }
#[inline(never)]
pub fn ignored(input: &str) -> Result<serde::de::IgnoredAny, serde_json::Error> { serde_json::from_str(input) }
