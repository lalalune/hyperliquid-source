//! Standard-config wire projection of the #115 heartbeat snapshot at 0x2702800.
//! The two option tags belong to the prefix decoded by 0x2cf04a0.
//! The public field names describe wire order, without assigning units to either map.
use super::{decode_option, BTreeSet, Decode, DecodeError, DecoderImpl, Reader};

mod rows;
pub use rows::{Row, Validator, ValidatorMap};

pub(crate) const SNAPSHOT: &str = "core::option::Option<node::consensus::heartbeat::HeartbeatSnapshot>";
pub(crate) const STAKES: &str = "core::option::Option<node::consensus::validator_stakes::ValidatorStakes>";
pub(crate) const SET: &str = "core::option::Option<alloc::collections::btree::set::BTreeSet<node::consensus::validator::Validator>>";

const _: () = assert!(size_of::<Row>() == 32);

impl Decode for Row {
    fn decode<R: Reader>(d: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        Ok(Self(Validator::decode(d)?, u64::decode(d)?))
    }
}

impl Decode for ValidatorMap {
    fn decode<R: Reader>(d: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        Ok(Self::from_wire(Vec::decode(d)?))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ValidatorStakes {
    pub values: ValidatorMap,
    pub validators: BTreeSet<Validator>,
}

impl Decode for ValidatorStakes {
    fn decode<R: Reader>(d: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        Ok(Self {
            values: Decode::decode(d)?,
            validators: Decode::decode(d)?,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct HeartbeatSnapshot {
    pub stakes: Option<ValidatorStakes>,
    pub validators: Option<BTreeSet<Validator>>,
    pub trailing: ValidatorMap,
}

/// The two options 0x2cf04a0 decodes and returns as one value. When the trailing map fails,
/// 0x2702800 drops this value whole, so the stakes are freed before the set (0x2784440,
/// then the 0x2447f90 loop), the reverse of dropping two separately decoded fields.
struct Prefix {
    stakes: Option<ValidatorStakes>,
    validators: Option<BTreeSet<Validator>>,
}

impl Decode for HeartbeatSnapshot {
    fn decode<R: Reader>(d: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let prefix = Prefix {
            stakes: decode_option(d, STAKES)?,
            validators: decode_option(d, SET)?,
        };
        let trailing = Decode::decode(d)?;
        let Prefix { stakes, validators } = prefix;
        Ok(Self {
            stakes,
            validators,
            trailing,
        })
    }
}

impl HeartbeatSnapshot {
    /// Include the caller's outer option tag and its full diagnostic at 0x232b210.
    pub fn decode_optional<R: Reader>(d: &mut DecoderImpl<R>) -> Result<Option<Self>, DecodeError> {
        decode_option(d, SNAPSHOT)
    }
}
