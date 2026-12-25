//! The validator set and two structs that hold it.
use serde::{Serialize, Serializer};
use std::collections::BTreeSet;

/// A type of its own: the target inlines the whole entry of `epoch`, so nothing else shares its writer.
#[derive(Serialize)]
pub struct Epoch(u64);

/// Stand-ins for other numbers. They keep the formatter of `u64` out of line.
#[derive(Serialize)]
pub struct Round(u64);
#[derive(Serialize)]
pub struct Power(u64);

/// Stand-in: the entry of `profiles` is a call in the target, so its elements do not reach the matched body.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct ValidatorProfile {
    power: u64,
    validator: [u8; 20],
    signer: [u8; 20],
}

impl Serialize for ValidatorProfile {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("{}-{:?}-{:?}", self.power, self.validator, self.signer))
    }
}

#[derive(Serialize)]
pub struct ValidatorSet {
    profiles: BTreeSet<ValidatorProfile>,
    epoch: Epoch,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Signed {
    validator_set: ValidatorSet,
    signature: Round,
    power: Power,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Voted {
    validator_set: ValidatorSet,
    nonce: Power,
    round: Round,
}
