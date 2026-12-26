//! The referral maps of the fee tracker. The keys are texts of the target; type names are descriptive.
use crate::l1_map::L1Map;
use primitive_types::H160;
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)] pub struct Address(pub H160);
/// A referral code: written as its text.
#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)] pub struct Code(pub String);
#[derive(Serialize)] pub struct Referrer { pub code: Code, pub referred: BTreeSet<Address>, pub fees: L1Map<u64, u64> }
#[derive(Serialize)] pub struct FeeTracker {
    pub unrewarded_users: BTreeSet<Address>,
    pub referrer_states: L1Map<Address, Referrer>,
    pub code_to_referrer: L1Map<Code, Address>,
    pub referral_bucket_millis: u64,
    pub total_fees_collected: L1Map<u64, u64>,
}
#[derive(Serialize)] pub struct Exchange { pub ftr: FeeTracker, pub owners: L1Map<Address, Address>, pub codes: Vec<Code> }
#[derive(Serialize)] pub struct Flat { pub context: u64, #[serde(flatten)] pub tracker: FeeTracker }

pub fn users() {
    use std::hint::black_box;
    black_box((crate::ser_rmp_named::<Exchange> as *const (), crate::ser_rmp_compact::<Exchange> as *const (), crate::ser_rmp_named::<Flat> as *const ()));
    black_box((crate::ser_rmp_named::<FeeTracker> as *const (), crate::ser_rmp_named::<Referrer> as *const (), crate::ser_rmp_named::<(Code, Address)> as *const ()));
}
